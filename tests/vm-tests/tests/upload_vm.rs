//! Step 0.3b: a proof uploaded in chunks into a buffer account, sealed, verified from the
//! sealed buffer and closed, in LiteSVM against `target/deploy/aten.so`.

use std::env;
use std::fs;
use std::path::PathBuf;

use aten_buffer::{HASH_AT, HEADER_LEN, MAX_PROOF_LEN};
use aten_verifier::syscall_keccak::keccak256v;
use aten_verifier::{Verdict, WideFibonacciStatement, verify, verify_syscall};
use litesvm::LiteSVM;
use solana_account::Account;
use solana_address::Address;
use solana_compute_budget::compute_budget::ComputeBudget;
use solana_compute_budget_interface::ComputeBudgetInstruction;
use solana_instruction::{AccountMeta, Instruction};
use solana_instruction_error::InstructionError;
use solana_keypair::Keypair;
use solana_message::Message;
use solana_native_token::LAMPORTS_PER_SOL;
use solana_signer::Signer;
use solana_transaction::Transaction;
use solana_transaction_error::TransactionError;

const PACKET: usize = 1232;
const LOG5: &str = "wide_fib_cairo_log5.bincode";
const LOG5_LEN: usize = 23_788;
const LOG10_LEN: usize = 72_220;
// NOTES-0.2.md: VerifyRaw on cairo-log5 takes 4,821,798 transaction CU inside a 128 KiB heap frame.
const VERIFY_CU: u64 = 5_000_000;
const VERIFY_HEAP: u32 = 128 * 1024;
const SYSTEM: Address = Address::new_from_array([0; 32]);

// Instruction tags.
const VERIFY_RAW: u8 = 0;
const INIT: u8 = 1;
const WRITE: u8 = 2;
const SEAL: u8 = 3;
const CLOSE: u8 = 4;
const VERIFY_SEALED: u8 = 5;

// Error codes the program must return, written out here as the specification.
const NOT_ZEROED: u32 = 100;
const BAD_TAG: u32 = 103;
const NOT_OPEN: u32 = 106;
const NOT_SEALED: u32 = 107;
const WRONG_SIGNER: u32 = 108;
const EMPTY_CHUNK: u32 = 109;
const NOT_OWNED: u32 = 200;
const MISSING_SIGNER: u32 = 201;
const BAD_RECIPIENT: u32 = 202;
const HASH_MISMATCH: u32 = 203;
const BAD_DATA: u32 = 204;
const BAD_ACCOUNTS: u32 = 205;

fn load_fixture(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../fixtures").join(name);
    fs::read(&path).unwrap_or_else(|e| panic!("failed to read fixture {}: {e}", path.display()))
}

fn load_so() -> Vec<u8> {
    let path = env::var("ATEN_SO").map(PathBuf::from).unwrap_or_else(|_| {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/deploy/aten.so")
    });
    fs::read(&path).unwrap_or_else(|e| {
        panic!("failed to read {} ({e}); build it with cargo-build-sbf or set ATEN_SO", path.display())
    })
}

fn keccak(bytes: &[u8]) -> [u8; 32] {
    keccak256v(&[bytes]).0
}

fn hex32(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

struct Out {
    ok: bool,
    cu: u64,
    err: Option<TransactionError>,
    logs: Vec<String>,
}

fn expect(out: &Out, code: u32, ctx: &str) {
    match &out.err {
        Some(TransactionError::InstructionError(_, InstructionError::Custom(c))) if *c == code => {}
        other => panic!("{ctx}: expected Custom({code}), got {other:?}\n{}", out.logs.join("\n")),
    }
}

fn expect_ok(out: &Out, ctx: &str) {
    assert!(out.ok, "{ctx}: expected success, got {:?}\n{}", out.err, out.logs.join("\n"));
}

fn assert_logged_verdict(logs: &[String], expected: &Verdict, ctx: &str) {
    let needle = format!(
        "Program log: aten verdict: proof_hash={} statement_id={} config_id={}",
        hex32(expected.proof_hash()),
        hex32(expected.statement_id()),
        hex32(expected.config_id()),
    );
    assert!(logs.iter().any(|l| l == &needle), "{ctx}: no `{needle}` in\n{}", logs.join("\n"));
}

/// Compute units the program itself consumed, from its `consumed N of M` log line.
fn program_cu(logs: &[String], program: &Address) -> u64 {
    let prefix = format!("Program {program} consumed ");
    let line = logs
        .iter()
        .find(|l| l.starts_with(&prefix))
        .unwrap_or_else(|| panic!("no `{prefix}` line in\n{}", logs.join("\n")));
    line[prefix.len()..].split(' ').next().unwrap().parse().unwrap()
}

/// A legacy transaction on the wire: a short_vec of 64-byte signatures, then the message.
fn wire_len(tx: &Transaction) -> usize {
    assert!(tx.signatures.len() < 128, "short_vec length is one byte below 128");
    1 + 64 * tx.signatures.len() + tx.message_data().len()
}

/// The header `aten_buffer::init` writes, with zero proof bytes.
fn open_bytes(authority: &Address, total_len: u32) -> Vec<u8> {
    let mut d = vec![0; HEADER_LEN + total_len as usize];
    aten_buffer::init(&mut d, authority.as_array(), total_len).unwrap();
    d
}

/// A buffer holding `proof`, sealed with its Keccak-256.
fn sealed_bytes(authority: &Address, proof: &[u8]) -> Vec<u8> {
    let mut d = open_bytes(authority, proof.len() as u32);
    aten_buffer::write(&mut d, authority.as_array(), 0, proof).unwrap();
    aten_buffer::seal(&mut d, authority.as_array(), keccak).unwrap();
    d
}

struct Env {
    svm: LiteSVM,
    program: Address,
    payer: Keypair,
}

impl Env {
    /// Real transaction limits: 200,000 CU per instruction unless the transaction asks for more.
    fn new() -> Self {
        Self::with(LiteSVM::new())
    }

    /// The budget NOTES-0.2.md measured for verifying cairo-log5 in one instruction.
    fn verifying() -> Self {
        let mut budget = ComputeBudget::new_with_defaults(false);
        budget.compute_unit_limit = VERIFY_CU;
        budget.heap_size = VERIFY_HEAP;
        Self::with(LiteSVM::new().with_compute_budget(budget))
    }

    fn with(mut svm: LiteSVM) -> Self {
        let program = Address::new_unique();
        svm.add_program(program, &load_so()).expect("add_program failed");
        let payer = Keypair::new();
        svm.airdrop(&payer.pubkey(), 1_000 * LAMPORTS_PER_SOL).unwrap();
        Self { svm, program, payer }
    }

    /// Signed by the payer and `signers` (duplicates of the payer dropped).
    fn tx(&mut self, ixs: &[Instruction], signers: &[&Keypair]) -> Transaction {
        // A fresh blockhash per transaction, so a repeated instruction is not a repeated signature.
        self.svm.expire_blockhash();
        let mut keys = vec![&self.payer];
        for s in signers {
            if !keys.iter().any(|k| k.pubkey() == s.pubkey()) {
                keys.push(*s);
            }
        }
        Transaction::new(&keys, Message::new(ixs, Some(&self.payer.pubkey())), self.svm.latest_blockhash())
    }

    fn send_tx(&mut self, tx: Transaction) -> Out {
        match self.svm.send_transaction(tx) {
            Ok(m) => Out { ok: true, cu: m.compute_units_consumed, err: None, logs: m.logs },
            Err(f) => Out {
                ok: false,
                cu: f.meta.compute_units_consumed,
                err: Some(f.err),
                logs: f.meta.logs,
            },
        }
    }

    fn send(&mut self, ixs: &[Instruction], signers: &[&Keypair]) -> Out {
        let tx = self.tx(ixs, signers);
        self.send_tx(tx)
    }

    fn data(&self, address: &Address) -> Vec<u8> {
        self.svm.get_account(address).expect("account exists").data
    }

    fn lamports(&self, address: &Address) -> u64 {
        self.svm.get_balance(address).unwrap_or(0)
    }

    /// Plants an account directly, for owners and headers no instruction can produce.
    fn put(&mut self, address: Address, owner: Address, data: Vec<u8>) {
        let lamports = self.svm.minimum_balance_for_rent_exemption(data.len());
        let account = Account { lamports, data, owner, executable: false, rent_epoch: 0 };
        self.svm.set_account(address, account).unwrap();
    }

    fn ix(&self, data: Vec<u8>, accounts: Vec<AccountMeta>) -> Instruction {
        Instruction { program_id: self.program, accounts, data }
    }

    /// System `CreateAccount` of `space` bytes owned by the program, paid by the payer.
    fn create_ix(&self, buffer: &Address, space: usize) -> Instruction {
        let lamports = self.svm.minimum_balance_for_rent_exemption(space);
        let mut data = 0u32.to_le_bytes().to_vec();
        data.extend(lamports.to_le_bytes());
        data.extend((space as u64).to_le_bytes());
        data.extend(self.program.as_array());
        let accounts = vec![AccountMeta::new(self.payer.pubkey(), true), AccountMeta::new(*buffer, true)];
        Instruction { program_id: SYSTEM, accounts, data }
    }

    fn init_ix(&self, buffer: &Address, authority: &Address, total_len: u32) -> Instruction {
        let mut data = vec![INIT];
        data.extend(total_len.to_le_bytes());
        self.ix(data, vec![AccountMeta::new(*buffer, true), AccountMeta::new_readonly(*authority, true)])
    }

    fn write_ix(&self, buffer: &Address, authority: &Address, offset: u32, chunk: &[u8]) -> Instruction {
        let mut data = vec![WRITE];
        data.extend(offset.to_le_bytes());
        data.extend(chunk);
        self.ix(data, vec![AccountMeta::new(*buffer, false), AccountMeta::new_readonly(*authority, true)])
    }

    fn seal_ix(&self, buffer: &Address, authority: &Address) -> Instruction {
        self.ix(vec![SEAL], vec![AccountMeta::new(*buffer, false), AccountMeta::new_readonly(*authority, true)])
    }

    fn close_ix(&self, buffer: &Address, authority: &Address, recipient: &Address) -> Instruction {
        self.ix(
            vec![CLOSE],
            vec![
                AccountMeta::new(*buffer, false),
                AccountMeta::new_readonly(*authority, true),
                AccountMeta::new(*recipient, false),
            ],
        )
    }

    fn verify_ix(&self, buffer: &Address, log_n_rows: u8) -> Instruction {
        self.ix(vec![VERIFY_SEALED, log_n_rows], vec![AccountMeta::new_readonly(*buffer, false)])
    }

    /// System `CreateAccount` and `InitBuffer` in one transaction, as a client sends them.
    fn create_and_init(&mut self, buffer: &Keypair, authority: &Keypair, total_len: u32) -> Out {
        let b = buffer.pubkey();
        let ixs = [
            ComputeBudgetInstruction::set_compute_unit_limit(1_400_000),
            self.create_ix(&b, HEADER_LEN + total_len as usize),
            self.init_ix(&b, &authority.pubkey(), total_len),
        ];
        self.send(&ixs, &[buffer, authority])
    }

    fn open_buffer(&mut self, authority: &Keypair, total_len: u32) -> Address {
        let buffer = Keypair::new();
        let out = self.create_and_init(&buffer, authority, total_len);
        expect_ok(&out, "create and init");
        buffer.pubkey()
    }

    /// Sends each `(offset, chunk)` as one Write and checks it fits one packet.
    fn write_all(&mut self, buffer: &Address, authority: &Keypair, writes: &[(usize, &[u8])]) {
        for &(offset, chunk) in writes {
            let tx = self.tx(&[self.write_ix(buffer, &authority.pubkey(), offset as u32, chunk)], &[authority]);
            assert!(wire_len(&tx) <= PACKET, "write at {offset} is {} bytes", wire_len(&tx));
            expect_ok(&self.send_tx(tx), &format!("write at {offset}"));
        }
    }

    fn seal(&mut self, buffer: &Address, authority: &Keypair) -> Out {
        self.send(&[self.seal_ix(buffer, &authority.pubkey())], &[authority])
    }
}

fn in_order(proof: &[u8], chunk: usize) -> Vec<(usize, &[u8])> {
    proof.chunks(chunk).enumerate().map(|(i, c)| (i * chunk, c)).collect()
}

fn write_tx_len(env: &mut Env, len: usize) -> usize {
    let payer = env.payer.pubkey();
    let tx = env.tx(&[env.write_ix(&Address::new_unique(), &payer, 0, &vec![0xab; len])], &[]);
    wire_len(&tx)
}

/// The largest Write chunk whose transaction, signed by the authority as fee payer, fits a packet.
fn max_chunk(env: &mut Env) -> usize {
    let probe = 600;
    let max = PACKET - (write_tx_len(env, probe) - probe);
    assert_eq!(write_tx_len(env, max), PACKET);
    assert_eq!(write_tx_len(env, max + 1), PACKET + 1);
    max
}

/// Creates a buffer for `total_len` bytes, applies `writes`, seals and runs VerifySealed for log 5.
/// Returns the sealed proof bytes, the sealed hash and the VerifySealed outcome.
fn upload_seal_verify(env: &mut Env, total_len: usize, writes: &[(usize, &[u8])]) -> (Vec<u8>, [u8; 32], Out) {
    let authority = env.payer.insecure_clone();
    let buffer = env.open_buffer(&authority, total_len as u32);
    env.write_all(&buffer, &authority, writes);
    expect_ok(&env.seal(&buffer, &authority), "seal");
    let data = env.data(&buffer);
    let hash: [u8; 32] = data[HASH_AT..HEADER_LEN].try_into().unwrap();
    let out = env.send(&[env.verify_ix(&buffer, 5)], &[]);
    (data[HEADER_LEN..].to_vec(), hash, out)
}

// 1. The whole path.

#[test]
fn upload_seal_verify_close_cairo_log5() {
    let proof = load_fixture(LOG5);
    assert_eq!(proof.len(), LOG5_LEN);
    let native = verify(&proof, &WideFibonacciStatement::new(5).unwrap()).expect("native verify accepts log5");
    let proof_keccak = keccak(&proof);
    assert_eq!(native.proof_hash(), &proof_keccak);

    let mut env = Env::verifying();
    let authority = env.payer.insecure_clone();
    let buffer = Keypair::new();
    let b = buffer.pubkey();
    expect_ok(&env.create_and_init(&buffer, &authority, LOG5_LEN as u32), "create and init");

    let chunk = max_chunk(&mut env);
    let writes = in_order(&proof, chunk);
    env.write_all(&b, &authority, &writes);
    expect_ok(&env.seal(&b, &authority), "seal");

    let data = env.data(&b);
    assert_eq!(&data[HEADER_LEN..], &proof[..], "the buffer holds the fixture");
    assert_eq!(&data[HASH_AT..HEADER_LEN], &proof_keccak[..], "sealed hash is Keccak-256 of the fixture");

    let out = env.send(&[env.verify_ix(&b, 5)], &[]);
    expect_ok(&out, "VerifySealed");
    assert_logged_verdict(&out.logs, &native, "VerifySealed");
    println!(
        "upload path: {} writes of {chunk} bytes, VerifySealed tx CU = {} (limit {VERIFY_CU}, heap {} KiB)",
        writes.len(),
        out.cu,
        VERIFY_HEAP / 1024
    );

    let recipient = Address::new_unique();
    env.svm.airdrop(&recipient, LAMPORTS_PER_SOL).unwrap();
    let before = env.lamports(&recipient);
    let held = env.lamports(&b);
    assert!(held > 0);
    expect_ok(&env.send(&[env.close_ix(&b, &authority.pubkey(), &recipient)], &[&authority]), "close");
    assert_eq!(env.lamports(&recipient), before + held, "recipient gains the buffer's lamports");
    assert!(env.svm.get_account(&b).is_none(), "closed buffer is gone");
}

// 2. Wrong uploads seal another identity and fail verification.

#[test]
fn reordered_repeated_and_truncated_uploads_seal_another_hash() {
    let proof = load_fixture(LOG5);
    let proof_keccak = keccak(&proof);
    let stmt = WideFibonacciStatement::new(5).unwrap();
    let mut env = Env::verifying();
    let chunk = max_chunk(&mut env);
    let pieces: Vec<&[u8]> = proof.chunks(chunk).collect();
    let n = pieces.len();
    assert!(n > 2 && pieces[n - 1].iter().any(|&b| b != 0));

    // Right offsets sent in reverse order: the same bytes, the same identity, accepted.
    let reversed: Vec<_> = (0..n).rev().map(|i| (i * chunk, pieces[i])).collect();
    let (_, hash, out) = upload_seal_verify(&mut env, proof.len(), &reversed);
    assert_eq!(hash, proof_keccak);
    expect_ok(&out, "reversed order");

    let mut swapped: Vec<_> = vec![(0, pieces[1]), (chunk, pieces[0])];
    swapped.extend((2..n).map(|i| (i * chunk, pieces[i])));
    let repeated: Vec<_> = (0..n).map(|i| (i * chunk, if i + 1 < n { pieces[0] } else { pieces[i] })).collect();
    let truncated: Vec<_> = (0..n - 1).map(|i| (i * chunk, pieces[i])).collect();

    for (name, writes) in [("swapped chunks", swapped), ("repeated chunk", repeated), ("truncated", truncated)] {
        let (bytes, hash, out) = upload_seal_verify(&mut env, proof.len(), &writes);
        assert_ne!(hash, proof_keccak, "{name}: sealed hash must differ");
        assert_eq!(hash, keccak(&bytes), "{name}: sealed hash is Keccak-256 of the sealed bytes");
        let code = verify_syscall(&bytes, &stmt).expect_err(name).error_code();
        assert!((1..100).contains(&code), "{name}: verifier code, got {code}");
        expect(&out, code, name);
        println!("{name}: VerifySealed rejected with verifier Custom({code})");
    }
}

// 3. One test per program-level rule.

#[test]
fn buffer_not_owned_by_the_program_is_refused() {
    let mut env = Env::verifying();
    let other = Address::new_unique();
    let payer = env.payer.pubkey();
    let recipient = Address::new_unique();

    let buffer = Keypair::new();
    env.put(buffer.pubkey(), other, vec![0; HEADER_LEN + 16]);
    let out = env.send(&[env.init_ix(&buffer.pubkey(), &payer, 16)], &[&buffer]);
    expect(&out, NOT_OWNED, "InitBuffer");

    let open = Address::new_unique();
    env.put(open, other, open_bytes(&payer, 16));
    let ixs = [
        ("Write", env.write_ix(&open, &payer, 0, &[1])),
        ("Seal", env.seal_ix(&open, &payer)),
        ("CloseBuffer", env.close_ix(&open, &payer, &recipient)),
    ];
    for (name, ix) in ixs {
        expect(&env.send(&[ix], &[]), NOT_OWNED, name);
    }

    let sealed = Address::new_unique();
    env.put(sealed, other, sealed_bytes(&payer, &load_fixture(LOG5)));
    expect(&env.send(&[env.verify_ix(&sealed, 5)], &[]), NOT_OWNED, "VerifySealed");
}

#[test]
fn authority_must_sign() {
    let mut env = Env::new();
    let authority = Keypair::new();
    let a = authority.pubkey();

    let buffer = Keypair::new();
    let mut init = env.init_ix(&buffer.pubkey(), &a, 16);
    init.accounts[1].is_signer = false;
    let ixs = [ComputeBudgetInstruction::set_compute_unit_limit(1_400_000), env.create_ix(&buffer.pubkey(), HEADER_LEN + 16), init];
    expect(&env.send(&ixs, &[&buffer]), MISSING_SIGNER, "InitBuffer");

    let open = env.open_buffer(&authority, 16);
    let recipient = Address::new_unique();
    let ixs = [
        ("Write", env.write_ix(&open, &a, 0, &[1])),
        ("Seal", env.seal_ix(&open, &a)),
        ("CloseBuffer", env.close_ix(&open, &a, &recipient)),
    ];
    for (name, mut ix) in ixs {
        ix.accounts[1].is_signer = false;
        expect(&env.send(&[ix], &[]), MISSING_SIGNER, name);
    }
}

#[test]
fn wrong_authority_cannot_write_or_seal() {
    let mut env = Env::new();
    let authority = Keypair::new();
    let stranger = Keypair::new();
    let open = env.open_buffer(&authority, 16);
    let before = env.data(&open);
    let s = stranger.pubkey();
    expect(&env.send(&[env.write_ix(&open, &s, 0, &[1])], &[&stranger]), WRONG_SIGNER, "Write");
    expect(&env.send(&[env.seal_ix(&open, &s)], &[&stranger]), WRONG_SIGNER, "Seal");
    assert_eq!(env.data(&open), before);
}

#[test]
fn close_by_non_authority_is_refused() {
    let mut env = Env::new();
    let authority = Keypair::new();
    let stranger = Keypair::new();
    let open = env.open_buffer(&authority, 16);
    let recipient = Address::new_unique();
    let out = env.send(&[env.close_ix(&open, &stranger.pubkey(), &recipient)], &[&stranger]);
    expect(&out, WRONG_SIGNER, "CloseBuffer");
    assert!(env.svm.get_account(&open).is_some());
}

/// Created by its owner's keys, then InitBuffer without the buffer's signature.
fn created_not_initialised(env: &mut Env, total_len: u32) -> Keypair {
    let buffer = Keypair::new();
    let out = env.send(&[env.create_ix(&buffer.pubkey(), HEADER_LEN + total_len as usize)], &[&buffer]);
    expect_ok(&out, "create");
    buffer
}

#[test]
fn init_needs_the_buffer_signature() {
    let mut env = Env::new();
    let authority = Keypair::new();
    let buffer = created_not_initialised(&mut env, 16);
    let mut init = env.init_ix(&buffer.pubkey(), &authority.pubkey(), 16);
    init.accounts[0].is_signer = false;
    expect(&env.send(&[init], &[&authority]), MISSING_SIGNER, "InitBuffer unsigned by the buffer");
    assert!(env.data(&buffer.pubkey()).iter().all(|&b| b == 0));
}

#[test]
fn second_party_cannot_init_an_account_it_did_not_create() {
    let mut env = Env::new();
    let creator = Keypair::new();
    let mallory = Keypair::new();
    let buffer = created_not_initialised(&mut env, 16);
    let b = buffer.pubkey();
    let mut init = env.init_ix(&b, &mallory.pubkey(), 16);
    init.accounts[0].is_signer = false;
    expect(&env.send(&[init], &[&mallory]), MISSING_SIGNER, "InitBuffer by a second party");
    assert!(env.data(&b).iter().all(|&x| x == 0));
    // The creator still can.
    let out = env.send(&[env.init_ix(&b, &creator.pubkey(), 16)], &[&buffer, &creator]);
    expect_ok(&out, "InitBuffer by the creator");
}

#[test]
fn reinit_is_refused() {
    let mut env = Env::new();
    let authority = Keypair::new();
    let buffer = Keypair::new();
    expect_ok(&env.create_and_init(&buffer, &authority, 16), "create and init");
    let other = Keypair::new();
    let b = buffer.pubkey();
    let out = env.send(&[env.init_ix(&b, &other.pubkey(), 16)], &[&buffer, &other]);
    expect(&out, NOT_ZEROED, "second InitBuffer");
}

#[test]
fn write_after_seal_is_refused() {
    let mut env = Env::new();
    let authority = Keypair::new();
    let open = env.open_buffer(&authority, 16);
    expect_ok(&env.seal(&open, &authority), "seal");
    let out = env.send(&[env.write_ix(&open, &authority.pubkey(), 0, &[1])], &[&authority]);
    expect(&out, NOT_OPEN, "Write after Seal");
}

#[test]
fn seal_twice_is_refused() {
    let mut env = Env::new();
    let authority = Keypair::new();
    let open = env.open_buffer(&authority, 16);
    expect_ok(&env.seal(&open, &authority), "seal");
    expect(&env.seal(&open, &authority), NOT_OPEN, "second Seal");
}

#[test]
fn verify_sealed_on_an_open_buffer_is_refused() {
    let mut env = Env::verifying();
    let authority = env.payer.insecure_clone();
    let proof = load_fixture(LOG5);
    let open = env.open_buffer(&authority, proof.len() as u32);
    env.write_all(&open, &authority, &in_order(&proof, 1000));
    expect(&env.send(&[env.verify_ix(&open, 5)], &[]), NOT_SEALED, "VerifySealed on Open");
}

#[test]
fn verify_sealed_on_a_closed_buffer_is_refused() {
    let mut env = Env::verifying();
    let authority = env.payer.insecure_clone();
    let a = authority.pubkey();
    let proof = load_fixture(LOG5);
    let recipient = Address::new_unique();

    // Closed earlier in the same transaction: the data is zero, so the tag is gone.
    let buffer = Address::new_unique();
    env.put(buffer, env.program, sealed_bytes(&a, &proof));
    let out = env.send(&[env.close_ix(&buffer, &a, &recipient), env.verify_ix(&buffer, 5)], &[&authority]);
    match &out.err {
        Some(TransactionError::InstructionError(1, InstructionError::Custom(BAD_TAG))) => {}
        other => panic!("close then verify in one transaction: expected Custom({BAD_TAG}) at 1, got {other:?}"),
    }

    // Closed in an earlier transaction: the account is gone and no longer the program's.
    expect_ok(&env.send(&[env.close_ix(&buffer, &a, &recipient)], &[&authority]), "close");
    expect(&env.send(&[env.verify_ix(&buffer, 5)], &[]), NOT_OWNED, "VerifySealed after close");
}

#[test]
fn verify_sealed_on_an_account_with_another_tag_is_refused() {
    let mut env = Env::verifying();
    let mut data = sealed_bytes(&env.payer.pubkey(), &load_fixture(LOG5));
    data[..8].copy_from_slice(b"ATENVST\0");
    let state_like = Address::new_unique();
    env.put(state_like, env.program, data);
    expect(&env.send(&[env.verify_ix(&state_like, 5)], &[]), BAD_TAG, "VerifySealed on another tag");
}

#[test]
fn verify_sealed_rejects_a_hash_that_is_not_the_proofs() {
    let mut env = Env::verifying();
    let proof = load_fixture(LOG5);
    assert!(verify_syscall(&proof, &WideFibonacciStatement::new(5).unwrap()).is_ok());
    let mut data = sealed_bytes(&env.payer.pubkey(), &proof);
    data[HASH_AT] ^= 1;
    let forged = Address::new_unique();
    env.put(forged, env.program, data);
    expect(&env.send(&[env.verify_ix(&forged, 5)], &[]), HASH_MISMATCH, "forged sealed hash");
}

#[test]
fn close_to_the_buffer_itself_is_refused() {
    let mut env = Env::new();
    let authority = Keypair::new();
    let open = env.open_buffer(&authority, 16);
    let before = env.data(&open);
    let out = env.send(&[env.close_ix(&open, &authority.pubkey(), &open)], &[&authority]);
    expect(&out, BAD_RECIPIENT, "close to itself");
    assert_eq!(env.data(&open), before);
}

#[test]
fn wrong_data_length_is_refused_for_every_tag() {
    let mut env = Env::verifying();
    let authority = env.payer.insecure_clone();
    let a = authority.pubkey();
    let proof = load_fixture(LOG5);
    let sealed = Address::new_unique();
    env.put(sealed, env.program, sealed_bytes(&a, &proof));
    let open = env.open_buffer(&authority, 16);
    let recipient = Address::new_unique();

    let cases: Vec<(&str, Instruction, Vec<u8>)> = vec![
        ("VerifyRaw, 2 bytes", env.verify_ix(&sealed, 5), vec![VERIFY_RAW, 5, 0]),
        ("Write, short offset", env.write_ix(&open, &a, 0, &[1]), vec![WRITE, 0, 0, 0]),
        ("Seal, 1 byte", env.seal_ix(&open, &a), vec![SEAL, 0]),
        ("CloseBuffer, 1 byte", env.close_ix(&open, &a, &recipient), vec![CLOSE, 0]),
        ("VerifySealed, empty", env.verify_ix(&sealed, 5), vec![VERIFY_SEALED]),
        ("VerifySealed, 2 bytes", env.verify_ix(&sealed, 5), vec![VERIFY_SEALED, 5, 0]),
    ];
    for (name, ix, data) in cases {
        let ix = Instruction { data, ..ix };
        expect(&env.send(&[ix], &[&authority]), BAD_DATA, name);
    }
    // VerifyRaw with the right length passes on the raw proof, so the length is what was refused.
    let raw_account = Address::new_unique();
    env.put(raw_account, env.program, proof.clone());
    let mut raw = env.verify_ix(&raw_account, 5);
    raw.data = vec![VERIFY_RAW, 5];
    expect_ok(&env.send(&[raw.clone()], &[]), "VerifyRaw [0, 5]");
    raw.data.push(0);
    expect(&env.send(&[raw], &[]), BAD_DATA, "VerifyRaw, 2 bytes, raw proof");

    for (name, len) in [("InitBuffer, 3 bytes", 3), ("InitBuffer, 5 bytes", 5)] {
        let buffer = created_not_initialised(&mut env, 16);
        let mut init = env.init_ix(&buffer.pubkey(), &a, 16);
        init.data.resize(1 + len, 0);
        expect(&env.send(&[init], &[&buffer, &authority]), BAD_DATA, name);
        assert!(env.data(&buffer.pubkey()).iter().all(|&b| b == 0));
    }

    // An empty chunk is the library's rule, not a length error.
    let out = env.send(&[env.write_ix(&open, &a, 0, &[])], &[&authority]);
    expect(&out, EMPTY_CHUNK, "Write, empty chunk");
    assert_eq!(env.data(&open), open_bytes(&a, 16));
}

#[test]
fn unknown_tag_is_refused() {
    let mut env = Env::new();
    let authority = Keypair::new();
    let open = env.open_buffer(&authority, 16);
    for tag in [6u8, 7, 255] {
        let ix = env.ix(vec![tag], vec![AccountMeta::new(open, false)]);
        expect(&env.send(&[ix], &[]), BAD_DATA, &format!("tag {tag}"));
    }
}

#[test]
fn wrong_account_count_is_refused_for_every_tag() {
    let mut env = Env::verifying();
    let authority = env.payer.insecure_clone();
    let a = authority.pubkey();
    let proof = load_fixture(LOG5);
    let sealed = Address::new_unique();
    env.put(sealed, env.program, sealed_bytes(&a, &proof));
    let open = env.open_buffer(&authority, 16);
    let recipient = Address::new_unique();
    let raw_account = Address::new_unique();
    env.put(raw_account, env.program, proof.clone());
    let mut raw = env.verify_ix(&raw_account, 5);
    raw.data = vec![VERIFY_RAW, 5];

    let buffer = created_not_initialised(&mut env, 16);
    let cases = [
        ("VerifyRaw", raw),
        ("InitBuffer", env.init_ix(&buffer.pubkey(), &a, 16)),
        ("Write", env.write_ix(&open, &a, 0, &[1])),
        ("Seal", env.seal_ix(&open, &a)),
        ("CloseBuffer", env.close_ix(&open, &a, &recipient)),
        ("VerifySealed", env.verify_ix(&sealed, 5)),
    ];
    for (name, ix) in cases {
        let mut fewer = ix.clone();
        fewer.accounts.pop();
        let signers: Vec<&Keypair> = if name == "InitBuffer" { vec![&buffer, &authority] } else { vec![&authority] };
        let fewer_signers: Vec<&Keypair> = if name == "InitBuffer" { vec![&buffer] } else { vec![] };
        expect(&env.send(&[fewer], &fewer_signers), BAD_ACCOUNTS, &format!("{name}, one account fewer"));
        let mut more = ix.clone();
        more.accounts.push(AccountMeta::new_readonly(Address::new_unique(), false));
        expect(&env.send(&[more], &signers), BAD_ACCOUNTS, &format!("{name}, one account more"));
    }
    // The same accounts without the extra one are accepted, so the count is what was refused.
    assert!(env.data(&buffer.pubkey()).iter().all(|&b| b == 0));
    expect_ok(&env.send(&[env.init_ix(&buffer.pubkey(), &a, 16)], &[&buffer, &authority]), "InitBuffer");
}

// 4. A sealed buffer cannot change.

#[test]
fn sealed_buffer_cannot_change() {
    let mut env = Env::new();
    let authority = env.payer.insecure_clone();
    let a = authority.pubkey();
    let stranger = Keypair::new();
    let s = stranger.pubkey();
    let proof = load_fixture(LOG5);
    let buffer = Keypair::new();
    let b = buffer.pubkey();
    expect_ok(&env.create_and_init(&buffer, &authority, proof.len() as u32), "create and init");
    env.write_all(&b, &authority, &in_order(&proof, 1000));
    expect_ok(&env.seal(&b, &authority), "seal");
    let frozen = env.data(&b);
    let lamports = env.lamports(&b);
    let last = proof.len() as u32 - 1;

    let attempts: Vec<(&str, Instruction, Vec<&Keypair>, u32)> = vec![
        ("Write at 0", env.write_ix(&b, &a, 0, &[!proof[0]]), vec![], NOT_OPEN),
        ("Write at the last byte", env.write_ix(&b, &a, last, &[!proof[last as usize]]), vec![], NOT_OPEN),
        ("Write by a stranger", env.write_ix(&b, &s, 0, &[!proof[0]]), vec![&stranger], NOT_OPEN),
        ("Seal again", env.seal_ix(&b, &a), vec![], NOT_OPEN),
        ("Seal by a stranger", env.seal_ix(&b, &s), vec![&stranger], NOT_OPEN),
        ("InitBuffer again", env.init_ix(&b, &a, proof.len() as u32), vec![&buffer], NOT_ZEROED),
        ("CloseBuffer by a stranger", env.close_ix(&b, &s, &s), vec![&stranger], WRONG_SIGNER),
        ("CloseBuffer to itself", env.close_ix(&b, &a, &b), vec![], BAD_RECIPIENT),
    ];
    for (name, ix, signers, code) in attempts {
        expect(&env.send(&[ix], &signers), code, name);
        assert_eq!(env.data(&b), frozen, "{name}: sealed bytes changed");
        assert_eq!(env.lamports(&b), lamports, "{name}: lamports changed");
    }
}

// 5. Measurements.

#[test]
fn upload_measurements() {
    let mut env = Env::new();
    let authority = env.payer.insecure_clone();
    let a = authority.pubkey();

    let chunk = max_chunk(&mut env);
    println!("upload measure: largest Write chunk in one {PACKET}-byte transaction = {chunk} bytes (authority pays the fee)");

    let mut sealed_at_log5 = None;
    for total_len in [LOG5_LEN as u32, LOG10_LEN as u32] {
        let buffer = Keypair::new();
        let b = buffer.pubkey();
        let out = env.create_and_init(&buffer, &authority, total_len);
        expect_ok(&out, "create and init");
        println!(
            "upload measure: InitBuffer at {} account bytes = {} CU (create + init tx {} CU)",
            HEADER_LEN + total_len as usize,
            program_cu(&out.logs, &env.program),
            out.cu
        );
        if total_len == LOG5_LEN as u32 {
            let tx = env.tx(&[env.write_ix(&b, &a, 0, &vec![0xab; chunk])], &[]);
            assert_eq!(wire_len(&tx), PACKET);
            let out = env.send_tx(tx);
            expect_ok(&out, "write");
            println!("upload measure: one Write of {chunk} bytes = {} CU", program_cu(&out.logs, &env.program));
        }
        let out = env.seal(&b, &authority);
        expect_ok(&out, "seal");
        println!(
            "upload measure: Seal at {} account bytes = {} CU",
            HEADER_LEN + total_len as usize,
            program_cu(&out.logs, &env.program)
        );
        sealed_at_log5.get_or_insert(b);
    }

    let b = sealed_at_log5.unwrap();
    let out = env.send(&[env.close_ix(&b, &a, &Address::new_unique())], &[&authority]);
    expect_ok(&out, "close");
    println!("upload measure: CloseBuffer at {} account bytes = {} CU", HEADER_LEN + LOG5_LEN, program_cu(&out.logs, &env.program));

    // InitBuffer at MAX_PROOF_LEN in one transaction of at most 1.4M CU.
    let fits = |env: &mut Env, total_len: u32| {
        let out = env.create_and_init(&Keypair::new(), &authority, total_len);
        (out.ok, out.cu, out.err)
    };
    let (ok, cu, err) = fits(&mut env, MAX_PROOF_LEN);
    println!("upload measure: create + InitBuffer at MAX_PROOF_LEN ({MAX_PROOF_LEN}) fits one transaction = {ok} (tx CU {cu}, err {err:?})");
    if !ok {
        let (mut lo, mut hi) = (LOG10_LEN as u32, MAX_PROOF_LEN);
        assert!(fits(&mut env, lo).0);
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            if fits(&mut env, mid).0 { lo = mid } else { hi = mid }
        }
        println!("upload measure: largest total_len whose create + InitBuffer fits 1.4M CU = {lo} (account {} bytes)", HEADER_LEN + lo as usize);
    }
}

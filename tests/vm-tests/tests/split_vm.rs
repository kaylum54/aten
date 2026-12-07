//! Step 0.4d: a sealed proof verified step by step into a state account, in LiteSVM against
//! `target/deploy/aten.so`, every step at the real limits (1,400,000 CU, 256 KiB heap).

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::PathBuf;

use aten_buffer::HEADER_LEN as BUF_HEADER_LEN;
use aten_verifier::split::{self, Plan};
use aten_verifier::{ProofShape, Verdict, WideFibonacciStatement, decode_checked, proof_hash, verify};
use aten_vstate::{
    Binding, HEADER_LEN as ST_HEADER_LEN, NEXT_STEP_AT, N_STEPS_AT, STATUS_AT, VERSION_AT,
};
use bincode::Options;
use litesvm::LiteSVM;
use solana_account::Account;
use solana_address::Address;
use solana_compute_budget_interface::ComputeBudgetInstruction;
use solana_instruction::{AccountMeta, Instruction};
use solana_instruction_error::InstructionError;
use solana_keypair::Keypair;
use solana_message::Message;
use solana_native_token::LAMPORTS_PER_SOL;
use solana_signer::Signer;
use solana_transaction::Transaction;
use solana_transaction_error::TransactionError;
use stwo::core::fields::cm31::CM31;
use stwo::core::fields::m31::{M31, P};
use stwo::core::fields::qm31::{QM31, SecureField};
use stwo::core::proof::StarkProof;
use stwo::core::vcs::keccak256_hash::Keccak256Hash;
use stwo::core::vcs_lifted::keccak256_merkle::Keccak256MerkleHasher;
use stwo::core::vcs_lifted::verifier::MerkleDecommitmentLifted;

const STEP_CU: u32 = 1_400_000;
const STEP_HEAP: u32 = 256 * 1024;
const CHUNK: usize = 1023;
const SYSTEM: Address = Address::new_from_array([0; 32]);
const LOG5: &str = "wide_fib_cairo_log5.bincode";
const LOG10: &str = "wide_fib_cairo_defaults.bincode";
const LOG14: &str = "wide_fib_cairo_log14.bincode";

// Instruction tags.
const INIT: u8 = 1;
const WRITE: u8 = 2;
const SEAL: u8 = 3;
const CLOSE_BUFFER: u8 = 4;
const BEGIN: u8 = 6;
const STEP: u8 = 7;
const CLOSE_STATE: u8 = 8;

// Status bytes of the state account.
const IN_PROGRESS: u8 = 1;
const ACCEPTED: u8 = 2;

// Error codes the program must return, written out here as the specification.
const NOT_SEALED: u32 = 107;
const NOT_OWNED: u32 = 200;
const MISSING_SIGNER: u32 = 201;
const BAD_RECIPIENT: u32 = 202;
const BAD_DATA: u32 = 204;
const BAD_ACCOUNTS: u32 = 205;
const VERDICT_MISMATCH: u32 = 220;
const ST_NOT_ZEROED: u32 = 300;
const ST_BAD_LENGTH: u32 = 301;
const ST_BAD_TAG: u32 = 302;
const ST_BAD_VERSION: u32 = 303;
const ST_BAD_STATUS: u32 = 304;
const ST_WRONG_STEP_COUNT: u32 = 306;
const ST_BAD_NEXT_STEP: u32 = 307;
const ST_NOT_IN_PROGRESS: u32 = 308;
const ST_WRONG_STEP: u32 = 310;
const ST_WRONG_BINDING: u32 = 311;
const ST_WRONG_SIGNER: u32 = 312;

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

fn hex32(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn u16_at(data: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([data[at], data[at + 1]])
}

/// A fixture with its production plan.
struct Fx {
    log_n: u8,
    proof: Vec<u8>,
    plan: Plan<WideFibonacciStatement>,
    expected_len: usize,
    n_steps: u16,
}

fn fx(name: &str, log_n: u8) -> Fx {
    let plan = split::plan(&WideFibonacciStatement::new(u32::from(log_n)).unwrap()).unwrap();
    Fx {
        log_n,
        proof: load_fixture(name),
        expected_len: ST_HEADER_LEN + plan.payload_len(),
        n_steps: plan.n_steps(),
        plan,
    }
}

/// The split path run natively with the syscall hasher: the verdict of its last step.
fn native_split(f: &Fx) -> Verdict {
    let mut payload = vec![0u8; f.plan.payload_len()];
    for i in 0..f.n_steps {
        let out = split::step_syscall(&f.plan, i, &f.proof, &mut payload).expect("native split step");
        if i + 1 == f.n_steps {
            return out.expect("last step returns a verdict");
        }
        assert!(out.is_none());
    }
    unreachable!()
}

/// A buffer holding `proof`, sealed with its Keccak-256 by `authority`.
fn sealed_bytes(authority: &Address, proof: &[u8]) -> Vec<u8> {
    let mut d = vec![0; BUF_HEADER_LEN + proof.len()];
    aten_buffer::init(&mut d, authority.as_array(), proof.len() as u32).unwrap();
    aten_buffer::write(&mut d, authority.as_array(), 0, proof).unwrap();
    aten_buffer::seal(&mut d, authority.as_array(), proof_hash).unwrap();
    d
}

/// The state `begin` writes for `f`'s proof in `buffer`, for headers no instruction can produce.
fn begun_state(f: &Fx, buffer: &Address, creator: &Address) -> Vec<u8> {
    let binding = Binding {
        buffer: *buffer.as_array(),
        proof_hash: proof_hash(&f.proof),
        statement_id: f.plan.statement_id(),
        config_id: f.plan.config_id(),
    };
    let mut d = vec![0; f.expected_len];
    aten_vstate::begin(&mut d, f.expected_len, f.n_steps, creator.as_array(), &binding).unwrap();
    d
}

struct Out {
    ok: bool,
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

fn custom_code(out: &Out) -> Option<u32> {
    match &out.err {
        Some(TransactionError::InstructionError(_, InstructionError::Custom(c))) => Some(*c),
        _ => None,
    }
}

/// Compute units the program consumed, from its `consumed N of M` log line.
fn program_cu(logs: &[String], program: &Address) -> u64 {
    let prefix = format!("Program {program} consumed ");
    let line = logs
        .iter()
        .find(|l| l.starts_with(&prefix))
        .unwrap_or_else(|| panic!("no `{prefix}` line in\n{}", logs.join("\n")));
    line[prefix.len()..].split(' ').next().unwrap().parse().unwrap()
}

fn heap_peak(logs: &[String]) -> usize {
    let line = logs.iter().find_map(|l| l.split("aten heap: peak_bump=").nth(1)).expect("heap log line");
    line.split(' ').next().unwrap().parse().unwrap()
}

/// The real per-transaction limits, set by every step and begin transaction.
fn limits() -> [Instruction; 2] {
    [
        ComputeBudgetInstruction::set_compute_unit_limit(STEP_CU),
        ComputeBudgetInstruction::request_heap_frame(STEP_HEAP),
    ]
}

struct Env {
    svm: LiteSVM,
    program: Address,
    payer: Keypair,
}

impl Env {
    /// Real limits: no test raises them.
    fn new() -> Self {
        let mut svm = LiteSVM::new();
        let program = Address::new_unique();
        svm.add_program(program, &load_so()).expect("add_program failed");
        let payer = Keypair::new();
        svm.airdrop(&payer.pubkey(), 10_000 * LAMPORTS_PER_SOL).unwrap();
        Self { svm, program, payer }
    }

    /// Paid by `payer`, signed also by `signers` (duplicates of the payer dropped).
    fn send_from(&mut self, payer: &Keypair, ixs: &[Instruction], signers: &[&Keypair]) -> Out {
        // A fresh blockhash per transaction, so a repeated instruction is not a repeated signature.
        self.svm.expire_blockhash();
        let mut keys = vec![payer];
        for s in signers {
            if !keys.iter().any(|k| k.pubkey() == s.pubkey()) {
                keys.push(*s);
            }
        }
        let tx = Transaction::new(&keys, Message::new(ixs, Some(&payer.pubkey())), self.svm.latest_blockhash());
        match self.svm.send_transaction(tx) {
            Ok(m) => Out { ok: true, err: None, logs: m.logs },
            Err(f) => Out { ok: false, err: Some(f.err), logs: f.meta.logs },
        }
    }

    fn send(&mut self, ixs: &[Instruction], signers: &[&Keypair]) -> Out {
        let payer = self.payer.insecure_clone();
        self.send_from(&payer, ixs, signers)
    }

    fn data(&self, address: &Address) -> Vec<u8> {
        self.svm.get_account(address).expect("account exists").data
    }

    fn lamports(&self, address: &Address) -> u64 {
        self.svm.get_balance(address).unwrap_or(0)
    }

    /// Plants a rent-exempt account directly, for owners and headers no instruction can produce.
    fn put(&mut self, address: Address, owner: Address, data: Vec<u8>) {
        let lamports = self.svm.minimum_balance_for_rent_exemption(data.len());
        let account = Account { lamports, data, owner, executable: false, rent_epoch: 0 };
        self.svm.set_account(address, account).unwrap();
    }

    /// A sealed buffer holding `proof`, authority the payer, planted at a new address.
    fn plant_sealed(&mut self, proof: &[u8]) -> Address {
        let address = Address::new_unique();
        let data = sealed_bytes(&self.payer.pubkey(), proof);
        self.put(address, self.program, data);
        address
    }

    fn ix(&self, data: Vec<u8>, accounts: Vec<AccountMeta>) -> Instruction {
        Instruction { program_id: self.program, accounts, data }
    }

    /// System `CreateAccount` of `space` bytes owned by the program, paid by the payer.
    fn create_ix(&self, address: &Address, space: usize) -> Instruction {
        let lamports = self.svm.minimum_balance_for_rent_exemption(space);
        let mut data = 0u32.to_le_bytes().to_vec();
        data.extend(lamports.to_le_bytes());
        data.extend((space as u64).to_le_bytes());
        data.extend(self.program.as_array());
        let accounts = vec![AccountMeta::new(self.payer.pubkey(), true), AccountMeta::new(*address, true)];
        Instruction { program_id: SYSTEM, accounts, data }
    }

    /// System `Transfer` of `lamports` from the payer.
    fn transfer_ix(&self, to: &Address, lamports: u64) -> Instruction {
        let mut data = 2u32.to_le_bytes().to_vec();
        data.extend(lamports.to_le_bytes());
        let accounts = vec![AccountMeta::new(self.payer.pubkey(), true), AccountMeta::new(*to, false)];
        Instruction { program_id: SYSTEM, accounts, data }
    }

    fn begin_ix(&self, state: &Address, buffer: &Address, creator: &Address, log_n: u8) -> Instruction {
        self.ix(
            vec![BEGIN, log_n],
            vec![
                AccountMeta::new(*state, true),
                AccountMeta::new_readonly(*buffer, false),
                AccountMeta::new_readonly(*creator, true),
            ],
        )
    }

    fn step_ix(&self, state: &Address, buffer: &Address, log_n: u8, index: u16) -> Instruction {
        let [lo, hi] = index.to_le_bytes();
        self.ix(
            vec![STEP, log_n, lo, hi],
            vec![AccountMeta::new(*state, false), AccountMeta::new_readonly(*buffer, false)],
        )
    }

    fn close_state_ix(&self, state: &Address, creator: &Address, recipient: &Address) -> Instruction {
        self.ix(
            vec![CLOSE_STATE],
            vec![
                AccountMeta::new(*state, false),
                AccountMeta::new_readonly(*creator, true),
                AccountMeta::new(*recipient, false),
            ],
        )
    }

    fn close_buffer_ix(&self, buffer: &Address, authority: &Address, recipient: &Address) -> Instruction {
        self.ix(
            vec![CLOSE_BUFFER],
            vec![
                AccountMeta::new(*buffer, false),
                AccountMeta::new_readonly(*authority, true),
                AccountMeta::new(*recipient, false),
            ],
        )
    }

    /// System `CreateAccount` of `space` bytes and BeginVerify in one transaction.
    fn begin_sized(&mut self, state: &Keypair, buffer: &Address, creator: &Keypair, log_n: u8, space: usize) -> Out {
        let s = state.pubkey();
        let [cu, heap] = limits();
        let ixs = [cu, heap, self.create_ix(&s, space), self.begin_ix(&s, buffer, &creator.pubkey(), log_n)];
        self.send(&ixs, &[state, creator])
    }

    fn begin(&mut self, state: &Keypair, buffer: &Address, creator: &Keypair, f: &Fx) -> Out {
        self.begin_sized(state, buffer, creator, f.log_n, f.expected_len)
    }

    fn step(&mut self, state: &Address, buffer: &Address, log_n: u8, index: u16) -> Out {
        let [cu, heap] = limits();
        let ixs = [cu, heap, self.step_ix(state, buffer, log_n, index)];
        self.send(&ixs, &[])
    }

    /// Uploads `proof` through InitBuffer, Write and Seal, authority the payer. Returns the transaction count.
    fn upload(&mut self, buffer: &Keypair, proof: &[u8]) -> usize {
        let b = buffer.pubkey();
        let a = self.payer.pubkey();
        let mut init = vec![INIT];
        init.extend((proof.len() as u32).to_le_bytes());
        let init = self.ix(init, vec![AccountMeta::new(b, true), AccountMeta::new_readonly(a, true)]);
        let ixs = [
            ComputeBudgetInstruction::set_compute_unit_limit(STEP_CU),
            self.create_ix(&b, BUF_HEADER_LEN + proof.len()),
            init,
        ];
        expect_ok(&self.send(&ixs, &[buffer]), "create and init buffer");
        for (i, chunk) in proof.chunks(CHUNK).enumerate() {
            let mut data = vec![WRITE];
            data.extend(((i * CHUNK) as u32).to_le_bytes());
            data.extend(chunk);
            let ix = self.ix(data, vec![AccountMeta::new(b, false), AccountMeta::new_readonly(a, true)]);
            expect_ok(&self.send(&[ix], &[]), "write");
        }
        let seal = self.ix(vec![SEAL], vec![AccountMeta::new(b, false), AccountMeta::new_readonly(a, true)]);
        expect_ok(&self.send(&[seal], &[]), "seal");
        2 + proof.chunks(CHUNK).count()
    }

    /// Runs every remaining step from `from`, each in its own transaction, and returns the last outcome.
    fn run_steps(&mut self, state: &Address, buffer: &Address, f: &Fx, from: u16) -> Out {
        let mut last = None;
        for i in from..f.n_steps {
            let out = self.step(state, buffer, f.log_n, i);
            expect_ok(&out, &format!("step {i}"));
            last = Some(out);
        }
        last.expect("at least one step")
    }
}

// 1. The whole path.

fn whole_path(name: &str, log_n: u8) {
    let f = fx(name, log_n);
    let stmt = WideFibonacciStatement::new(u32::from(log_n)).unwrap();
    let native = native_split(&f);
    match verify(&f.proof, &stmt) {
        Ok(v) => assert_eq!(v, native, "split and one-transaction verdicts differ"),
        // The one fixture over the one-transaction decode budget (testkit::OVER_BUDGET), code 16.
        Err(e) if name == LOG14 && e.error_code() == 16 => println!("{name}: one-transaction verify returns code 16"),
        Err(e) => panic!("{name}: native verify rejects with code {}", e.error_code()),
    }

    let mut env = Env::new();
    let buffer = Keypair::new();
    let b = buffer.pubkey();
    let mut txs = env.upload(&buffer, &f.proof);
    let creator = Keypair::new();
    let state = Keypair::new();
    let s = state.pubkey();
    expect_ok(&env.begin(&state, &b, &creator, &f), "begin");
    txs += 1;

    println!("{name}: {} steps, state account {} bytes", f.n_steps, f.expected_len);
    let (mut total, mut largest) = (0u64, (0u64, 0u16));
    for i in 0..f.n_steps {
        let out = env.step(&s, &b, log_n, i);
        expect_ok(&out, &format!("{name} step {i}"));
        txs += 1;
        let cu = program_cu(&out.logs, &env.program);
        let heap = heap_peak(&out.logs);
        total += cu;
        if cu > largest.0 {
            largest = (cu, i);
        }
        println!("  step {i:>2} {:<40} cu={cu:>9} heap_peak={heap:>7}", format!("{:?}", f.plan.step_kind(i).unwrap()));
        let marker = format!("Program log: aten step {i}/{}", f.n_steps);
        assert!(out.logs.iter().any(|l| l == &marker), "no `{marker}`");
        let accepted_lines = out.logs.iter().filter(|l| l.contains("aten accepted")).count();
        assert_eq!(accepted_lines, usize::from(i + 1 == f.n_steps), "step {i}: accepted lines");
        if i + 1 == f.n_steps {
            let line = format!(
                "Program log: aten accepted: state={} buffer={} proof_hash={} statement_id={} config_id={}",
                hex32(s.as_array()),
                hex32(b.as_array()),
                hex32(native.proof_hash()),
                hex32(native.statement_id()),
                hex32(native.config_id()),
            );
            assert!(out.logs.iter().any(|l| l == &line), "no `{line}`");
        }
    }
    let data = env.data(&s);
    assert_eq!(data[STATUS_AT], ACCEPTED);
    let v = aten_vstate::accepted(&data, f.expected_len, f.n_steps).expect("state reads as Accepted");
    assert_eq!(&v.proof_hash(), native.proof_hash());
    assert_eq!(&v.statement_id(), native.statement_id());
    assert_eq!(&v.config_id(), native.config_id());
    assert_eq!(&v.proof_hash(), &proof_hash(&f.proof));
    println!(
        "{name}: total {total} CU over {} steps, largest step {} at {} CU, {txs} transactions including upload",
        f.n_steps, largest.1, largest.0
    );
}

#[test]
fn split_path_accepts_cairo_log5() {
    whole_path(LOG5, 5);
}

#[test]
fn split_path_accepts_cairo_defaults() {
    whole_path(LOG10, 10);
}

#[test]
fn split_path_accepts_cairo_log14() {
    whole_path(LOG14, 14);
}

// 2. Interleavings.

#[test]
fn out_of_order_repeated_and_late_steps_are_refused() {
    let f = fx(LOG5, 5);
    let mut env = Env::new();
    let buffer = env.plant_sealed(&f.proof);
    let creator = Keypair::new();
    let state = Keypair::new();
    let s = state.pubkey();
    expect_ok(&env.begin(&state, &buffer, &creator, &f), "begin");
    let refused = |env: &mut Env, index: u16, code: u32, ctx: &str| {
        let before = env.data(&s);
        expect(&env.step(&s, &buffer, 5, index), code, ctx);
        assert_eq!(env.data(&s), before, "{ctx}: state changed");
    };
    refused(&mut env, 1, ST_WRONG_STEP, "step 1 before step 0");
    expect_ok(&env.step(&s, &buffer, 5, 0), "step 0");
    refused(&mut env, 0, ST_WRONG_STEP, "step 0 repeated");
    refused(&mut env, 2, ST_WRONG_STEP, "step 2 before step 1");
    env.run_steps(&s, &buffer, &f, 1);
    for index in [f.n_steps - 1, 0, f.n_steps] {
        let ctx = format!("step {index} after Accepted");
        refused(&mut env, index, ST_NOT_IN_PROGRESS, ctx.as_str());
    }
}

#[test]
fn steps_from_different_fee_payers_reach_accepted() {
    let f = fx(LOG5, 5);
    let mut env = Env::new();
    let buffer = env.plant_sealed(&f.proof);
    let creator = Keypair::new();
    let state = Keypair::new();
    let s = state.pubkey();
    expect_ok(&env.begin(&state, &buffer, &creator, &f), "begin");
    for i in 0..f.n_steps {
        let payer = Keypair::new();
        env.svm.airdrop(&payer.pubkey(), LAMPORTS_PER_SOL).unwrap();
        let [cu, heap] = limits();
        let ixs = [cu, heap, env.step_ix(&s, &buffer, 5, i)];
        expect_ok(&env.send_from(&payer, &ixs, &[]), &format!("step {i} from its own payer"));
    }
    assert_eq!(env.data(&s)[STATUS_AT], ACCEPTED);
}

#[test]
fn random_step_sequences_match_the_model() {
    let f = fx(LOG5, 5);
    let n = f.n_steps;
    let mut env = Env::new();
    let buffer = env.plant_sealed(&f.proof);
    let creator = env.payer.insecure_clone();
    let mut rng = 0x5eed_0004_d000_0001u64;
    let mut next = move || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
    let (mut runs_accepted, mut steps_ok, mut steps_refused, mut txs) = (0u32, 0u32, 0u32, 0u32);
    for seq in 0..2000u32 {
        let state = Keypair::new();
        let s = state.pubkey();
        expect_ok(&env.begin(&state, &buffer, &creator, &f), "begin");
        // One sequence in eight mostly follows the counter, so some reach Accepted and go past it.
        let careful = seq % 8 == 0;
        let len = if careful { u64::from(n) + 3 } else { 1 + next() % 6 };
        let mut model = 0u16;
        for _ in 0..len {
            let threshold = if careful { 95 } else { 60 };
            let follow = next() % 100 < threshold;
            let index = if follow { model } else { (next() % (u64::from(n) + 2)) as u16 };
            let before = env.data(&s);
            let out = env.step(&s, &buffer, 5, index);
            txs += 1;
            let ctx = format!("sequence {seq}, step {index}, model at {model}");
            if model < n && index == model {
                expect_ok(&out, &ctx);
                model += 1;
                steps_ok += 1;
            } else {
                expect(&out, if model == n { ST_NOT_IN_PROGRESS } else { ST_WRONG_STEP }, &ctx);
                assert_eq!(env.data(&s), before, "{ctx}: refused step changed the state");
                steps_refused += 1;
            }
            let data = env.data(&s);
            assert_eq!(u16_at(&data, NEXT_STEP_AT), model, "{ctx}: counter");
            assert_eq!(data[STATUS_AT], if model == n { ACCEPTED } else { IN_PROGRESS }, "{ctx}: status");
        }
        runs_accepted += u32::from(model == n);
        // Recover the rent so 2,000 states do not pile up.
        let close = env.close_state_ix(&s, &creator.pubkey(), &creator.pubkey());
        expect_ok(&env.send(&[close], &[&creator]), "close state");
    }
    println!(
        "model: 2000 sequences, {txs} step transactions, {steps_ok} accepted steps, {steps_refused} refused, {runs_accepted} sequences reached Accepted"
    );
    assert!(runs_accepted > 0 && steps_refused > 0);
}

// 3. Rejection: the differential set of `aten_vm.rs::native_and_vm_agree_on_220_mutants`.

// Copied unchanged from tests/vm-tests/tests/aten_vm.rs (which this step may not edit).
fn serialize_fixint(proof: &StarkProof<Keccak256MerkleHasher>) -> Vec<u8> {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .serialize(proof)
        .expect("re-serialization must succeed")
}

fn decode_fixint(bytes: &[u8]) -> StarkProof<Keccak256MerkleHasher> {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .reject_trailing_bytes()
        .deserialize(bytes)
        .expect("fixture must decode")
}

fn make_qm31_with_bad_limb(limb_idx: usize, bad_val: u32) -> SecureField {
    let mut limbs = [0u32; 4];
    limbs[limb_idx] = bad_val;
    QM31(
        CM31(M31(limbs[0]), M31(limbs[1])),
        CM31(M31(limbs[2]), M31(limbs[3])),
    )
}

fn mutate_oods_pow(proof_bytes: &[u8]) -> Vec<u8> {
    let mut proof = decode_fixint(proof_bytes);
    proof.0.oods_proof_of_work ^= 1;
    serialize_fixint(&proof)
}

fn mutate_commitment_root(proof_bytes: &[u8]) -> Vec<u8> {
    let mut proof = decode_fixint(proof_bytes);
    proof.0.commitments[1].0[0] ^= 0x01;
    serialize_fixint(&proof)
}

fn mutate_fri_pow(proof_bytes: &[u8]) -> Vec<u8> {
    let mut proof = decode_fixint(proof_bytes);
    proof.0.fri_proof.proof_of_work ^= 1;
    serialize_fixint(&proof)
}

fn mutate_merkle_witness(proof_bytes: &[u8]) -> Vec<u8> {
    let mut proof = decode_fixint(proof_bytes);
    proof.0.decommitments[1].hash_witness[0].0[0] ^= 0x01;
    serialize_fixint(&proof)
}

fn build_rule_cases(
    valid_bytes: &[u8],
    shape: &ProofShape,
) -> Vec<(&'static str, Vec<u8>, u8, u32)> {
    let base = decode_checked::<Keccak256MerkleHasher>(valid_bytes, shape)
        .expect("base fixture must pass decode_checked");
    let mut cases: Vec<(&'static str, Vec<u8>, u8, u32)> = Vec::new();

    // Code 1: Decode (trailing byte & truncated proof).
    let mut trailing = valid_bytes.to_vec();
    trailing.push(0x00);
    cases.push(("rule_trailing_byte", trailing, 5, 1));
    cases.push((
        "rule_truncated",
        valid_bytes[..valid_bytes.len() / 2].to_vec(),
        5,
        1,
    ));

    // Code 2: ConfigMismatch (pow_bits altered; n_queries altered).
    let mut bad_pow_cfg = base.clone();
    bad_pow_cfg.0.config.fri_params.pow_bits = 0;
    cases.push(("rule_config_pow0", serialize_fixint(&bad_pow_cfg), 5, 2));
    let mut bad_q_cfg = base.clone();
    bad_q_cfg.0.config.fri_params.n_queries += 1;
    cases.push(("rule_config_nqueries", serialize_fixint(&bad_q_cfg), 5, 2));

    // Code 3: CommitmentCountMismatch (D1 row 3: extra root inserted before last).
    let mut extra_root = base.clone();
    extra_root
        .0
        .commitments
        .0
        .insert(1, Keccak256Hash([0xAB; 32]));
    cases.push((
        "rule_extra_commitment_root",
        serialize_fixint(&extra_root),
        5,
        3,
    ));

    // Code 4: Verify (cryptographic/binding checks).
    cases.push(("rule_verify_oods_pow", mutate_oods_pow(valid_bytes), 5, 4));
    cases.push((
        "rule_verify_commitment_root",
        mutate_commitment_root(valid_bytes),
        5,
        4,
    ));
    cases.push(("rule_verify_fri_pow", mutate_fri_pow(valid_bytes), 5, 4));
    cases.push((
        "rule_verify_merkle_witness",
        mutate_merkle_witness(valid_bytes),
        5,
        4,
    ));

    // Code 5: InvalidStatement (log_n_rows out of [4, 14] per D7).
    cases.push(("rule_invalid_statement_0", valid_bytes.to_vec(), 0, 5));
    cases.push(("rule_invalid_statement_3", valid_bytes.to_vec(), 3, 5));
    cases.push(("rule_invalid_statement_15", valid_bytes.to_vec(), 15, 5));

    // Code 6: ProofTooLarge.
    cases.push((
        "rule_proof_too_large",
        vec![0u8; shape.max_proof_bytes() + 1],
        5,
        6,
    ));

    // Code 7: SampledValuesShapeMismatch (extra column; extra mask point; Astra 12,000-col OOM case).
    let mut sv_extra_col = base.clone();
    sv_extra_col.0.sampled_values.0[1].push(vec![SecureField::from_u32_unchecked(1, 0, 0, 0)]);
    cases.push((
        "rule_sampled_values_extra_col",
        serialize_fixint(&sv_extra_col),
        5,
        7,
    ));
    let mut sv_extra_pt = base.clone();
    sv_extra_pt.0.sampled_values.0[1][0].push(SecureField::from_u32_unchecked(2, 0, 0, 0));
    cases.push((
        "rule_sampled_values_extra_mask_pt",
        serialize_fixint(&sv_extra_pt),
        5,
        7,
    ));
    // Review E finding 2: byte 152 (`sampled_values[0].len()`) set to 12,000 with 12,000 empty
    // vectors inserted (119,788 bytes <= 162,304 cap). Must fail with Custom(7) before allocation,
    // never abort with OOM.
    assert_eq!(
        u64::from_le_bytes(valid_bytes[152..160].try_into().unwrap()),
        0
    );
    let mut astra_12000 = Vec::with_capacity(valid_bytes.len() + 12_000 * 8);
    astra_12000.extend_from_slice(&valid_bytes[..152]);
    astra_12000.extend_from_slice(&12_000u64.to_le_bytes());
    astra_12000.resize(astra_12000.len() + 12_000 * 8, 0u8);
    astra_12000.extend_from_slice(&valid_bytes[160..]);
    assert_eq!(astra_12000.len(), 119_788);
    cases.push(("rule_astra_12000_empty_sampled_cols", astra_12000, 5, 7));

    // Code 8: DecommitmentShapeMismatch (pcs/verifier.rs zip_eq panic reproducer).
    let mut extra_decomm = base.clone();
    extra_decomm
        .0
        .decommitments
        .0
        .push(MerkleDecommitmentLifted {
            hash_witness: vec![],
        });
    cases.push((
        "rule_decommitment_zip_eq_panic",
        serialize_fixint(&extra_decomm),
        5,
        8,
    ));

    // Code 9: QueriedValuesShapeMismatch (extra col; non-uniform query counts across cols).
    let mut qv_extra_col = base.clone();
    let cloned_col = qv_extra_col.0.queried_values.0[1][0].clone();
    qv_extra_col.0.queried_values.0[1].push(cloned_col);
    cases.push((
        "rule_queried_values_extra_col",
        serialize_fixint(&qv_extra_col),
        5,
        9,
    ));
    let mut qv_non_uniform = base.clone();
    qv_non_uniform.0.queried_values.0[1][0].pop();
    cases.push((
        "rule_queried_values_non_uniform",
        serialize_fixint(&qv_non_uniform),
        5,
        9,
    ));

    // Code 10: PreprocessedNotEmpty (non-empty witness & non-empty queried values on tree 0).
    let mut pp_witness = base.clone();
    pp_witness.0.decommitments.0[0]
        .hash_witness
        .push(Keccak256Hash([0x11; 32]));
    cases.push((
        "rule_preprocessed_nonempty_witness",
        serialize_fixint(&pp_witness),
        5,
        10,
    ));
    let mut pp_qv = base.clone();
    pp_qv.0.queried_values.0[0].push(vec![M31(1)]);
    cases.push((
        "rule_preprocessed_nonempty_qv",
        serialize_fixint(&pp_qv),
        5,
        10,
    ));

    // Code 11: FriInnerLayerCountMismatch.
    let mut fri_short = base.clone();
    fri_short.0.fri_proof.inner_layers.pop();
    cases.push((
        "rule_fri_inner_layer_count",
        serialize_fixint(&fri_short),
        5,
        11,
    ));

    // Code 12: LastLayerPolyShapeMismatch (poly/line.rs:146 log_size=64 panic reproducer).
    let mut line_panic = valid_bytes.to_vec();
    let off = line_panic.len() - 8 - 4;
    line_panic[off..off + 4].copy_from_slice(&64u32.to_le_bytes());
    cases.push(("rule_last_layer_log_size_64_panic", line_panic, 5, 12));
    let mut line_bad_log = valid_bytes.to_vec();
    line_bad_log[off..off + 4].copy_from_slice(&1u32.to_le_bytes());
    cases.push(("rule_last_layer_log_size_1", line_bad_log, 5, 12));

    // Code 13: QueryDependentLengthExceeded (empty qv, qv > n_queries, oversized trace witness,
    // oversized FRI first/inner value & hash witnesses — Review E finding 5).
    let cfg = shape.pcs_config();
    let n_queries = cfg.fri_params.n_queries;
    let trace_height = cfg.trace_lifting_log_size as usize;
    let fold_step = cfg.fri_params.fold_step as usize;
    let group_size = 1usize << fold_step;

    let mut qv_empty = base.clone();
    qv_empty.0.queried_values.0[1][0].clear();
    cases.push(("rule_qv_empty", serialize_fixint(&qv_empty), 5, 13));

    let mut qv_over = base.clone();
    qv_over.0.queried_values.0[1][0] = vec![M31(1); n_queries + 1];
    cases.push(("rule_qv_exceeds_n_queries", serialize_fixint(&qv_over), 5, 13));

    let mut trace_hw_over = base.clone();
    trace_hw_over.0.decommitments.0[1].hash_witness =
        vec![Keccak256Hash([0x22; 32]); n_queries * trace_height + 1];
    cases.push((
        "rule_trace_witness_exceeds_bound",
        serialize_fixint(&trace_hw_over),
        5,
        13,
    ));

    let mut fri_w_over = base.clone();
    fri_w_over.0.fri_proof.first_layer.fri_witness =
        vec![SecureField::from_u32_unchecked(1, 0, 0, 0); n_queries * (group_size - 1) + 1];
    cases.push((
        "rule_fri_first_val_exceeds_bound",
        serialize_fixint(&fri_w_over),
        5,
        13,
    ));

    let mut fri_first_hw_over = base.clone();
    fri_first_hw_over
        .0
        .fri_proof
        .first_layer
        .decommitment
        .hash_witness = vec![Keccak256Hash([0x33; 32]); n_queries * group_size * trace_height + 1];
    cases.push((
        "rule_fri_first_hw_exceeds_bound",
        serialize_fixint(&fri_first_hw_over),
        5,
        13,
    ));

    let mut fri_inner_w_over = base.clone();
    fri_inner_w_over.0.fri_proof.inner_layers[0].fri_witness =
        vec![SecureField::from_u32_unchecked(1, 0, 0, 0); n_queries * (group_size - 1) + 1];
    cases.push((
        "rule_fri_inner_val_exceeds_bound",
        serialize_fixint(&fri_inner_w_over),
        5,
        13,
    ));

    let layer0_height = trace_height - fold_step;
    let mut fri_inner_hw_over = base.clone();
    fri_inner_hw_over.0.fri_proof.inner_layers[0]
        .decommitment
        .hash_witness = vec![Keccak256Hash([0x44; 32]); n_queries * group_size * layer0_height + 1];
    cases.push((
        "rule_fri_inner_hw_exceeds_bound",
        serialize_fixint(&fri_inner_hw_over),
        5,
        13,
    ));

    // Code 14: NonCanonicalFieldElement (m31.rs:82,98 panic reproducers across containers & limbs).
    let mut m31_add = base.clone();
    m31_add.0.sampled_values.0[2][0][0] = make_qm31_with_bad_limb(0, P + 7);
    cases.push(("rule_m31_82_add_overflow", serialize_fixint(&m31_add), 5, 14));
    let mut m31_sub = base.clone();
    m31_sub.0.sampled_values.0[1][0][0] = make_qm31_with_bad_limb(3, u32::MAX);
    cases.push(("rule_m31_98_sub_overflow", serialize_fixint(&m31_sub), 5, 14));
    let mut m31_qv = base.clone();
    m31_qv.0.queried_values.0[1][0][0] = M31(P);
    cases.push(("rule_m31_queried_value_p", serialize_fixint(&m31_qv), 5, 14));
    let mut m31_fri = base.clone();
    m31_fri.0.fri_proof.first_layer.fri_witness[0] = make_qm31_with_bad_limb(2, P + 1);
    cases.push(("rule_m31_fri_witness", serialize_fixint(&m31_fri), 5, 14));
    let mut m31_last = valid_bytes.to_vec();
    let coeff_off = m31_last.len() - 8 - 4 - 16;
    m31_last[coeff_off..coeff_off + 4].copy_from_slice(&P.to_le_bytes());
    cases.push(("rule_m31_last_layer_poly", m31_last, 5, 14));

    // Code 15: QueriedValuesCountMismatch (vcs_lifted/verifier.rs:119 panic reproducer).
    let mut short_q = base;
    for tree in &mut short_q.0.queried_values.0[1..] {
        for col in tree {
            col.pop();
        }
    }
    cases.push((
        "rule_vcs_lifted_119_panic",
        serialize_fixint(&short_q),
        5,
        15,
    ));

    cases
}

/// The same mutants, in the same order, as `native_and_vm_agree_on_220_mutants`.
fn differential_mutants(valid_log5: &[u8]) -> Vec<(String, Vec<u8>)> {
    let s5 = WideFibonacciStatement::new(5).unwrap();
    let shape5 = ProofShape::for_default(&s5).unwrap();
    let mut mutants: Vec<(String, Vec<u8>)> = Vec::with_capacity(225);
    let mut rng: u64 = 0xA7E4_0002_0000_0001;
    let next_u64 = |state: &mut u64| -> u64 {
        let mut x = *state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *state = x;
        x
    };
    let len = valid_log5.len();
    for i in 0..180usize {
        let mut m = valid_log5.to_vec();
        let pos = ((i * len) / 180 + (next_u64(&mut rng) as usize % 31)) % len;
        let mask = 1u8 << (next_u64(&mut rng) as u8 & 7);
        m[pos] ^= mask;
        mutants.push((format!("byte_flip_{i:03}_off_{pos}"), m));
    }
    for (name, bytes, log_n, _code) in build_rule_cases(valid_log5, &shape5) {
        if log_n == 5 {
            mutants.push((name.to_string(), bytes));
        }
    }
    for frac in [1usize, 3, 5, 7, 9, 11, 13, 15, 17, 19, 21, 23] {
        let cut = (len * frac) / 24;
        mutants.push((format!("trunc_{frac}_of_24"), valid_log5[..cut].to_vec()));
    }
    assert!(mutants.len() >= 220, "expected >= 220 mutants, got {}", mutants.len());
    mutants
}

#[test]
fn split_path_never_accepts_a_differential_mutant() {
    let f = fx(LOG5, 5);
    let s5 = WideFibonacciStatement::new(5).unwrap();
    let mut mutants = differential_mutants(&f.proof);
    // The 0.4c false-statement proof: a trace that breaks the constraints, proven anyway.
    mutants.push(("false_statement_fixture".to_string(), load_fixture("wide_fib_cairo_log5_false.bincode")));
    let mut env = Env::new();
    let creator = env.payer.insecure_clone();
    let mut by_step: BTreeMap<u16, usize> = BTreeMap::new();
    let mut by_code: BTreeMap<u32, usize> = BTreeMap::new();
    for (label, bytes) in &mutants {
        assert!(verify(bytes, &s5).is_err(), "{label}: native verify accepts");
        let buffer = env.plant_sealed(bytes);
        let state = Keypair::new();
        let s = state.pubkey();
        expect_ok(&env.begin(&state, &buffer, &creator, &f), &format!("{label}: begin"));
        let mut failed = None;
        for i in 0..f.n_steps {
            let out = env.step(&s, &buffer, 5, i);
            assert!(!out.logs.iter().any(|l| l.contains("aten accepted")), "{label}: accepted at step {i}");
            if !out.ok {
                let code = custom_code(&out)
                    .unwrap_or_else(|| panic!("{label}: step {i} failed without a custom code: {:?}", out.err));
                assert!((1..100).contains(&code), "{label}: step {i} returned Custom({code}), not a verifier code");
                failed = Some((i, code));
                break;
            }
        }
        let (i, code) = failed.unwrap_or_else(|| panic!("{label}: every step succeeded"));
        let data = env.data(&s);
        assert_eq!(data[STATUS_AT], IN_PROGRESS, "{label}");
        assert_eq!(u16_at(&data, NEXT_STEP_AT), i, "{label}");
        *by_step.entry(i).or_default() += 1;
        *by_code.entry(code).or_default() += 1;
    }
    println!("rejection: {} mutants, none Accepted", mutants.len());
    for (i, count) in &by_step {
        println!("  failed at step {i:>2} ({:?}): {count}", f.plan.step_kind(*i).unwrap());
    }
    println!("  by verifier code: {by_code:?}");
}

// 4. Binding.

#[test]
fn a_step_on_another_sealed_buffer_is_refused() {
    let f = fx(LOG5, 5);
    let mut env = Env::new();
    let buffer = env.plant_sealed(&f.proof);
    let other = env.plant_sealed(&f.proof);
    let creator = Keypair::new();
    let state = Keypair::new();
    let s = state.pubkey();
    expect_ok(&env.begin(&state, &buffer, &creator, &f), "begin");
    let before = env.data(&s);
    expect(&env.step(&s, &other, 5, 0), ST_WRONG_BINDING, "step 0 on a copy at another address");
    expect_ok(&env.step(&s, &buffer, 5, 0), "step 0");
    let before_1 = env.data(&s);
    assert_ne!(before, before_1);
    expect(&env.step(&s, &other, 5, 1), ST_WRONG_BINDING, "step 1 on a copy at another address");
    assert_eq!(env.data(&s), before_1);
}

#[test]
fn a_step_with_another_log_n_rows_is_refused() {
    let f = fx(LOG5, 5);
    let mut env = Env::new();
    let buffer = env.plant_sealed(&f.proof);
    let creator = Keypair::new();
    let state = Keypair::new();
    let s = state.pubkey();
    expect_ok(&env.begin(&state, &buffer, &creator, &f), "begin");
    let before = env.data(&s);
    // Another statement has another plan, so the state's length is wrong for it.
    assert_ne!(fx(LOG10, 10).expected_len, f.expected_len);
    expect(&env.step(&s, &buffer, 10, 0), ST_BAD_LENGTH, "step 0 with log_n_rows 10");
    assert_eq!(env.data(&s), before);
}

#[test]
fn a_step_after_the_buffer_is_closed_is_refused() {
    let f = fx(LOG5, 5);
    let mut env = Env::new();
    let buffer = env.plant_sealed(&f.proof);
    let creator = Keypair::new();
    let state = Keypair::new();
    let s = state.pubkey();
    expect_ok(&env.begin(&state, &buffer, &creator, &f), "begin");
    expect_ok(&env.step(&s, &buffer, 5, 0), "step 0");
    let a = env.payer.pubkey();
    let close = env.close_buffer_ix(&buffer, &a, &a);
    expect_ok(&env.send(&[close], &[]), "close buffer");
    let before = env.data(&s);
    expect(&env.step(&s, &buffer, 5, 1), NOT_OWNED, "step 1 on a closed buffer");
    assert_eq!(env.data(&s), before);
}

#[test]
fn a_step_on_a_buffer_recreated_with_other_bytes_is_refused() {
    let f = fx(LOG5, 5);
    let mut env = Env::new();
    let buffer = Keypair::new();
    let b = buffer.pubkey();
    env.upload(&buffer, &f.proof);
    let creator = Keypair::new();
    let state = Keypair::new();
    let s = state.pubkey();
    expect_ok(&env.begin(&state, &b, &creator, &f), "begin");
    expect_ok(&env.step(&s, &b, 5, 0), "step 0");
    let a = env.payer.pubkey();
    let close = env.close_buffer_ix(&b, &a, &a);
    expect_ok(&env.send(&[close], &[]), "close buffer");
    let mut other = f.proof.clone();
    let last = other.len() - 1;
    other[last] ^= 1;
    env.upload(&buffer, &other);
    let before = env.data(&s);
    expect(&env.step(&s, &b, 5, 1), ST_WRONG_BINDING, "step 1 on the re-created buffer");
    assert_eq!(env.data(&s), before);
}

#[test]
fn a_step_on_a_buffer_recreated_but_not_sealed_is_refused() {
    // The same bytes and even the same stored hash, but Open: a step must not read them.
    let f = fx(LOG5, 5);
    let mut env = Env::new();
    let buffer = env.plant_sealed(&f.proof);
    let creator = Keypair::new();
    let state = Keypair::new();
    let s = state.pubkey();
    expect_ok(&env.begin(&state, &buffer, &creator, &f), "begin");
    expect_ok(&env.step(&s, &buffer, 5, 0), "step 0");
    let a = env.payer.pubkey();
    let close = env.close_buffer_ix(&buffer, &a, &a);
    expect_ok(&env.send(&[close], &[]), "close buffer");
    let mut open = sealed_bytes(&a, &f.proof);
    open[aten_buffer::STATE_AT] = 1;
    env.put(buffer, env.program, open);
    let before = env.data(&s);
    expect(&env.step(&s, &buffer, 5, 1), NOT_SEALED, "step 1 on an Open buffer");
    assert_eq!(env.data(&s), before);
}

#[test]
fn begin_on_an_open_buffer_is_refused() {
    let f = fx(LOG5, 5);
    let mut env = Env::new();
    let mut open = sealed_bytes(&env.payer.pubkey(), &f.proof);
    open[aten_buffer::STATE_AT] = 1;
    open[aten_buffer::HASH_AT..BUF_HEADER_LEN].fill(0);
    let buffer = Address::new_unique();
    env.put(buffer, env.program, open);
    let state = Keypair::new();
    expect(&env.begin(&state, &buffer, &Keypair::new(), &f), NOT_SEALED, "begin on an Open buffer");
    assert!(env.svm.get_account(&state.pubkey()).is_none());
}

#[test]
fn begin_twice_is_refused() {
    let f = fx(LOG5, 5);
    let mut env = Env::new();
    let buffer = env.plant_sealed(&f.proof);
    let creator = Keypair::new();
    let state = Keypair::new();
    let s = state.pubkey();
    expect_ok(&env.begin(&state, &buffer, &creator, &f), "begin");
    let before = env.data(&s);
    let ix = env.begin_ix(&s, &buffer, &creator.pubkey(), 5);
    expect(&env.send(&[ix], &[&state, &creator]), ST_NOT_ZEROED, "second begin");
    assert_eq!(env.data(&s), before);
}

#[test]
fn an_accepted_state_stays_accepted_after_the_buffer_is_closed() {
    let f = fx(LOG5, 5);
    let mut env = Env::new();
    let buffer = env.plant_sealed(&f.proof);
    let creator = Keypair::new();
    let state = Keypair::new();
    let s = state.pubkey();
    expect_ok(&env.begin(&state, &buffer, &creator, &f), "begin");
    env.run_steps(&s, &buffer, &f, 0);
    let accepted = env.data(&s);
    let a = env.payer.pubkey();
    let close = env.close_buffer_ix(&buffer, &a, &a);
    expect_ok(&env.send(&[close], &[]), "close buffer");
    assert!(env.svm.get_account(&buffer).is_none());
    let account = env.svm.get_account(&s).unwrap();
    assert_eq!(account.owner, env.program);
    assert_eq!(account.data, accepted);
    let v = aten_vstate::accepted(&account.data, f.expected_len, f.n_steps).expect("still Accepted");
    assert_eq!(v.proof_hash(), proof_hash(&f.proof));
}

#[test]
fn the_last_step_requires_the_verdict_to_equal_the_binding() {
    // A forged Sealed header whose stored hash is not the proof's: every check but the last passes.
    let f = fx(LOG5, 5);
    let mut env = Env::new();
    let mut data = sealed_bytes(&env.payer.pubkey(), &f.proof);
    data[aten_buffer::HASH_AT] ^= 1;
    let buffer = Address::new_unique();
    env.put(buffer, env.program, data);
    let creator = Keypair::new();
    let state = Keypair::new();
    let s = state.pubkey();
    expect_ok(&env.begin(&state, &buffer, &creator, &f), "begin");
    for i in 0..f.n_steps - 1 {
        expect_ok(&env.step(&s, &buffer, 5, i), &format!("step {i}"));
    }
    let before = env.data(&s);
    let out = env.step(&s, &buffer, 5, f.n_steps - 1);
    expect(&out, VERDICT_MISMATCH, "last step with a forged sealed hash");
    assert!(!out.logs.iter().any(|l| l.contains("aten accepted")));
    assert_eq!(env.data(&s), before);
}

// 5. Program rules.

#[test]
fn accounts_not_owned_by_the_program_are_refused() {
    let f = fx(LOG5, 5);
    let mut env = Env::new();
    let other = Address::new_unique();
    let creator = Keypair::new();
    let c = creator.pubkey();
    let buffer = env.plant_sealed(&f.proof);

    // BeginVerify: the state.
    let state = Keypair::new();
    env.put(state.pubkey(), other, vec![0; f.expected_len]);
    let ix = env.begin_ix(&state.pubkey(), &buffer, &c, 5);
    expect(&env.send(&[ix], &[&state, &creator]), NOT_OWNED, "BeginVerify, state");

    // BeginVerify: the buffer.
    let foreign_buffer = Address::new_unique();
    env.put(foreign_buffer, other, sealed_bytes(&env.payer.pubkey(), &f.proof));
    expect(&env.begin(&Keypair::new(), &foreign_buffer, &creator, &f), NOT_OWNED, "BeginVerify, buffer");

    // VerifyStep: the state.
    let foreign_state = Address::new_unique();
    env.put(foreign_state, other, begun_state(&f, &buffer, &c));
    expect(&env.step(&foreign_state, &buffer, 5, 0), NOT_OWNED, "VerifyStep, state");

    // VerifyStep: the buffer, a sealed copy owned by another program at the bound address.
    let state = Keypair::new();
    let s = state.pubkey();
    let bound = Address::new_unique();
    env.put(bound, other, sealed_bytes(&env.payer.pubkey(), &f.proof));
    env.put(s, env.program, begun_state(&f, &bound, &c));
    let before = env.data(&s);
    expect(&env.step(&s, &bound, 5, 0), NOT_OWNED, "VerifyStep, buffer");
    assert_eq!(env.data(&s), before);

    // CloseState: the state.
    let ix = env.close_state_ix(&foreign_state, &c, &c);
    expect(&env.send(&[ix], &[&creator]), NOT_OWNED, "CloseState, state");
}

/// Created by its creator's keys in one transaction, not yet begun.
fn created_not_begun(env: &mut Env, f: &Fx) -> Keypair {
    let state = Keypair::new();
    let ix = env.create_ix(&state.pubkey(), f.expected_len);
    expect_ok(&env.send(&[ix], &[&state]), "create state");
    state
}

#[test]
fn begin_needs_the_state_signature() {
    let f = fx(LOG5, 5);
    let mut env = Env::new();
    let buffer = env.plant_sealed(&f.proof);
    let creator = Keypair::new();
    let state = created_not_begun(&mut env, &f);
    let mut ix = env.begin_ix(&state.pubkey(), &buffer, &creator.pubkey(), 5);
    ix.accounts[0].is_signer = false;
    expect(&env.send(&[ix], &[&creator]), MISSING_SIGNER, "BeginVerify unsigned by the state");
    assert!(env.data(&state.pubkey()).iter().all(|&b| b == 0));
}

#[test]
fn a_second_party_cannot_begin_an_account_it_did_not_create() {
    let f = fx(LOG5, 5);
    let mut env = Env::new();
    let buffer = env.plant_sealed(&f.proof);
    let creator = Keypair::new();
    let mallory = Keypair::new();
    let state = created_not_begun(&mut env, &f);
    let s = state.pubkey();
    let mut ix = env.begin_ix(&s, &buffer, &mallory.pubkey(), 5);
    ix.accounts[0].is_signer = false;
    expect(&env.send(&[ix], &[&mallory]), MISSING_SIGNER, "BeginVerify by a second party");
    assert!(env.data(&s).iter().all(|&b| b == 0));
    let ix = env.begin_ix(&s, &buffer, &creator.pubkey(), 5);
    expect_ok(&env.send(&[ix], &[&state, &creator]), "BeginVerify by the creator");
}

#[test]
fn begin_needs_the_creator_signature() {
    let f = fx(LOG5, 5);
    let mut env = Env::new();
    let buffer = env.plant_sealed(&f.proof);
    let creator = Keypair::new();
    let state = Keypair::new();
    let s = state.pubkey();
    let mut ix = env.begin_ix(&s, &buffer, &creator.pubkey(), 5);
    ix.accounts[2].is_signer = false;
    let [cu, heap] = limits();
    let ixs = [cu, heap, env.create_ix(&s, f.expected_len), ix];
    expect(&env.send(&ixs, &[&state]), MISSING_SIGNER, "BeginVerify unsigned by the creator");
}

#[test]
fn a_state_of_the_wrong_length_is_refused() {
    let f = fx(LOG5, 5);
    let mut env = Env::new();
    let buffer = env.plant_sealed(&f.proof);
    let creator = Keypair::new();
    for space in [f.expected_len - 1, f.expected_len + 1, ST_HEADER_LEN] {
        let state = Keypair::new();
        let out = env.begin_sized(&state, &buffer, &creator, 5, space);
        expect(&out, ST_BAD_LENGTH, &format!("BeginVerify on {space} bytes"));
        assert!(env.svm.get_account(&state.pubkey()).is_none());
    }
}

#[test]
fn close_state_by_a_non_creator_is_refused() {
    let f = fx(LOG5, 5);
    let mut env = Env::new();
    let buffer = env.plant_sealed(&f.proof);
    let creator = Keypair::new();
    let stranger = Keypair::new();
    let state = Keypair::new();
    let s = state.pubkey();
    expect_ok(&env.begin(&state, &buffer, &creator, &f), "begin");
    let before = env.data(&s);
    let ix = env.close_state_ix(&s, &stranger.pubkey(), &stranger.pubkey());
    expect(&env.send(&[ix], &[&stranger]), ST_WRONG_SIGNER, "CloseState by a stranger");
    let mut ix = env.close_state_ix(&s, &creator.pubkey(), &creator.pubkey());
    ix.accounts[1].is_signer = false;
    expect(&env.send(&[ix], &[]), MISSING_SIGNER, "CloseState unsigned by the creator");
    assert_eq!(env.data(&s), before);
}

#[test]
fn close_state_to_itself_is_refused() {
    let f = fx(LOG5, 5);
    let mut env = Env::new();
    let buffer = env.plant_sealed(&f.proof);
    let creator = Keypair::new();
    let state = Keypair::new();
    let s = state.pubkey();
    expect_ok(&env.begin(&state, &buffer, &creator, &f), "begin");
    let before = env.data(&s);
    let ix = env.close_state_ix(&s, &creator.pubkey(), &s);
    expect(&env.send(&[ix], &[&creator]), BAD_RECIPIENT, "CloseState to itself");
    assert_eq!(env.data(&s), before);
}

#[test]
fn close_state_zeroes_every_byte_even_when_funded_again() {
    let f = fx(LOG5, 5);
    let mut env = Env::new();
    let buffer = env.plant_sealed(&f.proof);
    let creator = Keypair::new();
    let state = Keypair::new();
    let s = state.pubkey();
    expect_ok(&env.begin(&state, &buffer, &creator, &f), "begin");
    expect_ok(&env.step(&s, &buffer, 5, 0), "step 0");
    let rent = env.svm.minimum_balance_for_rent_exemption(f.expected_len);
    let recipient = Address::new_unique();
    let ixs = [env.close_state_ix(&s, &creator.pubkey(), &recipient), env.transfer_ix(&s, rent)];
    expect_ok(&env.send(&ixs, &[&creator]), "close, then fund the address again");
    let account = env.svm.get_account(&s).expect("funded again, the account survives");
    assert_eq!(account.owner, env.program);
    assert_eq!(account.data.len(), f.expected_len);
    assert!(account.data.iter().all(|&b| b == 0), "a byte survived the close");
}

#[test]
fn close_state_refuses_a_recipient_balance_that_would_overflow() {
    let f = fx(LOG5, 5);
    let mut env = Env::new();
    let buffer = env.plant_sealed(&f.proof);
    let creator = Keypair::new();
    let state = Keypair::new();
    let s = state.pubkey();
    expect_ok(&env.begin(&state, &buffer, &creator, &f), "begin");
    let held = env.lamports(&s);
    let recipient = Address::new_unique();
    let near_max = u64::MAX - held + 1;
    let account = Account { lamports: near_max, data: vec![], owner: SYSTEM, executable: false, rent_epoch: 0 };
    env.svm.set_account(recipient, account).unwrap();
    let before = env.data(&s);
    let ix = env.close_state_ix(&s, &creator.pubkey(), &recipient);
    let out = env.send(&[ix], &[&creator]);
    match &out.err {
        Some(TransactionError::InstructionError(0, InstructionError::ArithmeticOverflow)) => {}
        other => panic!("expected ArithmeticOverflow, got {other:?}\n{}", out.logs.join("\n")),
    }
    assert_eq!(env.lamports(&recipient), near_max);
    assert_eq!(env.lamports(&s), held);
    assert_eq!(env.data(&s), before);
}

#[test]
fn wrong_account_count_is_refused_for_every_tag() {
    let f = fx(LOG5, 5);
    let mut env = Env::new();
    let buffer = env.plant_sealed(&f.proof);
    let creator = Keypair::new();
    let c = creator.pubkey();
    let state = created_not_begun(&mut env, &f);
    let s = state.pubkey();
    let begun = Keypair::new();
    let b = begun.pubkey();
    expect_ok(&env.begin(&begun, &buffer, &creator, &f), "begin");
    let cases: [(&str, Instruction, Vec<&Keypair>, Vec<&Keypair>); 3] = [
        ("BeginVerify", env.begin_ix(&s, &buffer, &c, 5), vec![&state], vec![&state, &creator]),
        ("VerifyStep", env.step_ix(&b, &buffer, 5, 0), vec![], vec![]),
        ("CloseState", env.close_state_ix(&b, &c, &c), vec![&creator], vec![&creator]),
    ];
    for (name, ix, fewer_signers, signers) in cases {
        let before_s = env.data(&s);
        let before_b = env.data(&b);
        let mut fewer = ix.clone();
        fewer.accounts.pop();
        let [cu, heap] = limits();
        expect(&env.send(&[cu, heap, fewer], &fewer_signers), BAD_ACCOUNTS, &format!("{name}, one account fewer"));
        let mut more = ix.clone();
        more.accounts.push(AccountMeta::new_readonly(Address::new_unique(), false));
        let [cu, heap] = limits();
        expect(&env.send(&[cu, heap, more], &signers), BAD_ACCOUNTS, &format!("{name}, one account more"));
        assert_eq!(env.data(&s), before_s);
        assert_eq!(env.data(&b), before_b);
    }
}

#[test]
fn wrong_data_length_is_refused_for_every_tag() {
    let f = fx(LOG5, 5);
    let mut env = Env::new();
    let buffer = env.plant_sealed(&f.proof);
    let creator = Keypair::new();
    let c = creator.pubkey();
    let state = created_not_begun(&mut env, &f);
    let s = state.pubkey();
    let begun = Keypair::new();
    let b = begun.pubkey();
    expect_ok(&env.begin(&begun, &buffer, &creator, &f), "begin");
    let cases: [(&str, Instruction, Vec<u8>, Vec<&Keypair>); 6] = [
        ("BeginVerify, empty", env.begin_ix(&s, &buffer, &c, 5), vec![BEGIN], vec![&state, &creator]),
        ("BeginVerify, 2 bytes", env.begin_ix(&s, &buffer, &c, 5), vec![BEGIN, 5, 0], vec![&state, &creator]),
        ("VerifyStep, 2 bytes", env.step_ix(&b, &buffer, 5, 0), vec![STEP, 5, 0], vec![]),
        ("VerifyStep, 4 bytes", env.step_ix(&b, &buffer, 5, 0), vec![STEP, 5, 0, 0, 0], vec![]),
        ("CloseState, 1 byte", env.close_state_ix(&b, &c, &c), vec![CLOSE_STATE, 0], vec![&creator]),
        ("VerifyStep, empty", env.step_ix(&b, &buffer, 5, 0), vec![STEP], vec![]),
    ];
    for (name, ix, data, signers) in cases {
        let before_s = env.data(&s);
        let before_b = env.data(&b);
        let [cu, heap] = limits();
        expect(&env.send(&[cu, heap, Instruction { data, ..ix }], &signers), BAD_DATA, name);
        assert_eq!(env.data(&s), before_s);
        assert_eq!(env.data(&b), before_b);
    }
    // The right lengths are accepted, so the length is what was refused.
    expect_ok(&env.step(&b, &buffer, 5, 0), "VerifyStep, 3 bytes");
    let ix = env.begin_ix(&s, &buffer, &c, 5);
    expect_ok(&env.send(&[ix], &[&state, &creator]), "BeginVerify, 1 byte");
}

/// A state for `f`'s planted proof, changed by `forge`, owned by the program; VerifyStep 0 must return `code`.
fn forged_state_is_refused(forge: impl FnOnce(&mut Vec<u8>, &Fx), code: u32, ctx: &str) {
    let f = fx(LOG5, 5);
    let mut env = Env::new();
    let buffer = env.plant_sealed(&f.proof);
    let mut data = begun_state(&f, &buffer, &Address::new_unique());
    forge(&mut data, &f);
    let state = Address::new_unique();
    env.put(state, env.program, data);
    let before = env.data(&state);
    expect(&env.step(&state, &buffer, 5, 0), code, ctx);
    assert_eq!(env.data(&state), before);
}

#[test]
fn state_with_another_tag_is_302() {
    forged_state_is_refused(|d, _| d[..8].copy_from_slice(b"ATENBUF\0"), ST_BAD_TAG, "another tag");
}

#[test]
fn state_with_another_version_is_303() {
    forged_state_is_refused(|d, _| d[VERSION_AT] = 2, ST_BAD_VERSION, "version 2");
}

#[test]
fn state_with_an_unknown_status_is_304() {
    forged_state_is_refused(|d, _| d[STATUS_AT] = 3, ST_BAD_STATUS, "status 3");
}

#[test]
fn state_with_another_step_count_is_306() {
    forged_state_is_refused(
        |d, f| d[N_STEPS_AT..N_STEPS_AT + 2].copy_from_slice(&(f.n_steps + 1).to_le_bytes()),
        ST_WRONG_STEP_COUNT,
        "stored n_steps + 1",
    );
}

#[test]
fn state_with_a_counter_past_its_steps_is_307() {
    forged_state_is_refused(
        |d, f| d[NEXT_STEP_AT..NEXT_STEP_AT + 2].copy_from_slice(&f.n_steps.to_le_bytes()),
        ST_BAD_NEXT_STEP,
        "next_step = n_steps while InProgress",
    );
}

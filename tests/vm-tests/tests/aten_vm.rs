use std::cell::RefCell;
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;

use aten_profile::ERR_PROFILE_ONLY;
use aten_profile::profile::profile_phases;
use aten_profile::split_profile::SplitStepCtx;
use aten_verifier::syscall_keccak::{
    SolanaKeccak256Channel, SolanaKeccak256Hasher, SolanaKeccak256MerkleChannel,
};
use aten_verifier::{
    KECCAK_HASH_BYTES, MAX_DECODE_ALLOC_BYTES, ProofShape, Statement, Verdict, VerifierError,
    WideFibonacciStatement, bind_transcript, decode_checked, validate_proof_bytes_zero_alloc,
    verify, verify_syscall, verify_syscall_test_small, verify_test_small,
};
use bincode::Options;
use litesvm::LiteSVM;
use serde::{Deserialize, Serialize};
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
use stwo::core::channel::{Channel, Keccak256Channel, MerkleChannel};
use stwo::core::fields::cm31::CM31;
use stwo::core::fields::m31::{BaseField, M31, P};
use stwo::core::fields::qm31::{QM31, SecureField};
use stwo::core::proof::StarkProof;
use stwo::core::vcs::keccak256_hash::Keccak256Hash;
use stwo::core::vcs_lifted::hasher::Hasher;
use stwo::core::vcs_lifted::keccak256_merkle::{Keccak256MerkleChannel, Keccak256MerkleHasher};
use stwo::core::vcs_lifted::merkle_hasher::MerkleHasherLifted;
use stwo::core::vcs_lifted::verifier::MerkleDecommitmentLifted;

const SUFFICIENT_CU_BUDGET: u64 = 500_000_000;
const MAX_SOLANA_HEAP: u32 = 256 * 1024;

fn fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fixtures")
        .join(name)
}

fn aten_so_path() -> PathBuf {
    if let Ok(p) = env::var("ATEN_SO") {
        return PathBuf::from(p);
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/deploy/aten.so")
}

fn profile_so_path() -> PathBuf {
    if let Ok(p) = env::var("ATEN_PROFILE_SO") {
        return PathBuf::from(p);
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/deploy/aten_profile.so")
}

fn load_fixture(name: &str) -> Vec<u8> {
    let path = fixture_path(name);
    fs::read(&path).unwrap_or_else(|e| panic!("failed to read fixture {}: {e}", path.display()))
}

fn load_so(path: PathBuf, env_hint: &str) -> Vec<u8> {
    fs::read(&path).unwrap_or_else(|e| {
        panic!(
            "failed to read SBF program {} (set {} or build with cargo-build-sbf): {e}",
            path.display(),
            env_hint
        )
    })
}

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

fn hex32(bytes: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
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

struct VmRunOutcome {
    succeeded: bool,
    compute_units: u64,
    err: Option<TransactionError>,
    logs: Vec<String>,
}

fn assert_custom_error(outcome: &VmRunOutcome, expected_code: u32, context: &str) {
    assert!(
        !outcome.succeeded,
        "{context}: expected Custom({expected_code}), but transaction succeeded (cu={})",
        outcome.compute_units
    );
    match &outcome.err {
        Some(TransactionError::InstructionError(_, InstructionError::Custom(code)))
            if *code == expected_code => {}
        other => panic!(
            "{context}: expected InstructionError::Custom({expected_code}), got {other:?} (cu={}, logs={:?})",
            outcome.compute_units, outcome.logs
        ),
    }
}

fn assert_logged_verdict(logs: &[String], expected: &Verdict, context: &str) {
    let needle = format!(
        "Program log: aten raw verdict: proof_hash={} statement_id={} config_id={}",
        hex32(expected.proof_hash()),
        hex32(expected.statement_id()),
        hex32(expected.config_id()),
    );
    assert!(
        logs.iter().any(|l| l == &needle),
        "{context}: expected verdict log `{needle}`, got logs:\n{}",
        logs.join("\n")
    );
}

fn run_in_litesvm(
    program_bytes: &[u8],
    proof_bytes: &[u8],
    ix_data: &[u8],
    cu_limit: u64,
    heap_bytes: u32,
) -> VmRunOutcome {
    let mut svm = LiteSVM::new();
    let payer = Keypair::new();
    let payer_addr = payer.pubkey();
    svm.airdrop(&payer_addr, 10 * LAMPORTS_PER_SOL).unwrap();

    let program_id = Address::new_unique();
    svm.add_program(program_id, program_bytes)
        .expect("add_program failed");

    let proof_account_addr = Address::new_unique();
    svm.set_account(
        proof_account_addr,
        Account {
            lamports: LAMPORTS_PER_SOL,
            data: proof_bytes.to_vec(),
            owner: program_id,
            executable: false,
            rent_epoch: 0,
        },
    )
    .expect("set_account failed");

    let use_custom_budget = cu_limit > 1_400_000;
    if use_custom_budget {
        let mut budget = ComputeBudget::new_with_defaults(false);
        budget.compute_unit_limit = cu_limit;
        budget.heap_size = heap_bytes;
        svm = svm.with_compute_budget(budget);
    }

    let mut ixs = Vec::new();
    if !use_custom_budget {
        ixs.push(ComputeBudgetInstruction::set_compute_unit_limit(
            cu_limit as u32,
        ));
        if heap_bytes > 32 * 1024 {
            ixs.push(ComputeBudgetInstruction::request_heap_frame(heap_bytes));
        }
    }
    ixs.push(Instruction {
        program_id,
        accounts: vec![AccountMeta::new_readonly(proof_account_addr, false)],
        data: ix_data.to_vec(),
    });

    let tx = Transaction::new(
        &[&payer],
        Message::new(&ixs, Some(&payer_addr)),
        svm.latest_blockhash(),
    );

    match svm.send_transaction(tx) {
        Ok(meta) => VmRunOutcome {
            succeeded: true,
            compute_units: meta.compute_units_consumed,
            err: None,
            logs: meta.logs,
        },
        Err(failed) => VmRunOutcome {
            succeeded: false,
            compute_units: failed.meta.compute_units_consumed,
            err: Some(failed.err),
            logs: failed.meta.logs,
        },
    }
}

/// Parse `Program log: phase: <name>` followed by `Program consumption: <N> units remaining`
/// and return `(phase_name, cu_delta)` pairs.
fn parse_phase_cus(logs: &[String]) -> Vec<(String, u64)> {
    let mut points: Vec<(String, u64)> = Vec::new();
    let mut pending_phase: Option<String> = None;
    for line in logs {
        if let Some(rest) = line.strip_prefix("Program log: phase: ") {
            pending_phase = Some(rest.to_string());
        } else if let Some(rest) = line.strip_prefix("Program consumption: ") {
            if let Some(phase) = pending_phase.take() {
                if let Some(num_str) = rest.split_whitespace().next() {
                    if let Ok(remaining) = num_str.parse::<u64>() {
                        points.push((phase, remaining));
                    }
                }
            }
        }
    }
    let mut deltas = Vec::new();
    for pair in points.windows(2) {
        let (_, prev_rem) = &pair[0];
        let (label, cur_rem) = &pair[1];
        deltas.push((label.clone(), prev_rem.saturating_sub(*cur_rem)));
    }
    deltas
}

// --- Native hash counter wrapper around upstream Keccak256MerkleChannel ---

#[derive(Clone, Copy, Debug, Default)]
struct HashCounts {
    channel_hashes: usize,
    channel_bytes: usize,
    pow_hashes: usize,
    leaf_hashes: usize,
    leaf_bytes: usize,
    node_hashes: usize,
    node_bytes: usize,
}

impl HashCounts {
    fn total_hashes(&self) -> usize {
        self.channel_hashes + self.pow_hashes + self.leaf_hashes + self.node_hashes
    }
    fn total_bytes(&self) -> usize {
        self.channel_bytes + self.leaf_bytes + self.node_bytes
    }
    fn delta(&self, earlier: &Self) -> Self {
        Self {
            channel_hashes: self.channel_hashes - earlier.channel_hashes,
            channel_bytes: self.channel_bytes - earlier.channel_bytes,
            pow_hashes: self.pow_hashes - earlier.pow_hashes,
            leaf_hashes: self.leaf_hashes - earlier.leaf_hashes,
            leaf_bytes: self.leaf_bytes - earlier.leaf_bytes,
            node_hashes: self.node_hashes - earlier.node_hashes,
            node_bytes: self.node_bytes - earlier.node_bytes,
        }
    }
}

thread_local! {
    static COUNTS: RefCell<HashCounts> = RefCell::new(HashCounts::default());
}

fn reset_counts() {
    COUNTS.with(|c| *c.borrow_mut() = HashCounts::default());
}

fn snapshot_counts() -> HashCounts {
    COUNTS.with(|c| *c.borrow())
}

#[derive(Clone, Debug, Default)]
struct CountingKeccakHasher {
    inner: Keccak256MerkleHasher,
    leaf_bytes: usize,
}

impl Hasher for CountingKeccakHasher {
    type Hash = Keccak256Hash;

    fn hash_u32s(words: &[u32]) -> Self::Hash {
        COUNTS.with(|c| {
            let mut c = c.borrow_mut();
            c.channel_hashes += 1;
            c.channel_bytes += words.len() * 4;
        });
        Keccak256MerkleHasher::hash_u32s(words)
    }

    fn hash_u32s_followed_by_digest(words: &[u32], digest: Self::Hash) -> Self::Hash {
        COUNTS.with(|c| {
            let mut c = c.borrow_mut();
            c.channel_hashes += 1;
            c.channel_bytes += words.len() * 4 + 32;
        });
        Keccak256MerkleHasher::hash_u32s_followed_by_digest(words, digest)
    }
}

impl MerkleHasherLifted for CountingKeccakHasher {
    fn hash_children(children_hashes: (Self::Hash, Self::Hash)) -> Self::Hash {
        COUNTS.with(|c| {
            let mut c = c.borrow_mut();
            c.node_hashes += 1;
            c.node_bytes += 64;
        });
        Keccak256MerkleHasher::hash_children(children_hashes)
    }

    fn update_leaf(&mut self, column_values: &[BaseField]) {
        self.leaf_bytes += column_values.len() * 4;
        self.inner.update_leaf(column_values);
    }

    fn finalize(self) -> Self::Hash {
        let b = self.leaf_bytes;
        COUNTS.with(|c| {
            let mut c = c.borrow_mut();
            c.leaf_hashes += 1;
            c.leaf_bytes += b;
        });
        MerkleHasherLifted::finalize(self.inner)
    }
}

impl Serialize for CountingKeccakHasher {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.inner.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for CountingKeccakHasher {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        Ok(Self {
            inner: Keccak256MerkleHasher::deserialize(deserializer)?,
            leaf_bytes: 0,
        })
    }
}

#[derive(Default, Clone, Debug)]
struct CountingKeccakChannel(Keccak256Channel);

impl Channel for CountingKeccakChannel {
    const BYTES_PER_HASH: usize = Keccak256Channel::BYTES_PER_HASH;

    fn mix_felts(&mut self, felts: &[SecureField]) {
        COUNTS.with(|c| {
            let mut c = c.borrow_mut();
            c.channel_hashes += 1;
            c.channel_bytes += 32 + felts.len() * 16;
        });
        self.0.mix_felts(felts);
    }

    fn mix_u32s(&mut self, data: &[u32]) {
        COUNTS.with(|c| {
            let mut c = c.borrow_mut();
            c.channel_hashes += 1;
            c.channel_bytes += 32 + data.len() * 4;
        });
        self.0.mix_u32s(data);
    }

    fn mix_u64(&mut self, value: u64) {
        COUNTS.with(|c| {
            let mut c = c.borrow_mut();
            c.channel_hashes += 1;
            c.channel_bytes += 32 + 8;
        });
        self.0.mix_u64(value);
    }

    fn draw_secure_felt(&mut self) -> SecureField {
        COUNTS.with(|c| {
            let mut c = c.borrow_mut();
            c.channel_hashes += 1;
            c.channel_bytes += 37;
        });
        self.0.draw_secure_felt()
    }

    fn draw_secure_felts(&mut self, n_felts: usize) -> Vec<SecureField> {
        let draws = (n_felts + 1) / 2;
        COUNTS.with(|c| {
            let mut c = c.borrow_mut();
            c.channel_hashes += draws;
            c.channel_bytes += draws * 37;
        });
        self.0.draw_secure_felts(n_felts)
    }

    fn draw_u32s(&mut self) -> Vec<u32> {
        COUNTS.with(|c| {
            let mut c = c.borrow_mut();
            c.channel_hashes += 1;
            c.channel_bytes += 37;
        });
        self.0.draw_u32s()
    }

    fn verify_pow_nonce(&self, n_bits: u32, nonce: u64) -> bool {
        COUNTS.with(|c| {
            let mut c = c.borrow_mut();
            c.pow_hashes += 2;
            c.channel_bytes += 52 + 40;
        });
        self.0.verify_pow_nonce(n_bits, nonce)
    }
}

#[derive(Default)]
struct CountingKeccakMerkleChannel;

impl MerkleChannel for CountingKeccakMerkleChannel {
    type C = CountingKeccakChannel;
    type H = CountingKeccakHasher;

    fn mix_hash(channel: &mut Self::C, hash: Keccak256Hash) {
        COUNTS.with(|c| {
            let mut c = c.borrow_mut();
            c.channel_hashes += 1;
            c.channel_bytes += 64;
        });
        Keccak256MerkleChannel::mix_hash(&mut channel.0, hash);
    }
}

// --- Tests ---

#[test]
fn syscall_hasher_byte_identical_to_upstream() {
    let mut up_ch = Keccak256Channel::default();
    let mut sol_ch = SolanaKeccak256Channel::default();

    let h1 = Keccak256MerkleHasher::hash_u32s(&[1, 2, 3, 42, 0xdead_beef]);
    let s1 = SolanaKeccak256Hasher::hash_u32s(&[1, 2, 3, 42, 0xdead_beef]);
    assert_eq!(h1, s1);

    let h2 = Keccak256MerkleHasher::hash_u32s_followed_by_digest(&[7, 8, 9], h1);
    let s2 = SolanaKeccak256Hasher::hash_u32s_followed_by_digest(&[7, 8, 9], s1);
    assert_eq!(h2, s2);

    let hc = Keccak256MerkleHasher::hash_children((h1, h2));
    let sc = SolanaKeccak256Hasher::hash_children((s1, s2));
    assert_eq!(hc, sc);

    let col: Vec<BaseField> = (0..100).map(BaseField::from_u32_unchecked).collect();
    let mut up_leaf = Keccak256MerkleHasher::default();
    let mut sol_leaf = SolanaKeccak256Hasher::default();
    up_leaf.update_leaf(&col[..40]);
    up_leaf.update_leaf(&col[40..]);
    sol_leaf.update_leaf(&col[..40]);
    sol_leaf.update_leaf(&col[40..]);
    assert_eq!(
        MerkleHasherLifted::finalize(up_leaf),
        MerkleHasherLifted::finalize(sol_leaf)
    );

    Keccak256MerkleChannel::mix_hash(&mut up_ch, hc);
    SolanaKeccak256MerkleChannel::mix_hash(&mut sol_ch, sc);
    assert_eq!(up_ch.digest(), sol_ch.digest());

    up_ch.mix_u64(0x1111_2222_3333_4444);
    sol_ch.mix_u64(0x1111_2222_3333_4444);
    assert_eq!(up_ch.digest(), sol_ch.digest());

    up_ch.mix_u32s(&[1, 2, 3, 4, 5, 6, 7, 8, 9]);
    sol_ch.mix_u32s(&[1, 2, 3, 4, 5, 6, 7, 8, 9]);
    assert_eq!(up_ch.digest(), sol_ch.digest());

    let felts = [
        SecureField::from_u32_unchecked(1, 2, 3, 4),
        SecureField::from_u32_unchecked(5, 6, 7, 8),
    ];
    up_ch.mix_felts(&felts);
    sol_ch.mix_felts(&felts);
    assert_eq!(up_ch.digest(), sol_ch.digest());

    assert_eq!(up_ch.draw_u32s(), sol_ch.draw_u32s());
    assert_eq!(up_ch.draw_secure_felt(), sol_ch.draw_secure_felt());
    assert_eq!(up_ch.draw_secure_felts(5), sol_ch.draw_secure_felts(5));

    for nonce in 0..32u64 {
        assert_eq!(
            up_ch.verify_pow_nonce(4, nonce),
            sol_ch.verify_pow_nonce(4, nonce)
        );
    }

    // Small fixture under test-params
    let s4 = WideFibonacciStatement::new(4).unwrap();
    let small = load_fixture("wide_fib_small.bincode");
    assert_eq!(
        verify_test_small(&small, &s4).unwrap(),
        verify_syscall_test_small(&small, &s4).unwrap()
    );
    for mutated in [
        mutate_oods_pow(&small),
        mutate_commitment_root(&small),
        mutate_fri_pow(&small),
        mutate_merkle_witness(&small),
    ] {
        assert!(verify_test_small(&mutated, &s4).is_err());
        assert!(verify_syscall_test_small(&mutated, &s4).is_err());
    }

    // Production fixtures under SECURITY_CAIRO_DEFAULT
    for (name, log_n) in [
        ("wide_fib_cairo_log5.bincode", 5u32),
        ("wide_fib_cairo_defaults.bincode", 10u32),
    ] {
        let stmt = WideFibonacciStatement::new(log_n).unwrap();
        let bytes = load_fixture(name);
        assert_eq!(
            verify(&bytes, &stmt).unwrap(),
            verify_syscall(&bytes, &stmt).unwrap()
        );
        for mutated in [
            mutate_oods_pow(&bytes),
            mutate_commitment_root(&bytes),
            mutate_fri_pow(&bytes),
            mutate_merkle_witness(&bytes),
        ] {
            assert!(verify(&mutated, &stmt).is_err());
            assert!(verify_syscall(&mutated, &stmt).is_err());
        }
    }
}

#[test]
fn native_hash_counts_per_phase() {
    let s4 = WideFibonacciStatement::new(4).unwrap();
    let s5 = WideFibonacciStatement::new(5).unwrap();
    let s10 = WideFibonacciStatement::new(10).unwrap();

    let cases: [(&str, &str, WideFibonacciStatement, ProofShape); 3] = [
        (
            "small",
            "wide_fib_small.bincode",
            s4,
            ProofShape::for_test_small(&s4).unwrap(),
        ),
        (
            "cairo-log5",
            "wide_fib_cairo_log5.bincode",
            s5,
            ProofShape::for_default(&s5).unwrap(),
        ),
        (
            "cairo-defaults",
            "wide_fib_cairo_defaults.bincode",
            s10,
            ProofShape::for_default(&s10).unwrap(),
        ),
    ];

    for (label, file, stmt, shape) in cases {
        let bytes = load_fixture(file);
        reset_counts();
        let mut last = snapshot_counts();
        let mut rows: Vec<(&'static str, HashCounts)> = Vec::new();
        let summary = profile_phases::<CountingKeccakMerkleChannel, _>(
            &bytes,
            &stmt,
            &shape,
            |phase| {
                let now = snapshot_counts();
                if phase != "start" {
                    rows.push((phase, now.delta(&last)));
                }
                last = now;
            },
        )
        .expect("native phase profiling must complete on valid fixture");

        let total = snapshot_counts();
        println!("\n=== Native Hash Counts: {label} ({} bytes) ===", bytes.len());
        println!(
            "  distinct_queries={} fri_inner_layers={} tree1_witness={} tree2_witness={}",
            summary.n_distinct_queries,
            summary.n_fri_inner_layers,
            summary.n_tree1_decommit_hashes,
            summary.n_tree2_decommit_hashes
        );
        for (phase, d) in &rows {
            println!(
                "  {:<26} total_hashes={:<5} (ch={:<3} pow={:<2} leaf={:<4} node={:<4}) bytes={}",
                phase,
                d.total_hashes(),
                d.channel_hashes,
                d.pow_hashes,
                d.leaf_hashes,
                d.node_hashes,
                d.total_bytes(),
            );
        }
        println!(
            "  {:<26} total_hashes={:<5} (ch={:<3} pow={:<2} leaf={:<4} node={:<4}) bytes={}",
            "TOTAL",
            total.total_hashes(),
            total.channel_hashes,
            total.pow_hashes,
            total.leaf_hashes,
            total.node_hashes,
            total.total_bytes(),
        );
    }
}

#[test]
fn vm_verify_bound_fixtures_and_measure_heap_and_cu() {
    let aten_bytes = load_so(aten_so_path(), "ATEN_SO");
    println!(
        "\n=== VM Production Verifier (aten.so = {} B, syscall + SECURITY_CAIRO_DEFAULT) ===",
        aten_bytes.len()
    );

    for (label, file, log_n) in [
        ("cairo-log5", "wide_fib_cairo_log5.bincode", 5u8),
        ("cairo-defaults", "wide_fib_cairo_defaults.bincode", 10u8),
    ] {
        let proof_bytes = load_fixture(file);
        let stmt = WideFibonacciStatement::new(u32::from(log_n)).unwrap();
        let native_verdict = verify_syscall(&proof_bytes, &stmt)
            .expect("native verify_syscall must accept valid bound fixture");
        assert_eq!(native_verdict, verify(&proof_bytes, &stmt).unwrap());

        let capped = run_in_litesvm(&aten_bytes, &proof_bytes, &[0, log_n], 1_400_000, MAX_SOLANA_HEAP);
        println!(
            "[{label} ({} B), 1.4M CU, 256 KiB] ok={} cu={} err={:?}",
            proof_bytes.len(),
            capped.succeeded,
            capped.compute_units,
            capped.err
        );

        let valid = run_in_litesvm(
            &aten_bytes,
            &proof_bytes,
            &[0, log_n],
            SUFFICIENT_CU_BUDGET,
            MAX_SOLANA_HEAP,
        );
        assert!(
            valid.succeeded,
            "{label}: aten.so must verify valid bound fixture under SUFFICIENT_CU_BUDGET: {:?}\n{}",
            valid.err,
            valid.logs.join("\n")
        );
        assert_logged_verdict(&valid.logs, &native_verdict, label);
        println!(
            "[{label} ({} B), {} CU, 256 KiB] ok={} cu={}",
            proof_bytes.len(),
            SUFFICIENT_CU_BUDGET,
            valid.succeeded,
            valid.compute_units
        );
        for l in &valid.logs {
            if l.contains("aten heap:") || l.contains("aten raw verdict:") || l.contains("consumed") {
                println!("  {l}");
            }
        }
    }
}

#[test]
fn vm_profile_phases_and_decode_checked_overhead() {
    let profile_bytes = load_so(profile_so_path(), "ATEN_PROFILE_SO");
    println!(
        "\n=== VM Per-Phase Profile & decode_checked Cost (aten_profile.so = {} B) ===",
        profile_bytes.len()
    );

    let cases: [(&str, &str, [u8; 2]); 3] = [
        ("small (syscall)", "wide_fib_small.bincode", [2, 4]),
        ("cairo-log5 (syscall)", "wide_fib_cairo_log5.bincode", [3, 5]),
        (
            "cairo-defaults (syscall)",
            "wide_fib_cairo_defaults.bincode",
            [3, 10],
        ),
    ];

    for (label, file, ix_data) in cases {
        let proof_bytes = load_fixture(file);
        let r = run_in_litesvm(
            &profile_bytes,
            &proof_bytes,
            &ix_data,
            SUFFICIENT_CU_BUDGET,
            MAX_SOLANA_HEAP,
        );
        assert_custom_error(&r, ERR_PROFILE_ONLY, label);

        let phases = parse_phase_cus(&r.logs);
        let raw_cu = phases
            .iter()
            .find(|(p, _)| p == "after_raw_bincode")
            .map(|(_, c)| *c)
            .expect("missing after_raw_bincode phase");
        let checked_cu = phases
            .iter()
            .find(|(p, _)| p == "after_decode_checked")
            .map(|(_, c)| *c)
            .expect("missing after_decode_checked phase");
        let sum_without_raw: u64 = phases
            .iter()
            .filter(|(p, _)| p != "after_raw_bincode" && p != "after_zero_alloc_walk")
            .map(|(_, c)| *c)
            .sum();

        println!(
            "\n  --- {label} ({} B, total_tx_cu={}, sum_checked_phases={}) ---",
            proof_bytes.len(),
            r.compute_units,
            sum_without_raw
        );
        println!(
            "    raw_bincode={} CU, decode_checked={} CU, decode_checked_overhead=+{} CU",
            raw_cu,
            checked_cu,
            checked_cu.saturating_sub(raw_cu)
        );
        for (phase, delta) in &phases {
            println!("    {:<26} {:>10} CU", phase, delta);
        }
        for l in &r.logs {
            if l.contains("aten-profile heap:") {
                println!("    {l}");
            }
        }
    }
}

/// Builds one or more targeted negative cases covering every single `VerifierError`
/// code (`1..=15`), every `decode_checked` rule, every D1 row, and every upstream
/// panic reproducer (`m31.rs:82,98`, `vcs_lifted/verifier.rs:119`, `poly/line.rs:146`,
/// `pcs/verifier.rs` `zip_eq`).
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

#[test]
fn vm_rejects_every_rule_with_exact_error_code() {
    let aten_bytes = load_so(aten_so_path(), "ATEN_SO");
    let valid_log5 = load_fixture("wide_fib_cairo_log5.bincode");
    let s5 = WideFibonacciStatement::new(5).unwrap();
    let shape5 = ProofShape::for_default(&s5).unwrap();

    // Confirm the valid proof passes under the EXACT same budget before testing rejections.
    let pass = run_in_litesvm(
        &aten_bytes,
        &valid_log5,
        &[0, 5],
        SUFFICIENT_CU_BUDGET,
        MAX_SOLANA_HEAP,
    );
    assert!(
        pass.succeeded,
        "baseline valid cairo-log5 proof must pass under SUFFICIENT_CU_BUDGET: {:?}",
        pass.err
    );

    let cases = build_rule_cases(&valid_log5, &shape5);
    let mut covered_codes = [false; 16];

    let mut svm = LiteSVM::new();
    let mut budget = ComputeBudget::new_with_defaults(false);
    budget.compute_unit_limit = SUFFICIENT_CU_BUDGET;
    budget.heap_size = MAX_SOLANA_HEAP;
    svm = svm.with_compute_budget(budget);

    let program_id = Address::new_unique();
    svm.add_program(program_id, &aten_bytes).unwrap();
    let proof_account = Address::new_unique();

    println!("\n=== In-VM Per-Rule Rejection Suite (aten.so, budget={} CU) ===", SUFFICIENT_CU_BUDGET);
    for (name, bytes, log_n, expected_code) in &cases {
        // 1. Native check (must return exact same error_code, never panic).
        let native_code = match WideFibonacciStatement::new(u32::from(*log_n)) {
            Err(err) => err.error_code(),
            Ok(stmt) => {
                let err = verify_syscall(bytes, &stmt)
                    .expect_err(&format!("{name}: native verify_syscall must reject"));
                err.error_code()
            }
        };
        assert_eq!(
            native_code, *expected_code,
            "{name}: native error code mismatch"
        );

        // 2. In-VM check on aten.so under the same passing budget.
        let payer = Keypair::new();
        let payer_addr = payer.pubkey();
        svm.airdrop(&payer_addr, LAMPORTS_PER_SOL).unwrap();
        svm.set_account(
            proof_account,
            Account {
                lamports: LAMPORTS_PER_SOL,
                data: bytes.clone(),
                owner: program_id,
                executable: false,
                rent_epoch: 0,
            },
        )
        .unwrap();
        let ix = Instruction {
            program_id,
            accounts: vec![AccountMeta::new_readonly(proof_account, false)],
            data: vec![0, *log_n],
        };
        let tx = Transaction::new(
            &[&payer],
            Message::new(&[ix], Some(&payer_addr)),
            svm.latest_blockhash(),
        );
        let outcome = match svm.send_transaction(tx) {
            Ok(meta) => VmRunOutcome {
                succeeded: true,
                compute_units: meta.compute_units_consumed,
                err: None,
                logs: meta.logs,
            },
            Err(failed) => VmRunOutcome {
                succeeded: false,
                compute_units: failed.meta.compute_units_consumed,
                err: Some(failed.err),
                logs: failed.meta.logs,
            },
        };
        assert_custom_error(&outcome, *expected_code, name);
        covered_codes[*expected_code as usize] = true;
        println!(
            "  {:<36} expected=Custom({:<2}) vm=Custom({:<2}) cu={}",
            name, expected_code, expected_code, outcome.compute_units
        );
    }

    // Confirm every single error code 1..=15 was exercised and verified in-VM.
    for code in 1..=15usize {
        assert!(
            covered_codes[code],
            "VerifierError code {code} was not covered by vm_rejects_every_rule_with_exact_error_code"
        );
    }

    // Also confirm rejection on full cairo-defaults (log_n_rows = 10) under the same passing budget.
    let valid_log10 = load_fixture("wide_fib_cairo_defaults.bincode");
    let s10 = WideFibonacciStatement::new(10).unwrap();
    let pass10 = run_in_litesvm(
        &aten_bytes,
        &valid_log10,
        &[0, 10],
        SUFFICIENT_CU_BUDGET,
        MAX_SOLANA_HEAP,
    );
    assert!(pass10.succeeded, "cairo-defaults must pass");
    let mut10_merkle = mutate_merkle_witness(&valid_log10);
    assert_eq!(
        verify_syscall(&mut10_merkle, &s10).unwrap_err().error_code(),
        4
    );
    let r10 = run_in_litesvm(
        &aten_bytes,
        &mut10_merkle,
        &[0, 10],
        SUFFICIENT_CU_BUDGET,
        MAX_SOLANA_HEAP,
    );
    assert_custom_error(&r10, 4, "cairo-defaults mutated_merkle_witness");
    println!(
        "  {:<36} expected=Custom(4 ) vm=Custom(4 ) cu={}",
        "cairo_defaults_merkle_witness", r10.compute_units
    );
}

#[test]
fn native_and_vm_agree_on_220_mutants() {
    let aten_bytes = load_so(aten_so_path(), "ATEN_SO");
    let valid_log5 = load_fixture("wide_fib_cairo_log5.bincode");
    let s5 = WideFibonacciStatement::new(5).unwrap();
    let shape5 = ProofShape::for_default(&s5).unwrap();

    let mut mutants: Vec<(String, Vec<u8>)> = Vec::with_capacity(225);

    // 1. 180 deterministic single-byte flips spanning the entire proof.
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
        let mut m = valid_log5.clone();
        // Mix deterministic strided coverage with xorshift offset & bitmask.
        let pos = ((i * len) / 180 + (next_u64(&mut rng) as usize % 31)) % len;
        let mask = 1u8 << (next_u64(&mut rng) as u8 & 7);
        m[pos] ^= mask;
        mutants.push((format!("byte_flip_{i:03}_off_{pos}"), m));
    }

    // 2. All targeted structural/shape/field/config/crypto/panic-reproducer mutants for log_n=5.
    for (name, bytes, log_n, _code) in build_rule_cases(&valid_log5, &shape5) {
        if log_n == 5 {
            mutants.push((name.to_string(), bytes));
        }
    }

    // 3. Additional truncation offsets & appended garbage to clear 220+ mutants.
    for frac in [1usize, 3, 5, 7, 9, 11, 13, 15, 17, 19, 21, 23] {
        let cut = (len * frac) / 24;
        mutants.push((format!("trunc_{frac}_of_24"), valid_log5[..cut].to_vec()));
    }
    assert!(
        mutants.len() >= 220,
        "expected >= 220 mutants, got {}",
        mutants.len()
    );

    let mut svm = LiteSVM::new();
    let mut budget = ComputeBudget::new_with_defaults(false);
    budget.compute_unit_limit = SUFFICIENT_CU_BUDGET;
    budget.heap_size = MAX_SOLANA_HEAP;
    svm = svm.with_compute_budget(budget);

    let program_id = Address::new_unique();
    svm.add_program(program_id, &aten_bytes).unwrap();
    let proof_account = Address::new_unique();

    let mut histogram: BTreeMap<u32, usize> = BTreeMap::new();
    for (label, bytes) in &mutants {
        // Native verification must never panic and must reject.
        let native_res = catch_unwind(AssertUnwindSafe(|| verify_syscall(bytes, &s5)))
            .unwrap_or_else(|_| panic!("{label}: native verify_syscall panicked!"));
        let native_err: VerifierError = native_res
            .expect_err(&format!("{label}: native verify_syscall unexpectedly accepted!"));
        let native_code = native_err.error_code();

        // In-VM verification must reject with the EXACT same custom error code.
        let payer = Keypair::new();
        let payer_addr = payer.pubkey();
        svm.airdrop(&payer_addr, LAMPORTS_PER_SOL).unwrap();
        svm.set_account(
            proof_account,
            Account {
                lamports: LAMPORTS_PER_SOL,
                data: bytes.clone(),
                owner: program_id,
                executable: false,
                rent_epoch: 0,
            },
        )
        .unwrap();
        let ix = Instruction {
            program_id,
            accounts: vec![AccountMeta::new_readonly(proof_account, false)],
            data: vec![0u8, 5],
        };
        let tx = Transaction::new(
            &[&payer],
            Message::new(&[ix], Some(&payer_addr)),
            svm.latest_blockhash(),
        );
        let outcome = match svm.send_transaction(tx) {
            Ok(meta) => VmRunOutcome {
                succeeded: true,
                compute_units: meta.compute_units_consumed,
                err: None,
                logs: meta.logs,
            },
            Err(failed) => VmRunOutcome {
                succeeded: false,
                compute_units: failed.meta.compute_units_consumed,
                err: Some(failed.err),
                logs: failed.meta.logs,
            },
        };
        assert_custom_error(&outcome, native_code, label);
        *histogram.entry(native_code).or_default() += 1;
    }

    println!(
        "\n=== Native vs In-VM Differential Mutant Summary (total={}, accepted=0, panics=0, exact_code_matches={}) ===",
        mutants.len(),
        mutants.len()
    );
    for (code, count) in &histogram {
        println!("  Custom({code:<2}): {count} mutants");
    }
}

/// Confirms that requesting a heap frame smaller than the workload's peak heap
/// fails closed (aborts the transaction via VM access violation), while the
/// 32 KiB upper-bound frame succeeds under the same CU budget.
#[test]
fn vm_rejects_too_small_heap_frame() {
    let aten_bytes = load_so(aten_so_path(), "ATEN_SO");

    // 1. cairo-log5: find exact 32 KiB upper bound and confirm smaller frames fail closed.
    let log5_proof = load_fixture("wide_fib_cairo_log5.bincode");
    let mut log5_min_ok = None;
    for kib in [32u32, 64, 96, 128, 160, 192, 224, 256] {
        let r = run_in_litesvm(
            &aten_bytes,
            &log5_proof,
            &[0, 5],
            SUFFICIENT_CU_BUDGET,
            kib * 1024,
        );
        println!(
            "  [heap check cairo-log5 {kib:>3} KiB] ok={} err={:?}",
            r.succeeded, r.err
        );
        if r.succeeded {
            log5_min_ok = Some(kib);
            break;
        } else {
            assert!(
                matches!(
                    r.err,
                    Some(TransactionError::InstructionError(
                        _,
                        InstructionError::ProgramFailedToComplete
                    ))
                ),
                "cairo-log5: expected ProgramFailedToComplete on {kib} KiB heap, got {:?}",
                r.err
            );
        }
    }
    let log5_ok = log5_min_ok.expect("cairo-log5 must succeed within 256 KiB heap");
    assert!(log5_ok > 32, "expected at least one too-small frame check");

    // 2. cairo-defaults: confirm smaller frames fail closed and <= 256 KiB succeeds.
    let log10_proof = load_fixture("wide_fib_cairo_defaults.bincode");
    let mut log10_min_ok = None;
    for kib in [128u32, 160, 192, 224, 256] {
        let r = run_in_litesvm(
            &aten_bytes,
            &log10_proof,
            &[0, 10],
            SUFFICIENT_CU_BUDGET,
            kib * 1024,
        );
        println!(
            "  [heap check cairo-defaults {kib:>3} KiB] ok={} err={:?}",
            r.succeeded, r.err
        );
        if r.succeeded {
            log10_min_ok = Some(kib);
            break;
        } else {
            assert!(
                matches!(
                    r.err,
                    Some(TransactionError::InstructionError(
                        _,
                        InstructionError::ProgramFailedToComplete
                    ))
                ),
                "cairo-defaults: expected ProgramFailedToComplete on {kib} KiB heap, got {:?}",
                r.err
            );
        }
    }
    let log10_ok = log10_min_ok.expect("cairo-defaults must succeed within 256 KiB heap");
    println!(
        "  32 KiB heap upper bounds: cairo-log5 = {log5_ok} KiB, cairo-defaults = {log10_ok} KiB"
    );

    // Review E finding 2: Astra's 12,000-column sampled_values case (119,788 bytes) must
    // return Custom(7) (SampledValuesShapeMismatch) inside the valid proof's own 128 KiB heap
    // frame without allocating or aborting.
    let mut astra_12000 = Vec::with_capacity(log5_proof.len() + 12_000 * 8);
    astra_12000.extend_from_slice(&log5_proof[..152]);
    astra_12000.extend_from_slice(&12_000u64.to_le_bytes());
    astra_12000.resize(astra_12000.len() + 12_000 * 8, 0u8);
    astra_12000.extend_from_slice(&log5_proof[160..]);
    let r_astra = run_in_litesvm(
        &aten_bytes,
        &astra_12000,
        &[0, 5],
        SUFFICIENT_CU_BUDGET,
        log5_ok * 1024,
    );
    assert_custom_error(
        &r_astra,
        7,
        "astra 12000-col case inside valid proof's 128 KiB heap frame",
    );
    println!(
        "  [astra 12,000-col case inside {log5_ok} KiB heap] vm=Custom(7) cu={}",
        r_astra.compute_units
    );
}

/// Review E finding 3: `aten-profile` must call the shared `check_exact_queried_value_counts`
/// so removing the last queried value from every column of trees 1 and 2 returns
/// `QueriedValuesCountMismatch` (`Custom(15)`) rather than panicking at `vcs_lifted/verifier.rs:119`.
#[test]
fn vm_profile_rejects_shortened_queried_values_without_panic() {
    let profile_bytes = load_so(profile_so_path(), "ATEN_PROFILE_SO");
    let valid_log5 = load_fixture("wide_fib_cairo_log5.bincode");
    let s5 = WideFibonacciStatement::new(5).unwrap();
    let shape5 = ProofShape::for_default(&s5).unwrap();

    let mut short_q = decode_checked::<Keccak256MerkleHasher>(&valid_log5, &shape5).unwrap();
    for tree in &mut short_q.0.queried_values.0[1..] {
        for col in tree {
            assert!(col.len() >= 2);
            col.pop();
        }
    }
    let mutated = serialize_fixint(&short_q);

    // 1. Native `profile_phases` returns `QueriedValuesCountMismatch` without panicking.
    let native_res = catch_unwind(AssertUnwindSafe(|| {
        profile_phases::<SolanaKeccak256MerkleChannel, _>(&mutated, &s5, &shape5, |_| {})
    }))
    .expect("native profile_phases must not panic on shortened queried_values");
    let err = native_res.expect_err("profile_phases must reject shortened queried_values");
    assert_eq!(err.error_code(), 15);

    // 2. In-VM `aten_profile.so` returns `Custom(15)` without aborting.
    let r = run_in_litesvm(
        &profile_bytes,
        &mutated,
        &[3, 5],
        SUFFICIENT_CU_BUDGET,
        MAX_SOLANA_HEAP,
    );
    assert_custom_error(&r, 15, "aten_profile shortened queried_values");
    println!(
        "  [aten_profile shortened queried_values] native=Custom(15) vm=Custom(15) cu={}",
        r.compute_units
    );
}

/// Re-review E2 finding 1: enforces the decode allocation budget (`MAX_DECODE_ALLOC_BYTES`)
/// on Astra's 346,908-byte combined-witness case (`Custom(16)`) and verifies that proofs
/// padded right under the budget across the worst-case witness families still return an
/// ordinary error (`Custom(4)`) inside a 256 KiB heap frame without OOM-aborting.
#[test]
fn vm_enforces_decode_alloc_budget_for_astra_and_at_budget_proofs() {
    let aten_bytes = load_so(aten_so_path(), "ATEN_SO");
    let s10 = WideFibonacciStatement::new(10).unwrap();
    let shape10 = ProofShape::for_default(&s10).unwrap();
    let valid10 = load_fixture("wide_fib_cairo_defaults.bincode");
    let base = decode_checked::<Keccak256MerkleHasher>(&valid10, &shape10).unwrap();
    let base_alloc = validate_proof_bytes_zero_alloc(&valid10, &shape10, KECCAK_HASH_BYTES)
        .unwrap()
        .decode_alloc_bytes;

    // 1. Astra's combined-witness case: first FRI hash witness = 1,540 zero hashes,
    //    inner layer i = 140 * (10 - i) zero hashes (346,908 B <= 392,704 B byte cap).
    let mut astra = base.clone();
    astra.0.fri_proof.first_layer.decommitment.hash_witness = vec![Keccak256Hash([0; 32]); 1540];
    for (i, layer) in astra.0.fri_proof.inner_layers.iter_mut().enumerate() {
        layer.decommitment.hash_witness = vec![Keccak256Hash([0; 32]); 140 * (10 - i)];
    }
    let astra_bytes = serialize_fixint(&astra);
    assert_eq!(astra_bytes.len(), 346_908);
    assert!(astra_bytes.len() <= shape10.max_proof_bytes());
    let native_astra_err = verify_syscall(&astra_bytes, &s10)
        .expect_err("native verify_syscall must reject Astra combined-witness case");
    assert_eq!(native_astra_err.error_code(), 16);

    let vm_astra = run_in_litesvm(
        &aten_bytes,
        &astra_bytes,
        &[0, 10],
        SUFFICIENT_CU_BUDGET,
        MAX_SOLANA_HEAP,
    );
    assert_custom_error(
        &vm_astra,
        16,
        "aten.so Astra combined-witness alloc budget",
    );
    println!(
        "  [astra combined-witness ({} B)] native=Custom(16) vm=Custom(16) cu={}",
        astra_bytes.len(),
        vm_astra.compute_units
    );

    // 2. Padded-witness proof right under MAX_DECODE_ALLOC_BYTES (first_layer maxed to 1,540
    //    hashes, remaining budget in inner-layer hash witnesses) returns Custom(4), not OOM.
    let mut near_a = base.clone();
    let mut rem_hashes = (MAX_DECODE_ALLOC_BYTES - base_alloc) / KECCAK_HASH_BYTES;
    let max_first = 70 * 2 * 11;
    let add_first = rem_hashes
        .min(max_first - near_a.0.fri_proof.first_layer.decommitment.hash_witness.len());
    near_a
        .0
        .fri_proof
        .first_layer
        .decommitment
        .hash_witness
        .extend(vec![Keccak256Hash([0; 32]); add_first]);
    rem_hashes -= add_first;
    for (i, layer) in near_a.0.fri_proof.inner_layers.iter_mut().enumerate() {
        let max_h = 70 * 2 * (11 - (i + 1));
        let add = rem_hashes.min(max_h - layer.decommitment.hash_witness.len());
        layer
            .decommitment
            .hash_witness
            .extend(vec![Keccak256Hash([0; 32]); add]);
        rem_hashes -= add;
    }
    let near_a_bytes = serialize_fixint(&near_a);
    let near_a_off =
        validate_proof_bytes_zero_alloc(&near_a_bytes, &shape10, KECCAK_HASH_BYTES).unwrap();
    assert!(near_a_off.decode_alloc_bytes <= MAX_DECODE_ALLOC_BYTES);
    assert!(near_a_off.decode_alloc_bytes + KECCAK_HASH_BYTES > MAX_DECODE_ALLOC_BYTES);
    assert_eq!(verify_syscall(&near_a_bytes, &s10).unwrap_err().error_code(), 4);
    let vm_near_a = run_in_litesvm(
        &aten_bytes,
        &near_a_bytes,
        &[0, 10],
        SUFFICIENT_CU_BUDGET,
        MAX_SOLANA_HEAP,
    );
    assert_custom_error(
        &vm_near_a,
        4,
        "at-budget padded FRI hash-witness proof inside 256 KiB heap",
    );
    let heap_a = vm_near_a
        .logs
        .iter()
        .find(|l| l.contains("aten heap:"))
        .cloned()
        .unwrap_or_default();
    println!(
        "  [at-budget FRI hash-witness (alloc={} / {}, bytes={})] vm=Custom(4) cu={} {heap_a}",
        near_a_off.decode_alloc_bytes,
        MAX_DECODE_ALLOC_BYTES,
        near_a_bytes.len(),
        vm_near_a.compute_units
    );

    // 3. Padded-witness proof right under MAX_DECODE_ALLOC_BYTES maximizing FRI value witnesses
    //    first (16 B steps), then FRI hash witnesses, returns Custom(4), not OOM.
    let mut near_d = base;
    let mut rem_bytes = MAX_DECODE_ALLOC_BYTES - base_alloc;
    let add_f = (rem_bytes / 16).min(70 - near_d.0.fri_proof.first_layer.fri_witness.len());
    near_d
        .0
        .fri_proof
        .first_layer
        .fri_witness
        .extend(vec![SecureField::from_u32_unchecked(1, 0, 0, 0); add_f]);
    rem_bytes -= add_f * 16;
    for layer in &mut near_d.0.fri_proof.inner_layers {
        let add_i = (rem_bytes / 16).min(70 - layer.fri_witness.len());
        layer
            .fri_witness
            .extend(vec![SecureField::from_u32_unchecked(1, 0, 0, 0); add_i]);
        rem_bytes -= add_i * 16;
    }
    let mut rh = rem_bytes / KECCAK_HASH_BYTES;
    let add_first_d = rh
        .min(max_first - near_d.0.fri_proof.first_layer.decommitment.hash_witness.len());
    near_d
        .0
        .fri_proof
        .first_layer
        .decommitment
        .hash_witness
        .extend(vec![Keccak256Hash([0; 32]); add_first_d]);
    rh -= add_first_d;
    for (i, layer) in near_d.0.fri_proof.inner_layers.iter_mut().enumerate() {
        let max_h = 70 * 2 * (11 - (i + 1));
        let add = rh.min(max_h - layer.decommitment.hash_witness.len());
        layer
            .decommitment
            .hash_witness
            .extend(vec![Keccak256Hash([0; 32]); add]);
        rh -= add;
    }
    let near_d_bytes = serialize_fixint(&near_d);
    let near_d_off =
        validate_proof_bytes_zero_alloc(&near_d_bytes, &shape10, KECCAK_HASH_BYTES).unwrap();
    assert!(near_d_off.decode_alloc_bytes <= MAX_DECODE_ALLOC_BYTES);
    assert!(near_d_off.decode_alloc_bytes + KECCAK_HASH_BYTES > MAX_DECODE_ALLOC_BYTES);
    assert_eq!(verify_syscall(&near_d_bytes, &s10).unwrap_err().error_code(), 4);
    let vm_near_d = run_in_litesvm(
        &aten_bytes,
        &near_d_bytes,
        &[0, 10],
        SUFFICIENT_CU_BUDGET,
        MAX_SOLANA_HEAP,
    );
    assert_custom_error(
        &vm_near_d,
        4,
        "at-budget padded FRI val+hash witness proof inside 256 KiB heap",
    );
    let heap_d = vm_near_d
        .logs
        .iter()
        .find(|l| l.contains("aten heap:"))
        .cloned()
        .unwrap_or_default();
    println!(
        "  [at-budget FRI val+hash witness (alloc={} / {}, bytes={})] vm=Custom(4) cu={} {heap_d}",
        near_d_off.decode_alloc_bytes,
        MAX_DECODE_ALLOC_BYTES,
        near_d_bytes.len(),
        vm_near_d.compute_units
    );
}

/// Re-review E2 finding 2: `aten-profile` must run the zero-allocation walk BEFORE raw
/// bincode deserialization, so Astra's 12,000-column case returns `Custom(7)` and the
/// 346,908-byte combined-witness case returns `Custom(16)` without exhausting the heap.
#[test]
fn vm_profile_rejects_malformed_before_raw_decode() {
    let profile_bytes = load_so(profile_so_path(), "ATEN_PROFILE_SO");

    // 1. Astra's 12,000-column case on `wide_fib_cairo_log5` (`[3, 5]`) -> Custom(7).
    let valid5 = load_fixture("wide_fib_cairo_log5.bincode");
    let s5 = WideFibonacciStatement::new(5).unwrap();
    let shape5 = ProofShape::for_default(&s5).unwrap();
    let mut astra_12000 = Vec::with_capacity(valid5.len() + 12_000 * 8);
    astra_12000.extend_from_slice(&valid5[..152]);
    astra_12000.extend_from_slice(&12_000u64.to_le_bytes());
    astra_12000.resize(astra_12000.len() + 12_000 * 8, 0u8);
    astra_12000.extend_from_slice(&valid5[160..]);
    assert_eq!(astra_12000.len(), 119_788);

    let native_err5 = profile_phases::<SolanaKeccak256MerkleChannel, _>(
        &astra_12000,
        &s5,
        &shape5,
        |_| {},
    )
    .expect_err("native profile_phases must reject Astra 12,000-col case");
    assert_eq!(native_err5.error_code(), 7);

    let vm_r5 = run_in_litesvm(
        &profile_bytes,
        &astra_12000,
        &[3, 5],
        SUFFICIENT_CU_BUDGET,
        MAX_SOLANA_HEAP,
    );
    assert_custom_error(
        &vm_r5,
        7,
        "aten_profile Astra 12,000-col case before raw bincode",
    );
    println!(
        "  [aten_profile Astra 12,000-col case] native=Custom(7) vm=Custom(7) cu={}",
        vm_r5.compute_units
    );

    // 2. Astra's 346,908-byte combined-witness case on `wide_fib_cairo_defaults` (`[3, 10]`) -> Custom(16).
    let valid10 = load_fixture("wide_fib_cairo_defaults.bincode");
    let s10 = WideFibonacciStatement::new(10).unwrap();
    let shape10 = ProofShape::for_default(&s10).unwrap();
    let mut astra_comb = decode_checked::<Keccak256MerkleHasher>(&valid10, &shape10).unwrap();
    astra_comb.0.fri_proof.first_layer.decommitment.hash_witness =
        vec![Keccak256Hash([0; 32]); 1540];
    for (i, layer) in astra_comb.0.fri_proof.inner_layers.iter_mut().enumerate() {
        layer.decommitment.hash_witness = vec![Keccak256Hash([0; 32]); 140 * (10 - i)];
    }
    let astra_comb_bytes = serialize_fixint(&astra_comb);

    let native_err10 = profile_phases::<SolanaKeccak256MerkleChannel, _>(
        &astra_comb_bytes,
        &s10,
        &shape10,
        |_| {},
    )
    .expect_err("native profile_phases must reject Astra combined-witness case");
    assert_eq!(native_err10.error_code(), 16);

    let vm_r10 = run_in_litesvm(
        &profile_bytes,
        &astra_comb_bytes,
        &[3, 10],
        SUFFICIENT_CU_BUDGET,
        MAX_SOLANA_HEAP,
    );
    assert_custom_error(
        &vm_r10,
        16,
        "aten_profile Astra combined-witness case before raw bincode",
    );
    println!(
        "  [aten_profile Astra combined-witness case] native=Custom(16) vm=Custom(16) cu={}",
        vm_r10.compute_units
    );
}

// --- Step 0.4a split-step profiling harness (measurement only) ---

fn run_in_litesvm_with_ctx(
    program_bytes: &[u8],
    proof_bytes: &[u8],
    ctx_bytes: Option<&[u8]>,
    ix_data: &[u8],
    cu_limit: u64,
    heap_bytes: u32,
) -> VmRunOutcome {
    let mut svm = LiteSVM::new();
    let payer = Keypair::new();
    let payer_addr = payer.pubkey();
    svm.airdrop(&payer_addr, 10 * LAMPORTS_PER_SOL).unwrap();

    let program_id = Address::new_unique();
    svm.add_program(program_id, program_bytes)
        .expect("add_program failed");

    let proof_account_addr = Address::new_unique();
    svm.set_account(
        proof_account_addr,
        Account {
            lamports: LAMPORTS_PER_SOL,
            data: proof_bytes.to_vec(),
            owner: program_id,
            executable: false,
            rent_epoch: 0,
        },
    )
    .expect("set_account proof failed");

    let mut metas = vec![AccountMeta::new_readonly(proof_account_addr, false)];
    if let Some(ctx) = ctx_bytes {
        let ctx_addr = Address::new_unique();
        svm.set_account(
            ctx_addr,
            Account {
                lamports: LAMPORTS_PER_SOL,
                data: ctx.to_vec(),
                owner: program_id,
                executable: false,
                rent_epoch: 0,
            },
        )
        .expect("set_account ctx failed");
        metas.push(AccountMeta::new_readonly(ctx_addr, false));
    }

    let use_custom_budget = cu_limit > 1_400_000;
    if use_custom_budget {
        let mut budget = ComputeBudget::new_with_defaults(false);
        budget.compute_unit_limit = cu_limit;
        budget.heap_size = heap_bytes;
        svm = svm.with_compute_budget(budget);
    }

    let mut ixs = Vec::new();
    if !use_custom_budget {
        ixs.push(ComputeBudgetInstruction::set_compute_unit_limit(
            cu_limit as u32,
        ));
        if heap_bytes > 32 * 1024 {
            ixs.push(ComputeBudgetInstruction::request_heap_frame(heap_bytes));
        }
    }
    ixs.push(Instruction {
        program_id,
        accounts: metas,
        data: ix_data.to_vec(),
    });

    let tx = Transaction::new(
        &[&payer],
        Message::new(&ixs, Some(&payer_addr)),
        svm.latest_blockhash(),
    );

    match svm.send_transaction(tx) {
        Ok(meta) => VmRunOutcome {
            succeeded: true,
            compute_units: meta.compute_units_consumed,
            err: None,
            logs: meta.logs,
        },
        Err(failed) => VmRunOutcome {
            succeeded: false,
            compute_units: failed.meta.compute_units_consumed,
            err: Some(failed.err),
            logs: failed.meta.logs,
        },
    }
}

fn parse_heap_stats(logs: &[String]) -> Option<(usize, usize, usize, usize)> {
    for l in logs {
        if let Some(rest) = l.strip_prefix("Program log: aten-profile heap: ") {
            let mut peak_bump = 0;
            let mut peak_live = 0;
            let mut total_alloc = 0;
            let mut count = 0;
            for tok in rest.split_whitespace() {
                if let Some(v) = tok.strip_prefix("peak_bump=") {
                    peak_bump = v.parse().ok()?;
                } else if let Some(v) = tok.strip_prefix("peak_live=") {
                    peak_live = v.parse().ok()?;
                } else if let Some(v) = tok.strip_prefix("total_alloc=") {
                    total_alloc = v.parse().ok()?;
                } else if let Some(v) = tok.strip_prefix("count=") {
                    count = v.parse().ok()?;
                }
            }
            return Some((peak_bump, peak_live, total_alloc, count));
        }
    }
    None
}

struct DetailedOffsets {
    commitments: u32,
    oods_pow: u32,
    sampled_values: u32,
    decommitments: [u32; 3],
    queried_values: [u32; 3],
    fri_first_layer: u32,
    fri_inner_layers: Vec<u32>,
    fri_last_layer_poly: u32,
    fri_pow: u32,
}

fn scan_bincode_offsets(bytes: &[u8]) -> DetailedOffsets {
    let mut pos = 32usize; // PcsConfig
    let read_u64 = |p: &mut usize| -> usize {
        let v = u64::from_le_bytes(bytes[*p..*p + 8].try_into().unwrap()) as usize;
        *p += 8;
        v
    };
    let commitments = pos as u32;
    let n_comm = read_u64(&mut pos);
    pos += n_comm * 32;

    let oods_pow = pos as u32;
    pos += 8;

    let sampled_values = pos as u32;
    let sv_trees = read_u64(&mut pos);
    for _ in 0..sv_trees {
        let sv_cols = read_u64(&mut pos);
        for _ in 0..sv_cols {
            let n_pts = read_u64(&mut pos);
            pos += n_pts * 16;
        }
    }

    let dc_trees = read_u64(&mut pos);
    assert_eq!(dc_trees, 3);
    let mut decommitments = [0u32; 3];
    for t in 0..3 {
        decommitments[t] = pos as u32;
        let n_h = read_u64(&mut pos);
        pos += n_h * 32;
    }

    let qv_trees = read_u64(&mut pos);
    assert_eq!(qv_trees, 3);
    let mut queried_values = [0u32; 3];
    for t in 0..3 {
        queried_values[t] = pos as u32;
        let n_cols = read_u64(&mut pos);
        for _ in 0..n_cols {
            let n_vals = read_u64(&mut pos);
            pos += n_vals * 4;
        }
    }

    let fri_first_layer = pos as u32;
    let fw0 = read_u64(&mut pos);
    pos += fw0 * 16;
    let hw0 = read_u64(&mut pos);
    pos += hw0 * 32 + 32;

    let n_inner = read_u64(&mut pos);
    let mut fri_inner_layers = Vec::with_capacity(n_inner);
    for _ in 0..n_inner {
        fri_inner_layers.push(pos as u32);
        let fw = read_u64(&mut pos);
        pos += fw * 16;
        let hw = read_u64(&mut pos);
        pos += hw * 32 + 32;
    }

    let fri_last_layer_poly = pos as u32;
    let n_coeffs = read_u64(&mut pos);
    pos += n_coeffs * 16 + 4;

    let fri_pow = pos as u32;
    pos += 8;
    assert_eq!(pos, bytes.len(), "offset scan must hit exact EOF");

    DetailedOffsets {
        commitments,
        oods_pow,
        sampled_values,
        decommitments,
        queried_values,
        fri_first_layer,
        fri_inner_layers,
        fri_last_layer_poly,
        fri_pow,
    }
}

struct NativeSplitTrace {
    random_coeff: SecureField,
    oods_point: stwo::core::circle::CirclePoint<SecureField>,
    quotient_coeff: SecureField,
    fri_commit_digest: Keccak256Hash,
    query_positions: Vec<usize>,
    first_layer_queries: stwo::core::queries::Queries,
    first_layer_evals: Vec<SecureField>,
    inner_inputs: Vec<(stwo::core::queries::Queries, Vec<SecureField>)>,
    last_layer_queries: stwo::core::queries::Queries,
    last_layer_evals: Vec<SecureField>,
}

fn derive_native_split_trace(
    valid_proof_bytes: &[u8],
    statement: &WideFibonacciStatement,
    shape: &ProofShape,
) -> NativeSplitTrace {
    use core::iter::zip;
    use stwo::core::air::{Component, Components};
    use stwo::core::circle::CirclePoint;
    use stwo::core::fields::qm31::SECURE_EXTENSION_DEGREE;
    use stwo::core::fri::{CirclePolyDegreeBound, FriVerifier};
    use stwo::core::pcs::CommitmentSchemeVerifier;
    use stwo::core::pcs::quotients::{PointSample, fri_answers};
    use stwo::core::pcs::utils::TreeVec;
    use stwo::core::proof_of_work::OODS_POW_BITS;
    use stwo::core::verifier::COMPOSITION_LOG_SPLIT;

    // Confirm valid proof passes full native upstream verifier with transcript binding.
    let one_tx_res = verify_syscall(valid_proof_bytes, statement);
    println!(
        "  [derive_native_split_trace log_n={}] native verify_syscall={:?}",
        statement.log_n_rows(),
        one_tx_res.as_ref().map(|_| "Ok")
    );

    let proof: StarkProof<SolanaKeccak256Hasher> = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .reject_trailing_bytes()
        .deserialize(valid_proof_bytes)
        .expect("valid fixture must deserialize");
    let config = shape.pcs_config();
    let statement_id = statement.id();
    let component = statement.profile_component();
    let sizes = statement.profile_trace_log_degree_bounds();

    // Verify full upstream `stwo::core::verifier::verify` with SolanaKeccak256MerkleChannel.
    {
        let mut ch = SolanaKeccak256Channel::default();
        bind_transcript(&mut ch, statement_id, config);
        let mut cs = CommitmentSchemeVerifier::<SolanaKeccak256MerkleChannel>::new(config);
        for (c, s) in proof.commitments.0[..sizes.len()].iter().zip(sizes.0.iter()) {
            cs.commit(*c, s, &mut ch);
        }
        stwo::core::verifier::verify(&[&component], &mut ch, &mut cs, proof.clone())
            .expect("valid fixture must pass upstream stwo::core::verifier::verify");
    }

    let mut channel = SolanaKeccak256Channel::default();
    bind_transcript(&mut channel, statement_id, config);

    let mut commitment_scheme =
        CommitmentSchemeVerifier::<SolanaKeccak256MerkleChannel>::new(config);
    for (commitment, col_sizes) in proof.commitments.0[..sizes.len()].iter().zip(sizes.0.iter()) {
        commitment_scheme.commit(*commitment, col_sizes, &mut channel);
    }
    let components = Components {
        components: vec![&component as &dyn Component],
        n_preprocessed_columns: 0,
    };
    let split_composition_log_degree_bound =
        components.composition_log_degree_bound() - COMPOSITION_LOG_SPLIT;
    let lifting_log_size = config
        .trace_lifting_log_size
        .max(split_composition_log_degree_bound + config.fri_params.log_blowup_factor);
    let max_log_degree_bound = lifting_log_size - config.fri_params.log_blowup_factor;

    let random_coeff = channel.draw_secure_felt();
    commitment_scheme.commit(
        *proof.commitments.last().unwrap(),
        &[max_log_degree_bound; 2 * SECURE_EXTENSION_DEGREE],
        &mut channel,
    );

    assert!(channel.verify_pow_nonce(OODS_POW_BITS, proof.oods_proof_of_work));
    channel.mix_u64(proof.oods_proof_of_work);
    let oods_point = CirclePoint::<SecureField>::get_random_point(&mut channel);

    let mut sample_points = components.mask_points(oods_point, max_log_degree_bound, false);
    sample_points.push(vec![vec![oods_point]; 2 * SECURE_EXTENSION_DEGREE]);

    let comp_eval = proof
        .extract_composition_oods_eval(oods_point, max_log_degree_bound)
        .unwrap();
    assert_eq!(
        comp_eval,
        components.eval_composition_polynomial_at_point(
            oods_point,
            &proof.sampled_values,
            random_coeff,
            max_log_degree_bound,
        )
    );

    let pcs_proof = proof.0;
    channel.mix_felts(&pcs_proof.sampled_values.clone().flatten_cols());
    let quotient_coeff = channel.draw_secure_felt();
    let fri_commit_digest = channel.digest();

    let bound = CirclePolyDegreeBound::new(max_log_degree_bound);
    let mut fri_verifier = FriVerifier::<SolanaKeccak256MerkleChannel>::commit(
        &mut channel,
        config.fri_params,
        pcs_proof.fri_proof,
        bound,
    )
    .expect("FRI commit must succeed");
    fri_verifier
        .verify_proof_of_work(&mut channel)
        .expect("FRI PoW must succeed");
    let query_positions = fri_verifier.sample_query_positions(&mut channel);

    let samples = sample_points
        .zip_cols(pcs_proof.sampled_values)
        .map_cols(|(pts, vals)| {
            zip(pts, vals)
                .map(|(point, value)| PointSample { point, value })
                .collect::<Vec<_>>()
        });
    let column_log_sizes: TreeVec<Vec<u32>> = commitment_scheme
        .trees
        .as_ref()
        .map(|tree| tree.column_log_sizes.clone());
    let answers = fri_answers(
        column_log_sizes,
        samples,
        quotient_coeff,
        &query_positions,
        pcs_proof.queried_values,
        lifting_log_size,
    )
    .expect("fri_answers must succeed");

    // Drive upstream vendored FRI layer code step by step in `FriVerifier::decommit` order.
    let first_layer_queries = fri_verifier.queries.take().unwrap();
    let first_layer_evals = answers.clone();
    let sparse = fri_verifier
        .first_layer
        .verify(&first_layer_queries, answers)
        .expect("first layer must verify");
    let mut cur_queries = first_layer_queries.fold(fri_verifier.params.fold_step);
    let mut cur_evals = sparse.fold_circle(
        fri_verifier.first_layer.folding_alpha,
        fri_verifier.first_layer.column_commitment_domain,
        fri_verifier.params.fold_step,
    );

    let mut inner_inputs = Vec::with_capacity(fri_verifier.inner_layers.len());
    for layer in &fri_verifier.inner_layers {
        inner_inputs.push((cur_queries.clone(), cur_evals.clone()));
        (cur_queries, cur_evals) = layer
            .verify_and_fold(cur_queries, cur_evals)
            .expect("inner layer must verify");
    }
    let last_layer_queries = cur_queries.clone();
    let last_layer_evals = cur_evals.clone();
    fri_verifier
        .decommit_last_layer(cur_queries, cur_evals)
        .expect("last layer must verify");

    NativeSplitTrace {
        random_coeff,
        oods_point,
        quotient_coeff,
        fri_commit_digest,
        query_positions,
        first_layer_queries,
        first_layer_evals,
        inner_inputs,
        last_layer_queries,
        last_layer_evals,
    }
}

fn make_ctx(
    offsets: &DetailedOffsets,
    trace: &NativeSplitTrace,
    layer_queries: Option<&stwo::core::queries::Queries>,
    layer_evals: Option<&[SecureField]>,
) -> Vec<u8> {
    let (lq_log, lq_pos, l_evals) = match (layer_queries, layer_evals) {
        (Some(q), Some(e)) => (q.log_domain_size, q.positions.clone(), e.to_vec()),
        _ => (0, Vec::new(), Vec::new()),
    };
    SplitStepCtx {
        off_commitments: offsets.commitments,
        off_oods_pow: offsets.oods_pow,
        off_sampled_values: offsets.sampled_values,
        off_decommitments: offsets.decommitments,
        off_queried_values: offsets.queried_values,
        off_fri_first_layer: offsets.fri_first_layer,
        off_fri_inner_layers: offsets.fri_inner_layers.clone(),
        off_fri_last_layer_poly: offsets.fri_last_layer_poly,
        off_fri_pow: offsets.fri_pow,
        random_coeff: trace.random_coeff,
        oods_point: trace.oods_point,
        quotient_coeff: trace.quotient_coeff,
        fri_commit_digest: trace.fri_commit_digest,
        query_positions: trace.query_positions.clone(),
        layer_queries_log_domain_size: lq_log,
        layer_queries_positions: lq_pos,
        layer_evals: l_evals,
    }
    .to_bytes()
}

/// Step 0.4a Part 3: measure every would-be split step in LiteSVM with the syscall
/// hasher across three inputs:
/// 1. `wide_fib_cairo_defaults` (`log_n_rows = 10`)
/// 2. `wide_fib_cairo_log14` (`log_n_rows = 14`, valid)
/// 3. Malformed `log_n_rows = 14` with witnesses at the largest sizes admitted by the walk.
#[test]
fn vm_profile_split_steps_0_4a() {
    let profile_bytes = load_so(profile_so_path(), "ATEN_PROFILE_SO");
    println!(
        "\n=== Step 0.4a Split-Step Profiling (aten_profile.so = {} B, syscall hasher, 256 KiB heap) ===",
        profile_bytes.len()
    );

    let s10 = WideFibonacciStatement::new(10).unwrap();
    let shape10 = ProofShape::for_default(&s10).unwrap();
    let bytes10 = load_fixture("wide_fib_cairo_defaults.bincode");
    let trace10 = derive_native_split_trace(&bytes10, &s10, &shape10);

    let s14 = WideFibonacciStatement::new(14).unwrap();
    let shape14 = ProofShape::for_default(&s14).unwrap();
    let bytes14 = load_fixture("wide_fib_cairo_log14.bincode");
    let trace14 = derive_native_split_trace(&bytes14, &s14, &shape14);

    // Build Input 3A: malformed log_n_rows = 14 with EVERY witness padded to the exact
    // per-layer upper bound admitted by the split walk (valid hashes kept first so
    // Merkle verification executes every level and fails only at WitnessTooLong after
    // cloning the full witness vector; fri_witness kept exact so verify reaches Merkle).
    let base14 = decode_fixint(&bytes14);
    let cfg14 = shape14.pcs_config();
    let n_q = cfg14.fri_params.n_queries; // 70
    let trace_h = cfg14.trace_lifting_log_size as usize; // 15
    let fold_step = cfg14.fri_params.fold_step as usize; // 1
    let group_size = 1usize << fold_step; // 2

    let mut mal_split = base14.clone();
    mal_split.0.decommitments[1]
        .hash_witness
        .resize(n_q * trace_h, Keccak256Hash([0x5a; 32]));
    mal_split.0.decommitments[2]
        .hash_witness
        .resize(n_q * trace_h, Keccak256Hash([0x5a; 32]));
    mal_split
        .0
        .fri_proof
        .first_layer
        .decommitment
        .hash_witness
        .resize(n_q * group_size * trace_h, Keccak256Hash([0x5a; 32]));
    for (k, layer) in mal_split.0.fri_proof.inner_layers.iter_mut().enumerate() {
        let layer_h = trace_h - (k + 1) * fold_step;
        layer
            .decommitment
            .hash_witness
            .resize(n_q * group_size * layer_h, Keccak256Hash([0x5a; 32]));
    }
    let bytes14_mal_split = serialize_fixint(&mal_split);
    assert!(
        bytes14_mal_split.len() <= shape14.max_proof_bytes(),
        "malformed split-max proof {} exceeds max_proof_bytes {}",
        bytes14_mal_split.len(),
        shape14.max_proof_bytes()
    );

    // Also build Input 3B: malformed log_n_rows = 14 admitted EVEN BY THE ONE-TX WALK
    // (with MAX_DECODE_ALLOC_BYTES = 147,456): first_layer padded to full 2,100 hashes
    // (67,200 B), other witnesses cleared so total decode_alloc_bytes <= 147,456 B.
    let mut mal_onetx_first = base14.clone();
    mal_onetx_first.0.decommitments[1].hash_witness.clear();
    mal_onetx_first.0.decommitments[2].hash_witness.clear();
    mal_onetx_first
        .0
        .fri_proof
        .first_layer
        .decommitment
        .hash_witness
        .resize(n_q * group_size * trace_h, Keccak256Hash([0x5a; 32]));
    for layer in &mut mal_onetx_first.0.fri_proof.inner_layers {
        layer.decommitment.hash_witness.clear();
    }
    let bytes14_mal_onetx = serialize_fixint(&mal_onetx_first);
    let off_onetx = validate_proof_bytes_zero_alloc(&bytes14_mal_onetx, &shape14, KECCAK_HASH_BYTES)
        .expect("single-layer max first_layer (2,100 hashes) is admitted even by one-tx walk");
    let walk14_res = validate_proof_bytes_zero_alloc(&bytes14, &shape14, KECCAK_HASH_BYTES);
    println!(
        "  [Walk admission at log_n_rows=14] valid14: bytes={} one_tx_walk={:?} (max={}); \
         mal_onetx_first (first_layer=2100 hashes=67200 B): bytes={} decode_alloc={} B (ADMITTED by one-tx walk!); \
         mal_split_all_max: bytes={} (max_proof_bytes={}, rejected by one-tx walk as AllocBudgetExceeded, admitted by split walk without full-decode budget)",
        bytes14.len(),
        walk14_res,
        MAX_DECODE_ALLOC_BYTES,
        bytes14_mal_onetx.len(),
        off_onetx.decode_alloc_bytes,
        bytes14_mal_split.len(),
        shape14.max_proof_bytes(),
    );

    // Confirm one-tx walk rejects mal_split_all_max with Custom(16) and accepts mal_onetx_first.
    assert!(matches!(
        validate_proof_bytes_zero_alloc(&bytes14_mal_split, &shape14, KECCAK_HASH_BYTES),
        Err(VerifierError::AllocBudgetExceeded { .. })
    ));

    let run_suite = |label: &str,
                     log_n: u8,
                     proof_bytes: &[u8],
                     trace: &NativeSplitTrace,
                     is_malformed: bool| {
        let offsets = scan_bincode_offsets(proof_bytes);
        let base_ctx = make_ctx(&offsets, trace, None, None);
        println!(
            "\n--- {label} (log_n_rows={log_n}, proof={} B, distinct_q={}, inner_layers={}) ---",
            proof_bytes.len(),
            trace.query_positions.len(),
            offsets.fri_inner_layers.len()
        );
        println!(
            "  {:<26} {:>10} {:>10} {:>10} {:>10} {:>12}  detail",
            "step", "tx_cu", "peak_bump", "peak_live", "allocs", "outcome"
        );

        let report = |name: &str, r: &VmRunOutcome, expected_code: u32| {
            assert_custom_error(r, expected_code, &format!("{label}/{name}"));
            let (pb, pl, _ta, cnt) = parse_heap_stats(&r.logs).unwrap_or_else(|| {
                panic!(
                    "{label}/{name}: missing `aten-profile heap:` log line (logs={:?})",
                    r.logs
                )
            });
            assert!(
                pb > 0 && cnt > 0,
                "{label}/{name}: expected non-zero heap stats, got peak_bump={pb} allocs={cnt}"
            );
            let err_str = format!("Custom({expected_code})");
            let phases = parse_phase_cus(&r.logs);
            let detail = if phases.is_empty() {
                String::new()
            } else {
                phases
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            };
            println!(
                "  {:<26} {:>10} {:>10} {:>10} {:>10} {:>12}  {}",
                name, r.compute_units, pb, pl, cnt, err_str, detail
            );
        };

        // 1. Zero-allocation walk (one-tx walk & split walk without decode budget)
        let r_walk10 = run_in_litesvm_with_ctx(
            &profile_bytes,
            proof_bytes,
            None,
            &[10, log_n],
            SUFFICIENT_CU_BUDGET,
            MAX_SOLANA_HEAP,
        );
        let walk_one_tx_code = if !is_malformed && log_n < 14 {
            ERR_PROFILE_ONLY
        } else {
            16 // AllocBudgetExceeded
        };
        report("walk_one_tx", &r_walk10, walk_one_tx_code);

        let r_walk19 = run_in_litesvm_with_ctx(
            &profile_bytes,
            proof_bytes,
            None,
            &[19, log_n],
            SUFFICIENT_CU_BUDGET,
            MAX_SOLANA_HEAP,
        );
        report("walk_split_no_budget", &r_walk19, ERR_PROFILE_ONLY);

        // 2. Transcript phase (P1+P2+P3+P5+P6+exact q check)
        let r_tr = run_in_litesvm_with_ctx(
            &profile_bytes,
            proof_bytes,
            Some(&base_ctx),
            &[11, log_n],
            SUFFICIENT_CU_BUDGET,
            MAX_SOLANA_HEAP,
        );
        report("transcript", &r_tr, ERR_PROFILE_ONLY);

        // 3. OODS check (P4)
        let r_oods = run_in_litesvm_with_ctx(
            &profile_bytes,
            proof_bytes,
            Some(&base_ctx),
            &[12, log_n],
            SUFFICIENT_CU_BUDGET,
            MAX_SOLANA_HEAP,
        );
        report("oods_check", &r_oods, ERR_PROFILE_ONLY);

        // 4. Each Merkle tree (0, 1, 2)
        for t in 0..3u8 {
            let r_m = run_in_litesvm_with_ctx(
                &profile_bytes,
                proof_bytes,
                Some(&base_ctx),
                &[13, log_n, t],
                SUFFICIENT_CU_BUDGET,
                MAX_SOLANA_HEAP,
            );
            let merkle_code = if !is_malformed || t == 0 {
                ERR_PROFILE_ONLY
            } else {
                4 // VerificationError (Merkle WitnessTooLong)
            };
            report(&format!("merkle_tree_{t}"), &r_m, merkle_code);
        }

        // 5. fri_answers for 1 row, 10 rows, and 14 rows
        for n_rows in [1u8, 10, 14] {
            let r_fa = run_in_litesvm_with_ctx(
                &profile_bytes,
                proof_bytes,
                Some(&base_ctx),
                &[14, log_n, 0, n_rows],
                SUFFICIENT_CU_BUDGET,
                MAX_SOLANA_HEAP,
            );
            report(&format!("fri_answers_{n_rows}row"), &r_fa, ERR_PROFILE_ONLY);
        }

        // 6. Replay of FriVerifier::commit from stored digest
        let r_rep = run_in_litesvm_with_ctx(
            &profile_bytes,
            proof_bytes,
            Some(&base_ctx),
            &[15, log_n],
            SUFFICIENT_CU_BUDGET,
            MAX_SOLANA_HEAP,
        );
        report("fri_commit_replay", &r_rep, ERR_PROFILE_ONLY);

        // 7. First FRI layer (commit replay + first_layer.verify + fold_circle + queries.fold)
        let ctx_first = make_ctx(
            &offsets,
            trace,
            Some(&trace.first_layer_queries),
            Some(&trace.first_layer_evals),
        );
        let r_f0 = run_in_litesvm_with_ctx(
            &profile_bytes,
            proof_bytes,
            Some(&ctx_first),
            &[16, log_n],
            SUFFICIENT_CU_BUDGET,
            MAX_SOLANA_HEAP,
        );
        let fri_layer_code = if is_malformed { 4 } else { ERR_PROFILE_ONLY };
        report("fri_first_layer", &r_f0, fri_layer_code);

        // 8. Each inner FRI layer (commit replay + inner_layers[k].verify_and_fold)
        for (k, (iq, ie)) in trace.inner_inputs.iter().enumerate() {
            let ctx_k = make_ctx(&offsets, trace, Some(iq), Some(ie));
            let r_fk = run_in_litesvm_with_ctx(
                &profile_bytes,
                proof_bytes,
                Some(&ctx_k),
                &[17, log_n, k as u8],
                SUFFICIENT_CU_BUDGET,
                MAX_SOLANA_HEAP,
            );
            report(&format!("fri_inner_{k}"), &r_fk, fri_layer_code);
        }

        // 9. Last-layer check (commit replay + decommit_last_layer)
        let ctx_last = make_ctx(
            &offsets,
            trace,
            Some(&trace.last_layer_queries),
            Some(&trace.last_layer_evals),
        );
        let r_last = run_in_litesvm_with_ctx(
            &profile_bytes,
            proof_bytes,
            Some(&ctx_last),
            &[18, log_n],
            SUFFICIENT_CU_BUDGET,
            MAX_SOLANA_HEAP,
        );
        report("fri_last_layer", &r_last, ERR_PROFILE_ONLY);
    };

    run_suite("1. wide_fib_cairo_defaults", 10, &bytes10, &trace10, false);
    run_suite("2. wide_fib_cairo_log14 (valid)", 14, &bytes14, &trace14, false);
    run_suite(
        "3. malformed_log14_max_witnesses",
        14,
        &bytes14_mal_split,
        &trace14,
        true,
    );

    // Also probe malformed_log14_onetx_first_layer specifically on walk_one_tx & fri_first_layer
    // to show what the one-tx walk itself admits.
    let off_mal1 = scan_bincode_offsets(&bytes14_mal_onetx);
    let r_w1 = run_in_litesvm_with_ctx(
        &profile_bytes,
        &bytes14_mal_onetx,
        None,
        &[10, 14],
        SUFFICIENT_CU_BUDGET,
        MAX_SOLANA_HEAP,
    );
    assert_custom_error(&r_w1, ERR_PROFILE_ONLY, "mal_onetx_first walk_one_tx");
    let (pb_w1, _, _, cnt_w1) = parse_heap_stats(&r_w1.logs)
        .expect("mal_onetx_first walk_one_tx: missing `aten-profile heap:` log line");
    assert!(pb_w1 > 0 && cnt_w1 > 0);
    let ctx_f1 = make_ctx(
        &off_mal1,
        &trace14,
        Some(&trace14.first_layer_queries),
        Some(&trace14.first_layer_evals),
    );
    let r_f1 = run_in_litesvm_with_ctx(
        &profile_bytes,
        &bytes14_mal_onetx,
        Some(&ctx_f1),
        &[16, 14],
        SUFFICIENT_CU_BUDGET,
        MAX_SOLANA_HEAP,
    );
    assert_custom_error(&r_f1, 4, "mal_onetx_first fri_first_layer");
    let (pb_f1, pl_f1, _, cnt_f1) = parse_heap_stats(&r_f1.logs)
        .expect("mal_onetx_first fri_first_layer: missing `aten-profile heap:` log line");
    assert!(pb_f1 > 0 && cnt_f1 > 0);
    println!(
        "\n--- 3b. mal_onetx_first (admitted by one-tx walk, first_layer=2100 hashes=67200 B) ---\n  \
         walk_one_tx: cu={} err={:?}\n  \
         fri_first_layer: cu={} peak_bump={} peak_live={} allocs={} err={:?}",
        r_w1.compute_units, r_w1.err, r_f1.compute_units, pb_f1, pl_f1, cnt_f1, r_f1.err
    );
}

/// Runs a single profiling transaction with `[proof_account (readonly), payload_account (writable)]`.
fn run_in_litesvm_split_step(
    program_bytes: &[u8],
    proof_bytes: &[u8],
    payload_bytes: &[u8],
    ix_data: &[u8],
    cu_limit: u64,
    heap_bytes: u32,
) -> VmRunOutcome {
    let mut svm = LiteSVM::new();
    let payer = Keypair::new();
    let payer_addr = payer.pubkey();
    svm.airdrop(&payer_addr, 10 * LAMPORTS_PER_SOL).unwrap();

    let program_id = Address::new_unique();
    svm.add_program(program_id, program_bytes)
        .expect("add_program failed");

    let proof_account_addr = Address::new_unique();
    svm.set_account(
        proof_account_addr,
        Account {
            lamports: LAMPORTS_PER_SOL,
            data: proof_bytes.to_vec(),
            owner: program_id,
            executable: false,
            rent_epoch: 0,
        },
    )
    .expect("set_account proof failed");

    let payload_account_addr = Address::new_unique();
    svm.set_account(
        payload_account_addr,
        Account {
            lamports: LAMPORTS_PER_SOL,
            data: payload_bytes.to_vec(),
            owner: program_id,
            executable: false,
            rent_epoch: 0,
        },
    )
    .expect("set_account payload failed");

    let use_custom_budget = cu_limit > 1_400_000;
    if use_custom_budget {
        let mut budget = ComputeBudget::new_with_defaults(false);
        budget.compute_unit_limit = cu_limit;
        budget.heap_size = heap_bytes;
        svm = svm.with_compute_budget(budget);
    }

    let mut ixs = Vec::new();
    if !use_custom_budget {
        ixs.push(ComputeBudgetInstruction::set_compute_unit_limit(
            cu_limit as u32,
        ));
        if heap_bytes > 32 * 1024 {
            ixs.push(ComputeBudgetInstruction::request_heap_frame(heap_bytes));
        }
    }
    ixs.push(Instruction {
        program_id,
        accounts: vec![
            AccountMeta::new_readonly(proof_account_addr, false),
            AccountMeta::new(payload_account_addr, false),
        ],
        data: ix_data.to_vec(),
    });

    let tx = Transaction::new(
        &[&payer],
        Message::new(&ixs, Some(&payer_addr)),
        svm.latest_blockhash(),
    );

    match svm.send_transaction(tx) {
        Ok(meta) => VmRunOutcome {
            succeeded: true,
            compute_units: meta.compute_units_consumed,
            err: None,
            logs: meta.logs,
        },
        Err(failed) => VmRunOutcome {
            succeeded: false,
            compute_units: failed.meta.compute_units_consumed,
            err: Some(failed.err),
            logs: failed.meta.logs,
        },
    }
}

fn format_step_kind(kind: aten_verifier::split::StepKind) -> String {
    use aten_verifier::split::StepKind;
    match kind {
        StepKind::WalkAndTranscript => "WalkAndTranscript".to_string(),
        StepKind::OodsCheck => "OodsCheck".to_string(),
        StepKind::MerkleTree1 => "MerkleTree1".to_string(),
        StepKind::MerkleTrees0And2 => "MerkleTrees0And2".to_string(),
        StepKind::AnswersSetup => "AnswersSetup".to_string(),
        StepKind::AnswersBatch { start_row, max_rows } => {
            format!("AnswersBatch({start_row}..+{max_rows})")
        }
        StepKind::FriFirstVerify => "FriFirstVerify".to_string(),
        StepKind::FriFirstFold => "FriFirstFold".to_string(),
        StepKind::FriFirstVerifyAndFold => "FriFirstVerifyAndFold".to_string(),
        StepKind::FriInnerVerify { layer_idx } => format!("FriInnerVerify({layer_idx})"),
        StepKind::FriInnerFold { layer_idx } => format!("FriInnerFold({layer_idx})"),
        StepKind::FriInnerCombined {
            start_layer,
            end_layer,
        } => format!("FriInnerCombined({start_layer}..{end_layer})"),
        StepKind::FriTailAndLast {
            start_layer,
            end_layer,
        } => format!("FriTailAndLast({start_layer}..{end_layer})"),
    }
}

/// Generates `count` sorted distinct positions maximally spread across `[0, 1 << log_size)`
/// to minimize shared Merkle paths.
fn spread_positions(log_size: u32, count: usize) -> Vec<usize> {
    let n = 1usize << log_size;
    assert!(count <= n);
    (0..count).map(|i| (i * n) / count).collect()
}

/// Generates `count` sorted distinct EVEN positions maximally spread across `[0, 1 << log_size)`,
/// guaranteeing `count` distinct fold-step-1 cosets (so `count` fold subsets and `2 * count`
/// distinct Merkle leaves).
fn spread_distinct_coset_positions(log_size: u32, count: usize) -> Vec<usize> {
    let n_cosets = 1usize << (log_size - 1);
    assert!(count <= n_cosets);
    (0..count).map(|i| 2 * ((i * n_cosets) / count)).collect()
}

/// Step 0.4c: measure EVERY real `aten_verifier::split::step_syscall` step in LiteSVM
/// (256 KiB heap, `aten_profile.so` tag 20, default release profile) across four inputs:
/// 1. `wide_fib_cairo_defaults` (`log_n_rows = 10`, all 21 steps)
/// 2. Valid `wide_fib_cairo_log14` (`log_n_rows = 14`, all 29 steps)
/// 3. Malformed `log_n_rows = 14` with largest witnesses admitted by the split walk (all 29 steps)
/// 4. Adversarial worst-case query positions at `log_n_rows = 14` injected into `payload`
///    for every Merkle step and every FRI step (70 maximally spread paths / 70 distinct subsets).
#[test]
fn vm_profile_real_split_steps_0_4c() {
    use aten_verifier::split::{StepKind, plan, step_syscall};
    use stwo::core::queries::Queries;

    let profile_bytes = load_so(profile_so_path(), "ATEN_PROFILE_SO");
    println!(
        "\n=== Step 0.4c Real Split-Step Profiling (aten_profile.so = {} B, tag 20, 256 KiB heap) ===",
        profile_bytes.len()
    );

    let report_step = |suite: &str,
                       idx: u16,
                       kind: StepKind,
                       r: &VmRunOutcome,
                       expected_code: u32|
     -> (u64, usize) {
        let name = format_step_kind(kind);
        assert_custom_error(r, expected_code, &format!("{suite}/step[{idx}] {name}"));
        let (pb, pl, _ta, cnt) = parse_heap_stats(&r.logs).unwrap_or_else(|| {
            panic!(
                "{suite}/step[{idx}] {name}: missing `aten-profile heap:` log line (logs={:?})",
                r.logs
            )
        });
        assert!(
            pb > 0 && cnt > 0,
            "{suite}/step[{idx}] {name}: expected non-zero heap stats, got peak_bump={pb} allocs={cnt}"
        );
        println!(
            "  {:>2}  {:<28} {:>10} {:>10} {:>10} {:>8}  Custom({})",
            idx, name, r.compute_units, pb, pl, cnt, expected_code
        );
        assert!(
            r.compute_units <= 1_200_000,
            "{suite}/step[{idx}] {name}: exceeded D9 1,200,000 CU ceiling ({} CU)",
            r.compute_units
        );
        (r.compute_units, pb)
    };

    // Helper: run a full valid proof end-to-end, recording every intermediate input payload.
    let run_valid_suite = |label: &str, log_n: u8, proof_bytes: &[u8]| -> (Vec<Vec<u8>>, u64, String, usize) {
        let stmt = WideFibonacciStatement::new(u32::from(log_n)).unwrap();
        let p = plan(&stmt).unwrap();
        println!(
            "\n--- {label} (log_n_rows={log_n}, steps={}, payload={} B, proof={} B) ---",
            p.n_steps(),
            p.payload_len(),
            proof_bytes.len()
        );
        println!(
            "  {:>2}  {:<28} {:>10} {:>10} {:>10} {:>8}  outcome",
            "id", "step", "tx_cu", "peak_bump", "peak_live", "allocs"
        );
        let mut payload = vec![0u8; p.payload_len()];
        let mut pre_step_payloads = Vec::with_capacity(usize::from(p.n_steps()));
        let mut max_cu = 0u64;
        let mut max_step = String::new();
        let mut max_heap = 0usize;
        let mut total_cu = 0u64;
        let mut final_verdict = None;

        for idx in 0..p.n_steps() {
            pre_step_payloads.push(payload.clone());
            let kind = p.step_kind(idx).unwrap();
            let [lo, hi] = idx.to_le_bytes();
            let r = run_in_litesvm_split_step(
                &profile_bytes,
                proof_bytes,
                &payload,
                &[20, log_n, lo, hi],
                SUFFICIENT_CU_BUDGET,
                MAX_SOLANA_HEAP,
            );
            let (cu, pb) = report_step(label, idx, kind, &r, ERR_PROFILE_ONLY);
            total_cu += cu;
            if cu > max_cu {
                max_cu = cu;
                max_step = format!("step {idx} {}", format_step_kind(kind));
            }
            if pb > max_heap {
                max_heap = pb;
            }
            // Advance payload on host using the exact same `step_syscall`.
            let out = step_syscall(&p, idx, proof_bytes, &mut payload)
                .unwrap_or_else(|e| panic!("{label}: host step {idx} failed: {e}"));
            if idx + 1 < p.n_steps() {
                assert!(out.is_none());
            } else {
                final_verdict = out;
            }
        }
        assert!(final_verdict.is_some(), "{label}: final step must yield Verdict");
        println!(
            "  SUMMARY {label}: total_cu={total_cu}, max_cu={max_cu} ({max_step}), max_peak_bump={max_heap}"
        );
        (pre_step_payloads, max_cu, max_step, max_heap)
    };

    // Input 1: wide_fib_cairo_defaults (log_n_rows = 10)
    let bytes10 = load_fixture("wide_fib_cairo_defaults.bincode");
    let (_pre10, max_cu_10, max_step_10, max_heap_10) =
        run_valid_suite("1. wide_fib_cairo_defaults", 10, &bytes10);

    // Input 2: valid wide_fib_cairo_log14 (log_n_rows = 14)
    let bytes14 = load_fixture("wide_fib_cairo_log14.bincode");
    let (pre14, max_cu_14, max_step_14, max_heap_14) =
        run_valid_suite("2. wide_fib_cairo_log14 (valid)", 14, &bytes14);

    // Input 3: malformed log_n_rows = 14 with largest witnesses admitted by the split walk.
    let s14 = WideFibonacciStatement::new(14).unwrap();
    let p14 = plan(&s14).unwrap();
    let shape14 = ProofShape::for_default(&s14).unwrap();
    let layout14 = p14.layout();
    let cfg14 = shape14.pcs_config();
    let n_q = cfg14.fri_params.n_queries; // 70
    let trace_h = cfg14.trace_lifting_log_size as usize; // 15
    let fold_step = cfg14.fri_params.fold_step as usize; // 1
    let group_size = 1usize << fold_step; // 2

    let base14 = decode_fixint(&bytes14);
    let mut mal_split = base14.clone();
    mal_split.0.decommitments[1]
        .hash_witness
        .resize(n_q * trace_h, Keccak256Hash([0x5a; 32]));
    mal_split.0.decommitments[2]
        .hash_witness
        .resize(n_q * trace_h, Keccak256Hash([0x5a; 32]));
    mal_split
        .0
        .fri_proof
        .first_layer
        .decommitment
        .hash_witness
        .resize(n_q * group_size * trace_h, Keccak256Hash([0x5a; 32]));
    for (k, layer) in mal_split.0.fri_proof.inner_layers.iter_mut().enumerate() {
        let layer_h = trace_h - (k + 1) * fold_step;
        layer
            .decommitment
            .hash_witness
            .resize(n_q * group_size * layer_h, Keccak256Hash([0x5a; 32]));
    }
    let bytes14_mal_split = serialize_fixint(&mal_split);
    assert!(bytes14_mal_split.len() <= shape14.max_proof_bytes());

    // Run step 0 on host to capture the exact offset table for `bytes14_mal_split`.
    let mut mal_step0_out = vec![0u8; p14.payload_len()];
    step_syscall(&p14, 0, &bytes14_mal_split, &mut mal_step0_out)
        .expect("split walk must admit max-witness malformed log14 proof");

    let splice_offsets = |dst: &mut [u8], src_step0: &[u8]| {
        dst[8..56].copy_from_slice(&src_step0[8..56]);
        let inner_end = layout14.off_fri_inner_layers + layout14.n_fri_inner_layers * 4;
        dst[layout14.off_fri_inner_layers..inner_end]
            .copy_from_slice(&src_step0[layout14.off_fri_inner_layers..inner_end]);
    };

    println!(
        "\n--- 3. malformed_log14_max_witnesses (log_n_rows=14, steps={}, proof={} B) ---",
        p14.n_steps(),
        bytes14_mal_split.len()
    );
    println!(
        "  {:>2}  {:<28} {:>10} {:>10} {:>10} {:>8}  outcome",
        "id", "step", "tx_cu", "peak_bump", "peak_live", "allocs"
    );
    let mut max_cu_mal = 0u64;
    let mut max_step_mal = String::new();
    let mut max_heap_mal = 0usize;
    for idx in 0..p14.n_steps() {
        let kind = p14.step_kind(idx).unwrap();
        let mut payload = if idx == 0 {
            vec![0u8; p14.payload_len()]
        } else {
            let mut pl = pre14[usize::from(idx)].clone();
            splice_offsets(&mut pl, &mal_step0_out);
            pl
        };
        let expected_code = match kind {
            StepKind::MerkleTree1
            | StepKind::MerkleTrees0And2
            | StepKind::FriFirstVerify
            | StepKind::FriInnerVerify { .. }
            | StepKind::FriInnerCombined { .. }
            | StepKind::FriTailAndLast { .. } => 4,
            _ => ERR_PROFILE_ONLY,
        };
        let [lo, hi] = idx.to_le_bytes();
        let r = run_in_litesvm_split_step(
            &profile_bytes,
            &bytes14_mal_split,
            &payload,
            &[20, 14, lo, hi],
            SUFFICIENT_CU_BUDGET,
            MAX_SOLANA_HEAP,
        );
        let (cu, pb) = report_step("3. malformed_log14_max_witnesses", idx, kind, &r, expected_code);
        if cu > max_cu_mal {
            max_cu_mal = cu;
            max_step_mal = format!("step {idx} {}", format_step_kind(kind));
        }
        if pb > max_heap_mal {
            max_heap_mal = pb;
        }
        // Clear unused mut warning if any.
        let _ = &mut payload;
    }
    println!(
        "  SUMMARY 3. malformed_log14_max_witnesses: max_cu={max_cu_mal} ({max_step_mal}), max_peak_bump={max_heap_mal}"
    );

    // Input 4: adversarial worst-case query positions at log_n_rows = 14 injected into payload
    // for EVERY Merkle step and EVERY FRI step (70 spread paths; 70 distinct fold subsets).
    let mut adv_proof = base14.clone();
    // Ensure queried_values has exactly 70 rows per column (in case valid log14 had < 70 distinct queries).
    for tree_cols in &mut adv_proof.0.queried_values.0 {
        for col in tree_cols {
            col.resize(n_q, BaseField::from_u32_unchecked(7));
        }
    }
    adv_proof.0.decommitments[1]
        .hash_witness
        .resize(n_q * trace_h, Keccak256Hash([0x3c; 32]));
    adv_proof.0.decommitments[2]
        .hash_witness
        .resize(n_q * trace_h, Keccak256Hash([0x3c; 32]));
    adv_proof
        .0
        .fri_proof
        .first_layer
        .fri_witness
        .resize(n_q, SecureField::from_u32_unchecked(1, 2, 3, 4));
    adv_proof
        .0
        .fri_proof
        .first_layer
        .decommitment
        .hash_witness
        .resize(n_q * group_size * trace_h, Keccak256Hash([0x3c; 32]));
    for (k, layer) in adv_proof.0.fri_proof.inner_layers.iter_mut().enumerate() {
        let layer_h = trace_h - (k + 1) * fold_step;
        let max_subsets = n_q.min(1usize << (layer_h - 1));
        layer
            .fri_witness
            .resize(max_subsets, SecureField::from_u32_unchecked(1, 2, 3, 4));
        layer
            .decommitment
            .hash_witness
            .resize(n_q * group_size * layer_h, Keccak256Hash([0x3c; 32]));
    }
    let bytes14_adv = serialize_fixint(&adv_proof);
    assert!(bytes14_adv.len() <= shape14.max_proof_bytes());

    // Scan exact offsets of `bytes14_adv` using our existing bincode offset scanner.
    let adv_off = scan_bincode_offsets(&bytes14_adv);
    let write_adv_offsets = |dst: &mut [u8]| {
        dst[8..12].copy_from_slice(&(adv_off.commitments as u32).to_le_bytes());
        dst[12..16].copy_from_slice(&(adv_off.oods_pow as u32).to_le_bytes());
        dst[16..20].copy_from_slice(&(adv_off.sampled_values as u32).to_le_bytes());
        for t in 0..3 {
            dst[20 + t * 4..24 + t * 4]
                .copy_from_slice(&(adv_off.decommitments[t] as u32).to_le_bytes());
            dst[32 + t * 4..36 + t * 4]
                .copy_from_slice(&(adv_off.queried_values[t] as u32).to_le_bytes());
        }
        dst[44..48].copy_from_slice(&(adv_off.fri_first_layer as u32).to_le_bytes());
        dst[48..52].copy_from_slice(&(adv_off.fri_last_layer_poly as u32).to_le_bytes());
        dst[52..56].copy_from_slice(&(adv_off.fri_pow as u32).to_le_bytes());
        for (k, &off_k) in adv_off.fri_inner_layers.iter().enumerate() {
            let p_off = layout14.off_fri_inner_layers + k * 4;
            dst[p_off..p_off + 4].copy_from_slice(&(off_k as u32).to_le_bytes());
        }
    };

    println!(
        "\n--- 4. adversarial_log14_injected_positions (70 spread paths / max distinct subsets, proof={} B) ---",
        bytes14_adv.len()
    );
    println!(
        "  {:>2}  {:<28} {:>10} {:>10} {:>10} {:>8}  outcome",
        "id", "step", "tx_cu", "peak_bump", "peak_live", "allocs"
    );
    let mut max_cu_adv = 0u64;
    let mut max_step_adv = String::new();
    let mut max_heap_adv = 0usize;

    let spread_trace = spread_positions(trace_h as u32, n_q);

    for idx in 0..p14.n_steps() {
        let kind = p14.step_kind(idx).unwrap();
        let should_run = matches!(
            kind,
            StepKind::MerkleTree1
                | StepKind::MerkleTrees0And2
                | StepKind::FriFirstVerify
                | StepKind::FriFirstFold
                | StepKind::FriInnerVerify { .. }
                | StepKind::FriInnerFold { .. }
                | StepKind::FriInnerCombined { .. }
                | StepKind::FriTailAndLast { .. }
        );
        if !should_run {
            continue;
        }
        let mut payload = pre14[usize::from(idx)].clone();
        write_adv_offsets(&mut payload);

        let expected_code = match kind {
            StepKind::MerkleTree1 | StepKind::MerkleTrees0And2 => {
                payload[0..2].copy_from_slice(&(n_q as u16).to_le_bytes());
                for (i, &pos) in spread_trace.iter().enumerate() {
                    let o = layout14.off_trace_positions + i * 4;
                    payload[o..o + 4].copy_from_slice(&(pos as u32).to_le_bytes());
                }
                4
            }
            StepKind::FriFirstVerify
            | StepKind::FriFirstFold
            | StepKind::FriInnerVerify { .. }
            | StepKind::FriInnerFold { .. }
            | StepKind::FriInnerCombined { .. } => {
                let entry_log_size: u32 = match kind {
                    StepKind::FriFirstVerify | StepKind::FriFirstFold => trace_h as u32,
                    StepKind::FriInnerVerify { layer_idx }
                    | StepKind::FriInnerFold { layer_idx } => {
                        (trace_h - (usize::from(layer_idx) + 1) * fold_step) as u32
                    }
                    StepKind::FriInnerCombined { start_layer, .. } => {
                        (trace_h - (usize::from(start_layer) + 1) * fold_step) as u32
                    }
                    _ => unreachable!(),
                };
                let n_adv = n_q.min(1usize << (entry_log_size - 1));
                let adv_pos = spread_distinct_coset_positions(entry_log_size, n_adv);
                payload[4..6].copy_from_slice(&(n_adv as u16).to_le_bytes());
                payload[6] = entry_log_size as u8;
                for (i, &pos) in adv_pos.iter().enumerate() {
                    let po = layout14.off_layer_positions + i * 4;
                    payload[po..po + 4].copy_from_slice(&(pos as u32).to_le_bytes());
                    let eo = layout14.off_layer_evals + i * 16;
                    payload[eo..eo + 4].copy_from_slice(&1u32.to_le_bytes());
                    payload[eo + 4..eo + 8].copy_from_slice(&2u32.to_le_bytes());
                    payload[eo + 8..eo + 12].copy_from_slice(&3u32.to_le_bytes());
                    payload[eo + 12..eo + 16].copy_from_slice(&4u32.to_le_bytes());
                }
                match kind {
                    StepKind::FriFirstFold => {
                        payload[7] = 1;
                        ERR_PROFILE_ONLY
                    }
                    StepKind::FriInnerFold { layer_idx } => {
                        payload[7] = 2 + layer_idx;
                        ERR_PROFILE_ONLY
                    }
                    _ => {
                        payload[7] = 0;
                        4
                    }
                }
            }
            StepKind::FriTailAndLast { start_layer, .. } => {
                // Inject maximally spread trace_positions and fold down to `start_layer`
                // so `exec_fri_tail_and_last` passes its entry length/position check and
                // executes all tail inner layers in full.
                payload[0..2].copy_from_slice(&(n_q as u16).to_le_bytes());
                payload[2..4].copy_from_slice(&(n_q as u16).to_le_bytes());
                for (i, &pos) in spread_trace.iter().enumerate() {
                    let o = layout14.off_trace_positions + i * 4;
                    payload[o..o + 4].copy_from_slice(&(pos as u32).to_le_bytes());
                }
                let mut q_cur = Queries::new(&spread_trace, trace_h as u32);
                // First layer fold + `start_layer` inner layer folds (all fold_step = 1).
                for _ in 0..=(usize::from(start_layer)) {
                    q_cur = q_cur.fold(fold_step as u32);
                }
                payload[4..6].copy_from_slice(&(q_cur.positions.len() as u16).to_le_bytes());
                payload[6] = q_cur.log_domain_size as u8;
                payload[7] = 0;
                for (i, &pos) in q_cur.positions.iter().enumerate() {
                    let po = layout14.off_layer_positions + i * 4;
                    payload[po..po + 4].copy_from_slice(&(pos as u32).to_le_bytes());
                    let eo = layout14.off_layer_evals + i * 16;
                    payload[eo..eo + 4].copy_from_slice(&1u32.to_le_bytes());
                    payload[eo + 4..eo + 8].copy_from_slice(&2u32.to_le_bytes());
                    payload[eo + 8..eo + 12].copy_from_slice(&3u32.to_le_bytes());
                    payload[eo + 12..eo + 16].copy_from_slice(&4u32.to_le_bytes());
                }
                4
            }
            _ => unreachable!(),
        };

        let [lo, hi] = idx.to_le_bytes();
        let r = run_in_litesvm_split_step(
            &profile_bytes,
            &bytes14_adv,
            &payload,
            &[20, 14, lo, hi],
            SUFFICIENT_CU_BUDGET,
            MAX_SOLANA_HEAP,
        );
        let (cu, pb) = report_step("4. adversarial_log14", idx, kind, &r, expected_code);
        if cu > max_cu_adv {
            max_cu_adv = cu;
            max_step_adv = format!("step {idx} {}", format_step_kind(kind));
        }
        if pb > max_heap_adv {
            max_heap_adv = pb;
        }
    }
    println!(
        "  SUMMARY 4. adversarial_log14: max_cu={max_cu_adv} ({max_step_adv}), max_peak_bump={max_heap_adv}"
    );

    println!(
        "\n=== Step 0.4c Peak Summary ===\n  \
         1. cairo_defaults (log10):   max_cu={max_cu_10} ({max_step_10}), max_peak_bump={max_heap_10}\n  \
         2. cairo_log14 (valid):      max_cu={max_cu_14} ({max_step_14}), max_peak_bump={max_heap_14}\n  \
         3. malformed_log14_max_wit:  max_cu={max_cu_mal} ({max_step_mal}), max_peak_bump={max_heap_mal}\n  \
         4. adversarial_log14:        max_cu={max_cu_adv} ({max_step_adv}), max_peak_bump={max_heap_adv}"
    );
}

/// Step 0.4c: false-statement fixture (`wide_fib_cairo_log5_false.bincode`, one broken
/// constraint in row 0 col 99, real transcript binding and real grinding) checked in LiteSVM
/// through both `aten_profile.so` tag 20 (real split steps 0 and 1) and tag 3 (full-proof
/// syscall verifier). Must pass Step 0 (`WalkAndTranscript`) and fail at Step 1 (`OodsCheck`)
/// with `Custom(4)` (`OodsNotMatching`).
#[test]
fn vm_profile_false_statement_fixture_0_4c() {
    use aten_verifier::split::{StepKind, plan, step_syscall};

    let profile_bytes = load_so(profile_so_path(), "ATEN_PROFILE_SO");
    let false_bytes = load_fixture("wide_fib_cairo_log5_false.bincode");
    let stmt = WideFibonacciStatement::new(5).unwrap();
    let p = plan(&stmt).unwrap();
    assert_eq!(p.step_kind(0), Some(StepKind::WalkAndTranscript));
    assert_eq!(p.step_kind(1), Some(StepKind::OodsCheck));

    // Step 0 (`WalkAndTranscript`): succeeds (valid wire format, bindings, and PoW).
    let mut payload = vec![0u8; p.payload_len()];
    let r0 = run_in_litesvm_split_step(
        &profile_bytes,
        &false_bytes,
        &payload,
        &[20, 5, 0, 0],
        SUFFICIENT_CU_BUDGET,
        MAX_SOLANA_HEAP,
    );
    assert_custom_error(&r0, ERR_PROFILE_ONLY, "false_statement split step 0");
    let (pb0, pl0, _, cnt0) =
        parse_heap_stats(&r0.logs).expect("false_statement step 0 missing heap log");
    assert!(pb0 > 0 && cnt0 > 0);
    assert_eq!(step_syscall(&p, 0, &false_bytes, &mut payload).unwrap(), None);

    // Step 1 (`OodsCheck`): must fail with Custom(4) (`OodsNotMatching`).
    let r1 = run_in_litesvm_split_step(
        &profile_bytes,
        &false_bytes,
        &payload,
        &[20, 5, 1, 0],
        SUFFICIENT_CU_BUDGET,
        MAX_SOLANA_HEAP,
    );
    assert_custom_error(&r1, 4, "false_statement split step 1 OodsCheck");
    assert!(
        r1.logs.iter().any(|l| l.contains("DEEP-ALI failure")),
        "expected DEEP-ALI failure (OodsNotMatching) in step 1 logs: {:?}",
        r1.logs
    );
    let (pb1, pl1, _, cnt1) =
        parse_heap_stats(&r1.logs).expect("false_statement step 1 missing heap log");
    assert!(pb1 > 0 && cnt1 > 0);

    // Full-proof syscall profile (tag 3): must also reject with Custom(4) (`OodsNotMatching`).
    let r_full = run_in_litesvm(
        &profile_bytes,
        &false_bytes,
        &[3, 5],
        SUFFICIENT_CU_BUDGET,
        MAX_SOLANA_HEAP,
    );
    assert_custom_error(&r_full, 4, "false_statement full-proof syscall profile");
    assert!(
        r_full.logs.iter().any(|l| l.contains("DEEP-ALI failure")),
        "expected DEEP-ALI failure (OodsNotMatching) in full-proof logs: {:?}",
        r_full.logs
    );

    println!(
        "\n=== Step 0.4c False-Statement Fixture in LiteSVM (wide_fib_cairo_log5_false, {} B) ===\n  \
         split step 0 WalkAndTranscript: cu={} peak_bump={} peak_live={} allocs={} outcome=Custom(99)\n  \
         split step 1 OodsCheck:         cu={} peak_bump={} peak_live={} allocs={} outcome=Custom(4) (OodsNotMatching)\n  \
         full-proof tag 3 (syscall):     cu={} outcome=Custom(4) (OodsNotMatching)",
        false_bytes.len(),
        r0.compute_units,
        pb0,
        pl0,
        cnt0,
        r1.compute_units,
        pb1,
        pl1,
        cnt1,
        r_full.compute_units,
    );
}

/// Computes the exact `Keccak256MerkleHasher` root of a full FRI layer (`2^L` `SecureField` leaves,
/// `fold_step = 1` so `pack_leaves = false`).
fn fri_full_layer_merkle_root(leaves: &[SecureField]) -> Keccak256Hash {
    assert!(leaves.len().is_power_of_two());
    let mut layer: Vec<Keccak256Hash> = leaves
        .iter()
        .map(|val| {
            let mut h = Keccak256MerkleHasher::default();
            h.update_leaf(&val.to_m31_array());
            MerkleHasherLifted::finalize(h)
        })
        .collect();
    while layer.len() > 1 {
        layer = layer
            .chunks_exact(2)
            .map(|pair| Keccak256MerkleHasher::hash_children((pair[0], pair[1])))
            .collect();
    }
    layer[0]
}

/// Step 0.4c: measure every FRI threshold boundary in `split::build_plan` on REAL valid-Merkle
/// full-coset inputs (so BOTH Merkle verification AND folding execute to completion, `Custom(99)`):
/// 1. `wide_fib_cairo_log5` (`trace_log_size = 6`, all 14 real steps including `FriFirstVerifyAndFold`).
/// 2. Full-coset `FriFirstVerifyAndFold` at `trace_log_size = 7` (`log_n_rows = 6`, 64 cosets = 128 leaves).
/// 3. Full-coset `FriInnerCombined(7..8)` at `layer_log_size = 7` (`log_n_rows = 14`, 64 cosets = 128 leaves).
/// 4. Full-coset `FriInnerCombined(8..9)` at `layer_log_size = 6` (`log_n_rows = 14`, 32 cosets = 64 leaves).
/// 5. Full-coset `FriInnerCombined(9..11)` at `layer_log_size = 5, 4` (`log_n_rows = 14`, 16 cosets = 32 -> 16 leaves).
/// 6. Full-coset `FriTailAndLast(11..13)` at `layer_log_size = 3, 2` (`log_n_rows = 14`, 4 cosets = 8 -> 4 -> 2 leaves).
#[test]
fn vm_profile_fri_threshold_boundaries_0_4c() {
    use aten_verifier::split::{OFF_NEXT_STEP, StepKind, plan, step_syscall};
    use stwo::core::channel::Keccak256Channel;
    use stwo::core::fri::{CirclePolyDegreeBound, FriVerifier};
    use stwo::core::poly::line::LinePoly;
    use stwo::core::queries::Queries;

    let profile_bytes = load_so(profile_so_path(), "ATEN_PROFILE_SO");
    println!(
        "\n=== Step 0.4c FRI Threshold Boundary Measurements (aten_profile.so = {} B, tag 20, 256 KiB heap) ===",
        profile_bytes.len()
    );

    // 1. Real `wide_fib_cairo_log5` (`trace_log_size = 6`, 14 steps)
    let bytes5 = load_fixture("wide_fib_cairo_log5.bincode");
    let s5 = WideFibonacciStatement::new(5).unwrap();
    let p5 = plan(&s5).unwrap();
    println!(
        "\n--- A. wide_fib_cairo_log5 (log_n_rows=5, trace_log_size=6, steps={}) ---",
        p5.n_steps()
    );
    let mut pl5 = vec![0u8; p5.payload_len()];
    let mut max_cu_5 = 0u64;
    for idx in 0..p5.n_steps() {
        let kind = p5.step_kind(idx).unwrap();
        let [lo, hi] = idx.to_le_bytes();
        let r = run_in_litesvm_split_step(
            &profile_bytes,
            &bytes5,
            &pl5,
            &[20, 5, lo, hi],
            SUFFICIENT_CU_BUDGET,
            MAX_SOLANA_HEAP,
        );
        assert_custom_error(&r, ERR_PROFILE_ONLY, &format!("log5 step {idx}"));
        let (pb, pl, _, cnt) = parse_heap_stats(&r.logs).expect("missing heap log");
        assert!(pb > 0 && cnt > 0);
        println!(
            "  {:>2}  {:<28} {:>10} {:>10} {:>10} {:>8}  Custom(99)",
            idx,
            format_step_kind(kind),
            r.compute_units,
            pb,
            pl,
            cnt
        );
        assert!(
            r.compute_units <= 1_200_000,
            "log5 step {idx} {} exceeded 1.2M CU: {}",
            format_step_kind(kind),
            r.compute_units
        );
        max_cu_5 = max_cu_5.max(r.compute_units);
        step_syscall(&p5, idx, &bytes5, &mut pl5).unwrap();
    }
    println!("  SUMMARY log5: max_cu={max_cu_5}");

    let write_offsets_into = |dst: &mut [u8], layout: aten_verifier::split::PayloadLayout, proof_bytes: &[u8]| {
        let off = scan_bincode_offsets(proof_bytes);
        dst[8..12].copy_from_slice(&(off.commitments as u32).to_le_bytes());
        dst[12..16].copy_from_slice(&(off.oods_pow as u32).to_le_bytes());
        dst[16..20].copy_from_slice(&(off.sampled_values as u32).to_le_bytes());
        for t in 0..3 {
            dst[20 + t * 4..24 + t * 4]
                .copy_from_slice(&(off.decommitments[t] as u32).to_le_bytes());
            dst[32 + t * 4..36 + t * 4]
                .copy_from_slice(&(off.queried_values[t] as u32).to_le_bytes());
        }
        dst[44..48].copy_from_slice(&(off.fri_first_layer as u32).to_le_bytes());
        dst[48..52].copy_from_slice(&(off.fri_last_layer_poly as u32).to_le_bytes());
        dst[52..56].copy_from_slice(&(off.fri_pow as u32).to_le_bytes());
        for (k, &off_k) in off.fri_inner_layers.iter().enumerate() {
            let p_off = layout.off_fri_inner_layers + k * 4;
            dst[p_off..p_off + 4].copy_from_slice(&(off_k as u32).to_le_bytes());
        }
    };

    let bytes14 = load_fixture("wide_fib_cairo_log14.bincode");
    let base14 = decode_fixint(&bytes14);

    println!("\n--- B. Full-coset valid-Merkle combined-step boundary checks (both verify AND fold execute) ---");

    // 2. Full-coset `FriFirstVerifyAndFold` at `log_n_rows = 6` (`trace_log_size = 7`, 64 cosets = 128 leaves)
    {
        let s6 = WideFibonacciStatement::new(6).unwrap();
        let p6 = plan(&s6).unwrap();
        let layout6 = p6.layout();
        let first_idx = p6
            .steps()
            .iter()
            .position(|k| matches!(k, StepKind::FriFirstVerifyAndFold | StepKind::FriFirstVerify))
            .unwrap() as u16;
        let first_kind = p6.step_kind(first_idx).unwrap();

        let mut proof6 = base14.clone();
        proof6.0.config = s6.pcs_config_default();
        proof6.0.fri_proof.inner_layers.truncate(5); // log_n_rows = 6 has 5 inner layers
        let eval_val = SecureField::from_u32_unchecked(1, 2, 3, 4);
        let leaves_128 = vec![eval_val; 128];
        proof6.0.fri_proof.first_layer.fri_witness = vec![eval_val; 64];
        proof6.0.fri_proof.first_layer.decommitment.hash_witness.clear();
        proof6.0.fri_proof.first_layer.commitment = fri_full_layer_merkle_root(&leaves_128);
        let bytes6 = serialize_fixint(&proof6);

        let mut payload6 = vec![0u8; p6.payload_len()];
        payload6[0..2].copy_from_slice(&70u16.to_le_bytes()); // q
        payload6[2..4].copy_from_slice(&70u16.to_le_bytes()); // answers_cursor
        payload6[4..6].copy_from_slice(&64u16.to_le_bytes()); // cur_layer_len
        payload6[6] = 7u8; // cur_layer_log_size
        payload6[7] = 0u8; // fri_verified_layer
        payload6[OFF_NEXT_STEP..OFF_NEXT_STEP + 2].copy_from_slice(&first_idx.to_le_bytes());
        write_offsets_into(&mut payload6, layout6, &bytes6);
        for i in 0..64usize {
            let po = layout6.off_layer_positions + i * 4;
            payload6[po..po + 4].copy_from_slice(&((2 * i) as u32).to_le_bytes());
            let eo = layout6.off_layer_evals + i * 16;
            payload6[eo..eo + 4].copy_from_slice(&1u32.to_le_bytes());
            payload6[eo + 4..eo + 8].copy_from_slice(&2u32.to_le_bytes());
            payload6[eo + 8..eo + 12].copy_from_slice(&3u32.to_le_bytes());
            payload6[eo + 12..eo + 16].copy_from_slice(&4u32.to_le_bytes());
        }

        let [lo, hi] = first_idx.to_le_bytes();
        let r = run_in_litesvm_split_step(
            &profile_bytes,
            &bytes6,
            &payload6,
            &[20, 6, lo, hi],
            SUFFICIENT_CU_BUDGET,
            MAX_SOLANA_HEAP,
        );
        assert_custom_error(&r, ERR_PROFILE_ONLY, "log6 trace_log_size=7 first layer full-64-coset");
        assert!(
            r.compute_units <= 1_200_000,
            "log6 FriFirstVerifyAndFold L=7 full-64-coset exceeded 1.2M CU: {}",
            r.compute_units
        );
        let (pb, pl, _, cnt) = parse_heap_stats(&r.logs).expect("missing heap log");
        println!(
            "  log6  {:<28} (L=7, 64/64 cosets, 128 leaves): tx_cu={:>10} peak_bump={:>7} peak_live={:>7} allocs={:>4} Custom(99)",
            format_step_kind(first_kind),
            r.compute_units,
            pb,
            pl,
            cnt
        );
    }

    // 3..6. Full-coset valid-Merkle combined inner layers & tail at `log_n_rows = 14`.
    let s14 = WideFibonacciStatement::new(14).unwrap();
    let p14 = plan(&s14).unwrap();
    let layout14 = p14.layout();
    let cfg14 = s14.pcs_config_default();

    // Helper: run a single-layer `FriInnerCombined(k..k+1)` at full `2^(L-1)` cosets passing Merkle.
    let measure_full_inner_single = |step_idx: u16, layer_k: usize, log_size: u32| {
        let n_leaves = 1usize << log_size;
        let n_cosets = n_leaves / 2;
        let eval_val = SecureField::from_u32_unchecked(1, 2, 3, 4);
        let leaves = vec![eval_val; n_leaves];

        let mut proof = base14.clone();
        proof.0.fri_proof.inner_layers[layer_k].fri_witness = vec![eval_val; n_cosets];
        proof.0.fri_proof.inner_layers[layer_k]
            .decommitment
            .hash_witness
            .clear();
        proof.0.fri_proof.inner_layers[layer_k].commitment = fri_full_layer_merkle_root(&leaves);
        let proof_bytes = serialize_fixint(&proof);

        let mut payload = vec![0u8; p14.payload_len()];
        payload[0..2].copy_from_slice(&70u16.to_le_bytes());
        payload[2..4].copy_from_slice(&70u16.to_le_bytes());
        payload[4..6].copy_from_slice(&(n_cosets as u16).to_le_bytes());
        payload[6] = log_size as u8;
        payload[7] = 0u8;
        payload[OFF_NEXT_STEP..OFF_NEXT_STEP + 2].copy_from_slice(&step_idx.to_le_bytes());
        write_offsets_into(&mut payload, layout14, &proof_bytes);
        for i in 0..n_cosets {
            let po = layout14.off_layer_positions + i * 4;
            payload[po..po + 4].copy_from_slice(&((2 * i) as u32).to_le_bytes());
            let eo = layout14.off_layer_evals + i * 16;
            payload[eo..eo + 4].copy_from_slice(&1u32.to_le_bytes());
            payload[eo + 4..eo + 8].copy_from_slice(&2u32.to_le_bytes());
            payload[eo + 8..eo + 12].copy_from_slice(&3u32.to_le_bytes());
            payload[eo + 12..eo + 16].copy_from_slice(&4u32.to_le_bytes());
        }

        let [lo, hi] = step_idx.to_le_bytes();
        let kind = p14.step_kind(step_idx).unwrap();
        let r = run_in_litesvm_split_step(
            &profile_bytes,
            &proof_bytes,
            &payload,
            &[20, 14, lo, hi],
            SUFFICIENT_CU_BUDGET,
            MAX_SOLANA_HEAP,
        );
        assert_custom_error(
            &r,
            ERR_PROFILE_ONLY,
            &format!("log14 full-coset {}", format_step_kind(kind)),
        );
        assert!(
            r.compute_units <= 1_200_000,
            "log14 full-coset {} exceeded 1.2M CU: {}",
            format_step_kind(kind),
            r.compute_units
        );
        let (pb, pl, _, cnt) = parse_heap_stats(&r.logs).expect("missing heap log");
        println!(
            "  log14 {:<28} (L={log_size}, {n_cosets}/{n_cosets} cosets, {n_leaves} leaves): tx_cu={:>10} peak_bump={:>7} peak_live={:>7} allocs={:>4} Custom(99)",
            format_step_kind(kind),
            r.compute_units,
            pb,
            pl,
            cnt
        );
    };

    // Find step indices for `FriInnerCombined(7..8)` (L=7) and `FriInnerCombined(8..9)` (L=6) if present.
    for idx in 0..p14.n_steps() {
        match p14.step_kind(idx).unwrap() {
            StepKind::FriInnerCombined {
                start_layer: 7,
                end_layer: 8,
            } => measure_full_inner_single(idx, 7, 7),
            StepKind::FriInnerCombined {
                start_layer: 8,
                end_layer: 9,
            } => measure_full_inner_single(idx, 8, 6),
            _ => {}
        }
    }

    // 5. Full-coset `FriInnerCombined(9..11)` (L=5 then L=4: 16 cosets = 32 leaves -> 16 leaves, BOTH pass Merkle!)
    if let Some(idx) = p14.steps().iter().position(|k| {
        matches!(
            k,
            StepKind::FriInnerCombined {
                start_layer: 9,
                end_layer: 11
            }
        )
    }) {
        let eval_val = SecureField::from_u32_unchecked(1, 2, 3, 4);
        let mut proof = base14.clone();
        // Layer 9 (L=5, 32 leaves, 16 even queries + 16 odd witness)
        let leaves_32 = vec![eval_val; 32];
        proof.0.fri_proof.inner_layers[9].fri_witness = vec![eval_val; 16];
        proof.0.fri_proof.inner_layers[9]
            .decommitment
            .hash_witness
            .clear();
        proof.0.fri_proof.inner_layers[9].commitment = fri_full_layer_merkle_root(&leaves_32);

        // Compute exact folded evals of layer 9 on host so layer 10 (L=4, 16 leaves, ALL 16 queried -> 0 witness!) passes Merkle!
        let mut ch = Keccak256Channel::default();
        let bound = CirclePolyDegreeBound::new(
            cfg14.trace_lifting_log_size - cfg14.fri_params.log_blowup_factor,
        );
        let fri_tmp = FriVerifier::<Keccak256MerkleChannel>::commit(
            &mut ch,
            cfg14.fri_params,
            proof.0.fri_proof.clone(),
            bound,
        )
        .unwrap();
        let q9 = Queries::new(&(0..16).map(|i| 2 * i).collect::<Vec<_>>(), 5);
        let (_q10, evals10) = fri_tmp.inner_layers[9]
            .verify_and_fold(q9, vec![eval_val; 16])
            .unwrap();
        assert_eq!(evals10.len(), 16);
        proof.0.fri_proof.inner_layers[10].fri_witness.clear();
        proof.0.fri_proof.inner_layers[10]
            .decommitment
            .hash_witness
            .clear();
        proof.0.fri_proof.inner_layers[10].commitment = fri_full_layer_merkle_root(&evals10);
        let proof_bytes = serialize_fixint(&proof);

        let mut payload = vec![0u8; p14.payload_len()];
        payload[0..2].copy_from_slice(&70u16.to_le_bytes());
        payload[2..4].copy_from_slice(&70u16.to_le_bytes());
        payload[4..6].copy_from_slice(&16u16.to_le_bytes());
        payload[6] = 5u8;
        payload[7] = 0u8;
        payload[OFF_NEXT_STEP..OFF_NEXT_STEP + 2].copy_from_slice(&(idx as u16).to_le_bytes());
        write_offsets_into(&mut payload, layout14, &proof_bytes);
        for i in 0..16usize {
            let po = layout14.off_layer_positions + i * 4;
            payload[po..po + 4].copy_from_slice(&((2 * i) as u32).to_le_bytes());
            let eo = layout14.off_layer_evals + i * 16;
            payload[eo..eo + 4].copy_from_slice(&1u32.to_le_bytes());
            payload[eo + 4..eo + 8].copy_from_slice(&2u32.to_le_bytes());
            payload[eo + 8..eo + 12].copy_from_slice(&3u32.to_le_bytes());
            payload[eo + 12..eo + 16].copy_from_slice(&4u32.to_le_bytes());
        }

        let idx_u16 = idx as u16;
        let [lo, hi] = idx_u16.to_le_bytes();
        let r = run_in_litesvm_split_step(
            &profile_bytes,
            &proof_bytes,
            &payload,
            &[20, 14, lo, hi],
            SUFFICIENT_CU_BUDGET,
            MAX_SOLANA_HEAP,
        );
        assert_custom_error(&r, ERR_PROFILE_ONLY, "log14 full-coset FriInnerCombined(9..11)");
        assert!(
            r.compute_units <= 1_200_000,
            "log14 full-coset FriInnerCombined(9..11) exceeded 1.2M CU: {}",
            r.compute_units
        );
        let (pb, pl, _, cnt) = parse_heap_stats(&r.logs).expect("missing heap log");
        println!(
            "  log14 {:<28} (L=5..4, 16/16+8/8 cosets):     tx_cu={:>10} peak_bump={:>7} peak_live={:>7} allocs={:>4} Custom(99)",
            "FriInnerCombined(9..11)",
            r.compute_units,
            pb,
            pl,
            cnt
        );
    }

    // 6. Full-coset `FriTailAndLast(11..13)` (L=3 then L=2 then last layer poly: all 8 -> 4 -> 2 leaves pass!)
    if let Some(idx) = p14.steps().iter().position(|k| {
        matches!(
            k,
            StepKind::FriTailAndLast {
                start_layer: 11,
                end_layer: 13
            }
        )
    }) {
        // Use 70 spread trace positions so folded 12 times covers all 8 positions of L=3!
        let spread70 = spread_positions(15, 70);
        let mut q_entry = Queries::new(&spread70, 15);
        for _ in 0..12 {
            q_entry = q_entry.fold(1);
        }
        assert_eq!(q_entry.log_domain_size, 3);
        assert_eq!(q_entry.positions, vec![0, 1, 2, 3, 4, 5, 6, 7]);

        let eval_val = SecureField::from_u32_unchecked(1, 2, 3, 4);
        let mut proof = base14.clone();
        // Layer 11 (L=3, all 8 positions queried -> 0 witness)
        let evals11 = vec![eval_val; 8];
        proof.0.fri_proof.inner_layers[11].fri_witness.clear();
        proof.0.fri_proof.inner_layers[11]
            .decommitment
            .hash_witness
            .clear();
        proof.0.fri_proof.inner_layers[11].commitment = fri_full_layer_merkle_root(&evals11);

        let bound = CirclePolyDegreeBound::new(
            cfg14.trace_lifting_log_size - cfg14.fri_params.log_blowup_factor,
        );
        // Compute layer 12 leaves (4 evals)
        let (q12, evals12) = {
            let mut ch = Keccak256Channel::default();
            let fri_tmp = FriVerifier::<Keccak256MerkleChannel>::commit(
                &mut ch,
                cfg14.fri_params,
                proof.0.fri_proof.clone(),
                bound,
            )
            .unwrap();
            fri_tmp.inner_layers[11]
                .verify_and_fold(q_entry.clone(), evals11.clone())
                .unwrap()
        };
        assert_eq!(evals12.len(), 4);
        proof.0.fri_proof.inner_layers[12].fri_witness.clear();
        proof.0.fri_proof.inner_layers[12]
            .decommitment
            .hash_witness
            .clear();
        proof.0.fri_proof.inner_layers[12].commitment = fri_full_layer_merkle_root(&evals12);

        // Compute last layer constant poly (degree 0, length 1, matches folded eval if all equal;
        // if last layer evals differ, it still runs both full inner layers + decommit_last_layer!)
        let (_q_last, evals_last) = {
            let mut ch = Keccak256Channel::default();
            let fri_tmp = FriVerifier::<Keccak256MerkleChannel>::commit(
                &mut ch,
                cfg14.fri_params,
                proof.0.fri_proof.clone(),
                bound,
            )
            .unwrap();
            fri_tmp.inner_layers[12]
                .verify_and_fold(q12, evals12)
                .unwrap()
        };
        proof.0.fri_proof.last_layer_poly = LinePoly::new(vec![evals_last[0]]);
        let proof_bytes = serialize_fixint(&proof);

        let mut payload = vec![0u8; p14.payload_len()];
        payload[0..2].copy_from_slice(&70u16.to_le_bytes());
        payload[2..4].copy_from_slice(&70u16.to_le_bytes());
        payload[4..6].copy_from_slice(&8u16.to_le_bytes());
        payload[6] = 3u8;
        payload[7] = 0u8;
        payload[OFF_NEXT_STEP..OFF_NEXT_STEP + 2].copy_from_slice(&(idx as u16).to_le_bytes());
        write_offsets_into(&mut payload, layout14, &proof_bytes);
        for (i, &pos) in spread70.iter().enumerate() {
            let o = layout14.off_trace_positions + i * 4;
            payload[o..o + 4].copy_from_slice(&(pos as u32).to_le_bytes());
        }
        for i in 0..8usize {
            let po = layout14.off_layer_positions + i * 4;
            payload[po..po + 4].copy_from_slice(&(i as u32).to_le_bytes());
            let eo = layout14.off_layer_evals + i * 16;
            payload[eo..eo + 4].copy_from_slice(&1u32.to_le_bytes());
            payload[eo + 4..eo + 8].copy_from_slice(&2u32.to_le_bytes());
            payload[eo + 8..eo + 12].copy_from_slice(&3u32.to_le_bytes());
            payload[eo + 12..eo + 16].copy_from_slice(&4u32.to_le_bytes());
        }

        let idx_u16 = idx as u16;
        let [lo, hi] = idx_u16.to_le_bytes();
        let r = run_in_litesvm_split_step(
            &profile_bytes,
            &proof_bytes,
            &payload,
            &[20, 14, lo, hi],
            SUFFICIENT_CU_BUDGET,
            MAX_SOLANA_HEAP,
        );
        // Either Custom(99) (if last evals all matched constant poly) or Custom(4) at decommit_last_layer.
        let expected_tail = if evals_last.iter().all(|&e| e == evals_last[0]) {
            ERR_PROFILE_ONLY
        } else {
            4
        };
        assert_custom_error(&r, expected_tail, "log14 full-coset FriTailAndLast(11..13)");
        assert!(
            r.compute_units <= 1_200_000,
            "log14 full-coset FriTailAndLast(11..13) exceeded 1.2M CU: {}",
            r.compute_units
        );
        let (pb, pl, _, cnt) = parse_heap_stats(&r.logs).expect("missing heap log");
        println!(
            "  log14 {:<28} (L=3..2+last, 4/4+2/2 cosets):  tx_cu={:>10} peak_bump={:>7} peak_live={:>7} allocs={:>4} Custom({expected_tail})",
            "FriTailAndLast(11..13)",
            r.compute_units,
            pb,
            pl,
            cnt
        );
    }
}

/// Review I item 3(b): bad-last-layer fixture (`wide_fib_cairo_log5_bad_last_layer.bincode`,
/// consistent transcript/PoW/Merkle/folds with only `last_layer_poly` altered) checked in LiteSVM
/// through `aten_profile.so` tag 20 (all steps 0..13 pass, step 13 `FriTailAndLast` rejects at
/// `decommit_last_layer`), `aten_profile.so` tag 3, and `aten.so` tag 0.
#[test]
fn vm_profile_bad_last_layer_fixture_0_4c() {
    use aten_verifier::split::{StepKind, plan, step_syscall};

    let profile_bytes = load_so(profile_so_path(), "ATEN_PROFILE_SO");
    let aten_bytes = load_so(aten_so_path(), "ATEN_SO");
    let bad_bytes = load_fixture("wide_fib_cairo_log5_bad_last_layer.bincode");
    let stmt = WideFibonacciStatement::new(5).unwrap();
    let p = plan(&stmt).unwrap();
    let last_idx = p.n_steps() - 1;
    assert!(matches!(
        p.step_kind(last_idx),
        Some(StepKind::FriTailAndLast { .. })
    ));

    let mut payload = vec![0u8; p.payload_len()];
    for idx in 0..last_idx {
        let [lo, hi] = idx.to_le_bytes();
        let r = run_in_litesvm_split_step(
            &profile_bytes,
            &bad_bytes,
            &payload,
            &[20, 5, lo, hi],
            SUFFICIENT_CU_BUDGET,
            MAX_SOLANA_HEAP,
        );
        assert_custom_error(
            &r,
            ERR_PROFILE_ONLY,
            &format!("bad_last_layer split step {idx}"),
        );
        assert_eq!(step_syscall(&p, idx, &bad_bytes, &mut payload).unwrap(), None);
    }

    // Final step must fail specifically at `decommit_last_layer`.
    let [lo, hi] = last_idx.to_le_bytes();
    let r_last = run_in_litesvm_split_step(
        &profile_bytes,
        &bad_bytes,
        &payload,
        &[20, 5, lo, hi],
        SUFFICIENT_CU_BUDGET,
        MAX_SOLANA_HEAP,
    );
    assert_custom_error(&r_last, 4, "bad_last_layer split final step");
    assert!(
        r_last
            .logs
            .iter()
            .any(|l| l.contains("evaluations in the last layer are invalid")),
        "expected LastLayerEvaluationsInvalid in final step logs: {:?}",
        r_last.logs
    );
    let (pb_last, pl_last, _, cnt_last) =
        parse_heap_stats(&r_last.logs).expect("bad_last_layer final step missing heap log");

    // Full-proof syscall profile (tag 3) and production `aten.so` (tag 0) must also reject.
    let r_prof = run_in_litesvm(
        &profile_bytes,
        &bad_bytes,
        &[3, 5],
        SUFFICIENT_CU_BUDGET,
        MAX_SOLANA_HEAP,
    );
    assert_custom_error(&r_prof, 4, "bad_last_layer full-proof profile");
    assert!(
        r_prof
            .logs
            .iter()
            .any(|l| l.contains("evaluations in the last layer are invalid")),
        "expected LastLayerEvaluationsInvalid in tag 3 logs: {:?}",
        r_prof.logs
    );

    let r_aten = run_in_litesvm(
        &aten_bytes,
        &bad_bytes,
        &[0, 5],
        SUFFICIENT_CU_BUDGET,
        MAX_SOLANA_HEAP,
    );
    assert_custom_error(&r_aten, 4, "bad_last_layer aten.so verify");

    println!(
        "\n=== Review I Bad-Last-Layer Fixture in LiteSVM (wide_fib_cairo_log5_bad_last_layer, {} B) ===\n  \
         split steps 0..{last_idx}:      all Custom(99)\n  \
         split step {last_idx} FriTailAndLast: cu={} peak_bump={pb_last} peak_live={pl_last} allocs={cnt_last} outcome=Custom(4) (LastLayerEvaluationsInvalid)\n  \
         full-proof tag 3 (profile): cu={} outcome=Custom(4) (LastLayerEvaluationsInvalid)\n  \
         full-proof tag 0 (aten.so): cu={} outcome=Custom(4)",
        bad_bytes.len(),
        r_last.compute_units,
        r_prof.compute_units,
        r_aten.compute_units,
    );
}

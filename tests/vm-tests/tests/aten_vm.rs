use std::cell::RefCell;
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;

use aten_profile::ERR_PROFILE_ONLY;
use aten_profile::profile::profile_phases;
use aten_verifier::syscall_keccak::{
    SolanaKeccak256Channel, SolanaKeccak256Hasher, SolanaKeccak256MerkleChannel,
};
use aten_verifier::{
    KECCAK_HASH_BYTES, MAX_DECODE_ALLOC_BYTES, ProofShape, Verdict, VerifierError,
    WideFibonacciStatement, decode_checked, validate_proof_bytes_zero_alloc, verify,
    verify_syscall, verify_syscall_test_small, verify_test_small,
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
        "Program log: aten verdict: proof_hash={} statement_id={} config_id={}",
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

        let capped = run_in_litesvm(&aten_bytes, &proof_bytes, &[log_n], 1_400_000, MAX_SOLANA_HEAP);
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
            &[log_n],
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
            if l.contains("aten heap:") || l.contains("aten verdict:") || l.contains("consumed") {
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
        &[5],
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
            data: vec![*log_n],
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
        &[10],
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
        &[10],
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
            data: vec![5u8],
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
            &[5],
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
            &[10],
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
        &[5],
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
        &[10],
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
        &[10],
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
        &[10],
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

use std::cell::RefCell;
use std::env;
use std::fs;
use std::path::PathBuf;

use aten_profile::ERR_PROFILE_ONLY;
use aten_profile::profile::profile_wide_fibonacci_phases;
use aten_verifier::syscall_keccak::{
    SolanaKeccak256Channel, SolanaKeccak256Hasher, SolanaKeccak256MerkleChannel,
};
use aten_verifier::{
    StatementConfig, decode_proof, verify_wide_fibonacci, verify_wide_fibonacci_syscall,
};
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
use stwo::core::fields::m31::BaseField;
use stwo::core::fields::qm31::SecureField;
use stwo::core::vcs::keccak256_hash::Keccak256Hash;
use stwo::core::vcs_lifted::hasher::Hasher;
use stwo::core::vcs_lifted::keccak256_merkle::{Keccak256MerkleChannel, Keccak256MerkleHasher};
use stwo::core::vcs_lifted::merkle_hasher::MerkleHasherLifted;

const ERR_DECODE: u32 = 1;
const ERR_VERIFY: u32 = 4;
const SUFFICIENT_CU_BUDGET: u64 = 500_000_000;
const MAX_SOLANA_HEAP: u32 = 256 * 1024;

fn fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fixtures")
        .join(name)
}

fn spike_so_path() -> PathBuf {
    if let Ok(p) = env::var("ATEN_SPIKE_SO") {
        return PathBuf::from(p);
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/deploy/aten_spike.so")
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

fn mutate_oods_pow(proof_bytes: &[u8]) -> Vec<u8> {
    let mut proof = decode_proof::<Keccak256MerkleHasher>(proof_bytes).expect("fixture must decode");
    proof.0.oods_proof_of_work ^= 1;
    bincode::serialize(&proof).expect("re-serialization must succeed")
}

fn mutate_commitment_root(proof_bytes: &[u8]) -> Vec<u8> {
    let mut proof = decode_proof::<Keccak256MerkleHasher>(proof_bytes).expect("fixture must decode");
    proof.0.commitments[1].0[0] ^= 0x01;
    bincode::serialize(&proof).expect("re-serialization must succeed")
}

fn mutate_fri_pow(proof_bytes: &[u8]) -> Vec<u8> {
    let mut proof = decode_proof::<Keccak256MerkleHasher>(proof_bytes).expect("fixture must decode");
    proof.0.fri_proof.proof_of_work ^= 1;
    bincode::serialize(&proof).expect("re-serialization must succeed")
}

fn mutate_merkle_witness(proof_bytes: &[u8]) -> Vec<u8> {
    let mut proof = decode_proof::<Keccak256MerkleHasher>(proof_bytes).expect("fixture must decode");
    proof.0.decommitments[1].hash_witness[0].0[0] ^= 0x01;
    bincode::serialize(&proof).expect("re-serialization must succeed")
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
            "{context}: expected InstructionError::Custom({expected_code}), got {other:?} (cu={})",
            outcome.compute_units
        ),
    }
}

fn run_in_litesvm(
    program_bytes: &[u8],
    proof_bytes: &[u8],
    ix_tag: u8,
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
        data: vec![ix_tag],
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

    for (name, cfg) in [
        ("wide_fib_small.bincode", StatementConfig::small()),
        (
            "wide_fib_cairo_defaults.bincode",
            StatementConfig::cairo_defaults(),
        ),
    ] {
        let bytes = load_fixture(name);
        verify_wide_fibonacci(&bytes, cfg).expect("upstream must accept");
        verify_wide_fibonacci_syscall(&bytes, cfg).expect("syscall channel must accept");

        let mut_pow = mutate_oods_pow(&bytes);
        assert!(verify_wide_fibonacci(&mut_pow, cfg).is_err());
        assert!(verify_wide_fibonacci_syscall(&mut_pow, cfg).is_err());

        let mut_root = mutate_commitment_root(&bytes);
        assert!(verify_wide_fibonacci(&mut_root, cfg).is_err());
        assert!(verify_wide_fibonacci_syscall(&mut_root, cfg).is_err());

        let mut_fri = mutate_fri_pow(&bytes);
        assert!(verify_wide_fibonacci(&mut_fri, cfg).is_err());
        assert!(verify_wide_fibonacci_syscall(&mut_fri, cfg).is_err());

        let mut_merkle = mutate_merkle_witness(&bytes);
        assert!(verify_wide_fibonacci(&mut_merkle, cfg).is_err());
        assert!(verify_wide_fibonacci_syscall(&mut_merkle, cfg).is_err());
    }
}

#[test]
fn native_hash_counts_per_phase() {
    for (label, file, cfg) in [
        ("small", "wide_fib_small.bincode", StatementConfig::small()),
        (
            "cairo-defaults",
            "wide_fib_cairo_defaults.bincode",
            StatementConfig::cairo_defaults(),
        ),
    ] {
        let bytes = load_fixture(file);
        reset_counts();
        let mut last = snapshot_counts();
        let mut rows: Vec<(&'static str, HashCounts)> = Vec::new();
        let summary = profile_wide_fibonacci_phases::<CountingKeccakMerkleChannel, _>(
            &bytes,
            cfg,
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
fn vm_measure_small_software_and_syscall() {
    let spike_bytes = load_so(spike_so_path(), "ATEN_SPIKE_SO");
    let profile_bytes = load_so(profile_so_path(), "ATEN_PROFILE_SO");
    let proof_bytes = load_fixture("wide_fib_small.bincode");
    println!(
        "\n=== VM Measurements: small (aten_spike={} B, aten_profile={} B, proof={} B) ===",
        spike_bytes.len(),
        profile_bytes.len(),
        proof_bytes.len()
    );

    // 1. Software Keccak (tag 0): check 1.4M CU cap, then verify under SUFFICIENT_CU_BUDGET.
    let soft_capped = run_in_litesvm(&spike_bytes, &proof_bytes, 0, 1_400_000, MAX_SOLANA_HEAP);
    println!(
        "[small software, 1.4M CU, 256 KiB] ok={} cu={} err={:?}",
        soft_capped.succeeded, soft_capped.compute_units, soft_capped.err
    );
    let soft_valid = run_in_litesvm(
        &spike_bytes,
        &proof_bytes,
        0,
        SUFFICIENT_CU_BUDGET,
        MAX_SOLANA_HEAP,
    );
    assert!(
        soft_valid.succeeded,
        "small software must verify under SUFFICIENT_CU_BUDGET: {:?}",
        soft_valid.err
    );
    println!(
        "[small software, {} CU, 256 KiB] ok={} cu={}",
        SUFFICIENT_CU_BUDGET, soft_valid.succeeded, soft_valid.compute_units
    );
    for l in &soft_valid.logs {
        if l.contains("heap:") || l.contains("consumed") {
            println!("  {l}");
        }
    }

    // 2. Syscall Keccak (tag 2): check 1.4M CU cap, then verify under SUFFICIENT_CU_BUDGET.
    let sys_capped = run_in_litesvm(&spike_bytes, &proof_bytes, 2, 1_400_000, MAX_SOLANA_HEAP);
    println!(
        "[small syscall, 1.4M CU, 256 KiB] ok={} cu={} err={:?}",
        sys_capped.succeeded, sys_capped.compute_units, sys_capped.err
    );
    let sys_valid = run_in_litesvm(
        &spike_bytes,
        &proof_bytes,
        2,
        SUFFICIENT_CU_BUDGET,
        MAX_SOLANA_HEAP,
    );
    assert!(
        sys_valid.succeeded,
        "small syscall must verify under SUFFICIENT_CU_BUDGET: {:?}",
        sys_valid.err
    );
    println!(
        "[small syscall, {} CU, 256 KiB] ok={} cu={}",
        SUFFICIENT_CU_BUDGET, sys_valid.succeeded, sys_valid.compute_units
    );
    for l in &sys_valid.logs {
        if l.contains("heap:") || l.contains("consumed") {
            println!("  {l}");
        }
    }

    // 3. Per-phase CU breakdown via separate `aten_profile.so` (must ALWAYS return ERR_PROFILE_ONLY).
    for (mode, tag) in [("software", 0u8), ("syscall", 2u8)] {
        let r = run_in_litesvm(
            &profile_bytes,
            &proof_bytes,
            tag,
            SUFFICIENT_CU_BUDGET,
            MAX_SOLANA_HEAP,
        );
        assert_custom_error(&r, ERR_PROFILE_ONLY, &format!("small profile {mode}"));
        println!("  --- small per-phase CU via aten-profile ({mode}) ---");
        for (phase, delta) in parse_phase_cus(&r.logs) {
            println!("    {:<26} {:>10} CU", phase, delta);
        }
    }

    // 4. Reject tests run under the SAME budget (SUFFICIENT_CU_BUDGET, MAX_SOLANA_HEAP) that
    //    the valid proof just passed under, asserting the exact ERR_VERIFY (4) code.
    for (mut_name, mutated) in [
        ("mutated_commitment_root", mutate_commitment_root(&proof_bytes)),
        ("mutated_oods_pow", mutate_oods_pow(&proof_bytes)),
        ("mutated_fri_pow", mutate_fri_pow(&proof_bytes)),
        ("mutated_merkle_witness", mutate_merkle_witness(&proof_bytes)),
    ] {
        assert!(verify_wide_fibonacci(&mutated, StatementConfig::small()).is_err());
        assert!(verify_wide_fibonacci_syscall(&mutated, StatementConfig::small()).is_err());

        let r_soft = run_in_litesvm(
            &spike_bytes,
            &mutated,
            0,
            SUFFICIENT_CU_BUDGET,
            MAX_SOLANA_HEAP,
        );
        let r_sys = run_in_litesvm(
            &spike_bytes,
            &mutated,
            2,
            SUFFICIENT_CU_BUDGET,
            MAX_SOLANA_HEAP,
        );
        println!(
            "  [small reject {mut_name}] soft_err={:?} (cu={}), sys_err={:?} (cu={})",
            r_soft.err, r_soft.compute_units, r_sys.err, r_sys.compute_units
        );
        assert_custom_error(&r_soft, ERR_VERIFY, &format!("small software reject {mut_name}"));
        assert_custom_error(&r_sys, ERR_VERIFY, &format!("small syscall reject {mut_name}"));
    }

    // Truncated proof must return ERR_DECODE (1), distinct from ERR_VERIFY (4).
    let truncated = &proof_bytes[..proof_bytes.len() / 2];
    let r_trunc = run_in_litesvm(
        &spike_bytes,
        truncated,
        2,
        SUFFICIENT_CU_BUDGET,
        MAX_SOLANA_HEAP,
    );
    assert_custom_error(&r_trunc, ERR_DECODE, "small syscall truncated decode");
}

#[test]
fn vm_measure_cairo_defaults_software_and_syscall() {
    let spike_bytes = load_so(spike_so_path(), "ATEN_SPIKE_SO");
    let profile_bytes = load_so(profile_so_path(), "ATEN_PROFILE_SO");
    let proof_bytes = load_fixture("wide_fib_cairo_defaults.bincode");
    println!(
        "\n=== VM Measurements: cairo-defaults (proof={} B) ===",
        proof_bytes.len()
    );

    // 1. Software Keccak (tag 1)
    let soft_capped = run_in_litesvm(&spike_bytes, &proof_bytes, 1, 1_400_000, MAX_SOLANA_HEAP);
    println!(
        "[cairo-defaults software, 1.4M CU, 256 KiB] ok={} cu={} err={:?}",
        soft_capped.succeeded, soft_capped.compute_units, soft_capped.err
    );
    let soft_valid = run_in_litesvm(
        &spike_bytes,
        &proof_bytes,
        1,
        SUFFICIENT_CU_BUDGET,
        MAX_SOLANA_HEAP,
    );
    assert!(
        soft_valid.succeeded,
        "cairo-defaults software must verify under SUFFICIENT_CU_BUDGET: {:?}",
        soft_valid.err
    );
    println!(
        "[cairo-defaults software, {} CU, 256 KiB] ok={} cu={}",
        SUFFICIENT_CU_BUDGET, soft_valid.succeeded, soft_valid.compute_units
    );
    for l in &soft_valid.logs {
        if l.contains("heap:") || l.contains("consumed") {
            println!("  {l}");
        }
    }

    // 2. Syscall Keccak (tag 3)
    let sys_capped = run_in_litesvm(&spike_bytes, &proof_bytes, 3, 1_400_000, MAX_SOLANA_HEAP);
    println!(
        "[cairo-defaults syscall, 1.4M CU, 256 KiB] ok={} cu={} err={:?}",
        sys_capped.succeeded, sys_capped.compute_units, sys_capped.err
    );
    let sys_valid = run_in_litesvm(
        &spike_bytes,
        &proof_bytes,
        3,
        SUFFICIENT_CU_BUDGET,
        MAX_SOLANA_HEAP,
    );
    assert!(
        sys_valid.succeeded,
        "cairo-defaults syscall must verify under SUFFICIENT_CU_BUDGET: {:?}",
        sys_valid.err
    );
    println!(
        "[cairo-defaults syscall, {} CU, 256 KiB] ok={} cu={}",
        SUFFICIENT_CU_BUDGET, sys_valid.succeeded, sys_valid.compute_units
    );
    for l in &sys_valid.logs {
        if l.contains("heap:") || l.contains("consumed") {
            println!("  {l}");
        }
    }

    // 3. Per-phase CU breakdown via separate `aten_profile.so` (must ALWAYS return ERR_PROFILE_ONLY).
    for (mode, tag) in [("software", 1u8), ("syscall", 3u8)] {
        let r = run_in_litesvm(
            &profile_bytes,
            &proof_bytes,
            tag,
            SUFFICIENT_CU_BUDGET,
            MAX_SOLANA_HEAP,
        );
        assert_custom_error(
            &r,
            ERR_PROFILE_ONLY,
            &format!("cairo-defaults profile {mode}"),
        );
        println!("  --- cairo-defaults per-phase CU via aten-profile ({mode}) ---");
        for (phase, delta) in parse_phase_cus(&r.logs) {
            println!("    {:<26} {:>10} CU", phase, delta);
        }
    }

    // 4. Reject mutated cairo-defaults proof under the SAME passing budget, asserting ERR_VERIFY (4).
    let mut_merkle = mutate_merkle_witness(&proof_bytes);
    assert!(verify_wide_fibonacci_syscall(&mut_merkle, StatementConfig::cairo_defaults()).is_err());
    let r_mut = run_in_litesvm(
        &spike_bytes,
        &mut_merkle,
        3,
        SUFFICIENT_CU_BUDGET,
        MAX_SOLANA_HEAP,
    );
    println!(
        "  [cairo-defaults reject mutated_merkle_witness] sys_err={:?} (cu={})",
        r_mut.err, r_mut.compute_units
    );
    assert_custom_error(
        &r_mut,
        ERR_VERIFY,
        "cairo-defaults syscall reject mutated_merkle_witness",
    );
}

/// Confirms that requesting a heap frame smaller than the workload's peak heap
/// fails closed (aborts the transaction via VM access violation), while the
/// 32 KiB upper-bound frame succeeds under the same CU budget.
#[test]
fn vm_rejects_too_small_heap_frame() {
    let spike_bytes = load_so(spike_so_path(), "ATEN_SPIKE_SO");

    let small_proof = load_fixture("wide_fib_small.bincode");
    for (label, tag) in [("small software", 0u8), ("small syscall", 2u8)] {
        for small_kib in [32u32, 64] {
            let r = run_in_litesvm(
                &spike_bytes,
                &small_proof,
                tag,
                SUFFICIENT_CU_BUDGET,
                small_kib * 1024,
            );
            println!(
                "  [heap check {label} {} KiB] ok={} err={:?}",
                small_kib, r.succeeded, r.err
            );
            assert!(
                !r.succeeded,
                "{label}: {small_kib} KiB heap frame must fail closed"
            );
            assert!(
                matches!(
                    r.err,
                    Some(TransactionError::InstructionError(
                        _,
                        InstructionError::ProgramFailedToComplete
                    ))
                ),
                "{label}: expected ProgramFailedToComplete on {small_kib} KiB heap, got {:?}",
                r.err
            );
        }
        let ok = run_in_litesvm(
            &spike_bytes,
            &small_proof,
            tag,
            SUFFICIENT_CU_BUDGET,
            96 * 1024,
        );
        assert!(ok.succeeded, "{label}: 96 KiB heap frame must succeed");
    }

    let cairo_proof = load_fixture("wide_fib_cairo_defaults.bincode");
    for (label, tag) in [("cairo software", 1u8), ("cairo syscall", 3u8)] {
        for small_kib in [128u32, 160] {
            let r = run_in_litesvm(
                &spike_bytes,
                &cairo_proof,
                tag,
                SUFFICIENT_CU_BUDGET,
                small_kib * 1024,
            );
            println!(
                "  [heap check {label} {} KiB] ok={} err={:?}",
                small_kib, r.succeeded, r.err
            );
            assert!(
                !r.succeeded,
                "{label}: {small_kib} KiB heap frame must fail closed"
            );
            assert!(
                matches!(
                    r.err,
                    Some(TransactionError::InstructionError(
                        _,
                        InstructionError::ProgramFailedToComplete
                    ))
                ),
                "{label}: expected ProgramFailedToComplete on {small_kib} KiB heap, got {:?}",
                r.err
            );
        }
        let ok = run_in_litesvm(
            &spike_bytes,
            &cairo_proof,
            tag,
            SUFFICIENT_CU_BUDGET,
            192 * 1024,
        );
        assert!(ok.succeeded, "{label}: 192 KiB heap frame must succeed");
    }
}

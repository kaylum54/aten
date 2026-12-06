//! Host-only test kit: the native oracle, the fixtures' format and the mutation engine.

pub mod mutate;
pub mod wide_fibonacci;

use std::cell::{Cell, RefCell};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};

use bincode::Options;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use stwo::core::air::Component;
use stwo::core::channel::Keccak256Channel;
use stwo::core::fields::m31::P;
use stwo::core::fields::qm31::SecureField;
use stwo::core::fri::FriParams;
use stwo::core::pcs::{CommitmentSchemeVerifier, PcsConfig};
use stwo::core::poly::circle::CanonicCoset;
use stwo::core::proof::StarkProof;
use stwo::core::vcs_lifted::keccak256_merkle::{Keccak256MerkleChannel, Keccak256MerkleHasher};
use stwo::core::verifier::verify;
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::poly::circle::PolyOps;
use stwo::prover::{CommitmentSchemeProver, prove};
use stwo_constraint_framework::TraceLocationAllocator;

use crate::wide_fibonacci::{WideFibonacciComponent, WideFibonacciEval, generate_test_inputs, generate_trace};

/// Columns per row, as in upstream's wide_fibonacci tests.
pub const FIB_SEQUENCE_LENGTH: usize = 100;

/// Prefix of the oracle's error when upstream panicked instead of returning an error.
pub const PANIC_PREFIX: &str = "upstream panicked: ";

pub type Proof = StarkProof<Keccak256MerkleHasher>;

/// What a wide_fibonacci proof claims. The example has no public inputs: the statement is the trace size.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Statement {
    pub log_n_rows: u32,
}

/// `fixtures/<name>.json`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FixtureMeta {
    pub name: String,
    pub statement: Statement,
    pub fib_sequence_length: usize,
    pub fri_params: FriParams,
    pub pcs_config: PcsConfig,
    pub channel: String,
    pub format: String,
    pub size_bytes: usize,
    pub sha256: String,
}

pub struct Fixture {
    pub meta: FixtureMeta,
    pub proof: Vec<u8>,
}

pub fn pcs_config(statement: &Statement, fri_params: &FriParams) -> PcsConfig {
    PcsConfig {
        fri_params: *fri_params,
        trace_lifting_log_size: statement.log_n_rows + fri_params.log_blowup_factor,
        // The preprocessed tree is empty, so it is not lifted (as in upstream's tests).
        preprocessed_lifting_log_size: 0,
    }
}

fn component(statement: &Statement) -> WideFibonacciComponent<FIB_SEQUENCE_LENGTH> {
    WideFibonacciComponent::new(
        &mut TraceLocationAllocator::default(),
        WideFibonacciEval::<FIB_SEQUENCE_LENGTH> { log_n_rows: statement.log_n_rows },
        SecureField::default(),
    )
}

/// The wire format: bincode 1.x with `bincode::serialize`'s options (fixed-width little-endian integers),
/// except that trailing bytes are rejected. Plain `bincode::deserialize` ignores them, which would let
/// two different byte strings verify as one proof.
fn wire() -> impl Options {
    bincode::DefaultOptions::new().with_fixint_encoding().reject_trailing_bytes()
}

pub fn decode(proof_bytes: &[u8]) -> Result<Proof, String> {
    wire().deserialize(proof_bytes).map_err(|e| format!("decode: {e}"))
}

pub fn encode(proof: &Proof) -> Vec<u8> {
    bincode::serialize(proof).expect("a decoded proof always serializes")
}

/// Proves wide_fibonacci over the Keccak channel, the same way as upstream's `test_wide_fib_prove_with_blake`.
pub fn prove_wide_fib(statement: &Statement, fri_params: &FriParams) -> Proof {
    let config = pcs_config(statement, fri_params);
    let twiddles = SimdBackend::precompute_twiddles(
        CanonicCoset::new(statement.log_n_rows + 1 + fri_params.log_blowup_factor).circle_domain().half_coset,
    );
    let channel = &mut Keccak256Channel::default();
    let mut commitment_scheme = CommitmentSchemeProver::<SimdBackend, Keccak256MerkleChannel>::new(config, &twiddles);

    let mut tree_builder = commitment_scheme.tree_builder();
    tree_builder.extend_evals(vec![]);
    tree_builder.commit(channel);

    let trace = generate_trace::<FIB_SEQUENCE_LENGTH, SimdBackend>(&generate_test_inputs(statement.log_n_rows));
    let mut tree_builder = commitment_scheme.tree_builder();
    tree_builder.extend_evals(trace);
    tree_builder.commit(channel);

    prove::<SimdBackend, Keccak256MerkleChannel>(&[&component(statement)], channel, commitment_scheme)
        .expect("proving a valid trace")
}

/// The reference verdict: upstream's `verify`, set up as in upstream's wide_fibonacci tests.
/// Never panics: a panic inside upstream comes back as an error starting with [`PANIC_PREFIX`].
pub fn verify_native(statement: &Statement, fri_params: &FriParams, proof_bytes: &[u8]) -> Result<(), String> {
    catch_unwind(AssertUnwindSafe(|| verify_unguarded(statement, fri_params, proof_bytes))).unwrap_or_else(|panic| {
        let msg = panic
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| panic.downcast_ref::<String>().cloned())
            .unwrap_or_default();
        Err(format!("{PANIC_PREFIX}{msg}"))
    })
}

fn verify_unguarded(statement: &Statement, fri_params: &FriParams, proof_bytes: &[u8]) -> Result<(), String> {
    let proof = decode(proof_bytes)?;
    let component = component(statement);
    let channel = &mut Keccak256Channel::default();
    let commitment_scheme =
        &mut CommitmentSchemeVerifier::<Keccak256MerkleChannel>::new(pcs_config(statement, fri_params));
    let sizes = component.trace_log_degree_bounds();
    let [preprocessed, trace, ..] = proof.commitments[..] else {
        return Err("proof has fewer than two commitments".into());
    };
    commitment_scheme.commit(preprocessed, &sizes[0], channel);
    commitment_scheme.commit(trace, &sizes[1], channel);
    verify(&[&component], channel, commitment_scheme, proof).map_err(|e| e.to_string())
}

/// Commitment roots in a wide_fibonacci proof: preprocessed, trace, composition.
pub const N_COMMITMENTS: usize = 3;

/// The checks from DECISIONS.md D1 that can be made on the bytes alone, before `verify_native`:
/// strict decoding (no trailing bytes), the proof's `config` field equal to the verifier's, exactly
/// [`N_COMMITMENTS`] roots, and every field element canonical (below P = 2^31 - 1).
/// Upstream leaves these to the caller; the on-chain program must apply the same rules.
pub fn precheck(statement: &Statement, fri_params: &FriParams, proof_bytes: &[u8]) -> Result<(), String> {
    let proof = decode(proof_bytes)?;
    if proof.config != pcs_config(statement, fri_params) {
        return Err("precheck: config field differs from the verifier's".into());
    }
    if proof.commitments.len() != N_COMMITMENTS {
        return Err(format!("precheck: {} commitment roots, expected {N_COMMITMENTS}", proof.commitments.len()));
    }
    let p = &proof.0;
    let f = &p.fri_proof;
    let base = p.queried_values.iter().flatten().flatten().copied();
    let secure = p
        .sampled_values
        .iter()
        .flatten()
        .flatten()
        .chain(&f.first_layer.fri_witness)
        .chain(f.inner_layers.iter().flat_map(|l| &l.fri_witness))
        .chain(f.last_layer_poly.iter())
        .flat_map(|v| v.to_m31_array());
    if base.chain(secure).any(|x| x.0 >= P) {
        return Err("precheck: non-canonical field element".into());
    }
    Ok(())
}

/// The sound core's verdict, the third column of `tests/coverage.rs`. `None` means not available yet.
/// The integration step points this at `aten-verifier`, catching panics the way [`verify_native`]
/// does; from then on every mutant must be rejected by an ordinary error, never a panic.
pub fn verify_sound_core(_statement: &Statement, _fri_params: &FriParams, _proof_bytes: &[u8]) -> Option<Result<(), String>> {
    None
}

thread_local! {
    /// Location (`file:line`) of the last panic on this thread, once [`quietly`] has run.
    pub static PANIC_AT: RefCell<String> = RefCell::default();
    static QUIET: Cell<bool> = const { Cell::new(false) };
}

/// Runs `f` with this thread's panic messages silenced (the oracle catches upstream panics; thousands
/// of them would flood the log). The location of the last panic on this thread is kept in `PANIC_AT`.
/// The hook is installed once and is per thread, so tests running in parallel do not interfere.
pub fn quietly<T>(f: impl FnOnce() -> T) -> T {
    static HOOK: std::sync::Once = std::sync::Once::new();
    HOOK.call_once(|| {
        let default = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let at = info.location().map(|l| format!("{}:{}", l.file(), l.line())).unwrap_or_default();
            PANIC_AT.with(|p| *p.borrow_mut() = at);
            if !QUIET.get() {
                default(info);
            }
        }));
    });
    QUIET.set(true);
    let out = f();
    QUIET.set(false);
    out
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

pub fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures")
}

/// Every `fixtures/*.json` with its `.proof`, sorted by name. Checks the recorded size and SHA-256.
pub fn load_fixtures() -> Vec<Fixture> {
    let mut paths: Vec<_> = std::fs::read_dir(fixtures_dir())
        .expect("fixtures/ exists")
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    paths.sort();
    paths
        .into_iter()
        .map(|json| {
            let meta: FixtureMeta = serde_json::from_slice(&std::fs::read(&json).unwrap()).unwrap();
            let proof = std::fs::read(json.with_extension("proof")).unwrap();
            assert_eq!(proof.len(), meta.size_bytes, "{}: size", meta.name);
            assert_eq!(sha256_hex(&proof), meta.sha256, "{}: sha256", meta.name);
            Fixture { meta, proof }
        })
        .collect()
}

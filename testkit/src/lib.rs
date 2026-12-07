//! Host-only test kit: the raw-upstream oracle, the sound core's verdict, the fixtures and the mutation engine.

pub mod gate;
pub mod mutate;
pub mod wide_fibonacci;

use std::cell::{Cell, RefCell};
use std::fmt::Debug;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};

use aten_verifier::{Statement as _, VerifierError, WIDE_FIB_MIN_LOG_N_ROWS, WideFibonacciStatement, bind_transcript};
use bincode::Options;
use serde::Deserialize;
use stwo::core::air::Component;
use stwo::core::channel::Keccak256Channel;
use stwo::core::fields::qm31::SecureField;
use stwo::core::fri::FriParams;
use stwo::core::pcs::{CommitmentSchemeVerifier, PcsConfig};
use stwo::core::proof::StarkProof;
use stwo::core::vcs_lifted::keccak256_merkle::{Keccak256MerkleChannel, Keccak256MerkleHasher};
use stwo::core::verifier::verify;
use stwo_constraint_framework::TraceLocationAllocator;

use crate::wide_fibonacci::{WideFibonacciComponent, WideFibonacciEval};

/// Columns per row, as in upstream's wide_fibonacci tests.
pub const FIB_SEQUENCE_LENGTH: usize = aten_verifier::FIB_SEQUENCE_LENGTH;

/// Prefix of a verdict's error when the verifier panicked instead of returning an error.
pub const PANIC_PREFIX: &str = "panicked: ";

pub type Proof = StarkProof<Keccak256MerkleHasher>;

/// What a wide_fibonacci proof claims. The example has no public inputs: the statement is the trace size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Statement {
    pub log_n_rows: u32,
}

/// Bound proofs that the sound core accepts: the corpus's base proofs (`tests/fixtures/`, made by `tools/gen-fixture`).
pub const BASE: [&str; 3] = ["wide_fib_cairo_defaults", "wide_fib_cairo_log5", "wide_fib_small"];

/// Valid bound proofs above the one-transaction path's decode budget (DECISIONS.md D7): raw upstream
/// accepts them, the sound core's `verify` refuses them with the budget error, and the split path is
/// what verifies them. Not part of the mutation corpus.
pub const OVER_BUDGET: [&str; 1] = ["wide_fib_cairo_log14"];

/// Bound proofs generated with real grinding for a trace that breaks an AIR constraint (one broken
/// constraint in one row, produced by `tools/gen-fixture --break-constraint` without the prover's
/// self-check). Every verifier must reject them at the out-of-domain check (`OodsNotMatching`).
pub const FALSE_STATEMENTS: [&str; 1] = ["wide_fib_cairo_log5_false"];

/// Bound proofs generated with real grinding whose transcript, OODS, PoW, and every trace/FRI
/// Merkle decommitment and fold are consistent, except `last_layer_poly` is wrong (`+1` on coeff 0).
/// Every verifier must pass all Merkle and fold checks and reject only at `decommit_last_layer`
/// (`Fri(LastLayerEvaluationsInvalid)`).
pub const BAD_LAST_LAYER: [&str; 1] = ["wide_fib_cairo_log5_bad_last_layer"];

/// Proofs `tools/gen-fixture` made wrong on purpose (unbound transcript, wrong statement identifier,
/// another configuration). Each must be rejected.
pub const NAMED_REJECTS: [&str; 7] = [
    "wide_fib_small_blowup2",
    "wide_fib_small_fold2",
    "wide_fib_small_lastlayer1",
    "wide_fib_small_nqueries4",
    "wide_fib_small_pow0",
    "wide_fib_small_unbound",
    "wide_fib_small_wrong_stmt_id",
];

/// The fields of `tests/fixtures/<name>.json` the kit reads.
#[derive(Deserialize)]
struct FixtureMeta {
    name: String,
    log_n_instances: u32,
    pow_bits: u32,
    log_blowup_factor: u32,
    log_last_layer_degree_bound: u32,
    n_queries: usize,
    fold_step: u32,
    proof_file: String,
    proof_bytes: usize,
}

/// A proof with the statement and FRI parameters it was made for.
pub struct Fixture {
    pub name: String,
    pub statement: Statement,
    pub fri_params: FriParams,
    pub proof: Vec<u8>,
}

pub fn pcs_config(statement: &Statement, fri_params: &FriParams) -> PcsConfig {
    PcsConfig {
        fri_params: *fri_params,
        trace_lifting_log_size: statement.log_n_rows + fri_params.log_blowup_factor,
        // The preprocessed tree is empty, so it is not lifted (as in upstream's tests and tools/gen-fixture).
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

/// `Debug` of an error with field values and strings left out, so verdicts group by kind:
/// `Fri(InnerLayerCommitmentInvalid { inner_layer: 1, error: RootMismatch })` becomes `Fri(InnerLayerCommitmentInvalid)`.
pub fn kind(e: &impl Debug) -> String {
    let (mut out, mut depth, mut quoted) = (String::new(), 0, false);
    let debug = format!("{e:?}");
    let mut chars = debug.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' if quoted => {
                chars.next();
            }
            '"' => quoted = !quoted,
            '{' if !quoted => depth += 1,
            '}' if !quoted => depth -= 1,
            _ if quoted || depth > 0 || c == ' ' => {}
            _ => out.push(c),
        }
    }
    out
}

/// The wire format: bincode 1.x with `bincode::serialize`'s options (fixed-width little-endian integers),
/// except that trailing bytes are rejected, as the sound core does.
fn wire() -> impl Options {
    bincode::DefaultOptions::new().with_fixint_encoding().reject_trailing_bytes()
}

pub fn decode(proof_bytes: &[u8]) -> Result<Proof, String> {
    wire().deserialize(proof_bytes).map_err(|e| format!("Decode({})", kind(&e)))
}

pub fn encode(proof: &Proof) -> Vec<u8> {
    bincode::serialize(proof).expect("a decoded proof always serializes")
}

/// Runs `f`, turning a panic into an error starting with [`PANIC_PREFIX`].
fn no_panic(f: impl FnOnce() -> Result<(), String>) -> Result<(), String> {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|panic| {
        let msg = panic
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| panic.downcast_ref::<String>().cloned())
            .unwrap_or_default();
        Err(format!("{PANIC_PREFIX}{msg}"))
    })
}

/// Raw upstream: the channel bound with `aten_verifier::bind_transcript` (so the bound fixtures
/// verify), then upstream's `verify` with no other check. The configuration is the one given, not the
/// proof's own `config` field, which upstream never reads. An error is the rejection's [`kind`].
/// Never panics: a panic inside upstream comes back as an error starting with [`PANIC_PREFIX`].
pub fn verify_native(statement: &Statement, fri_params: &FriParams, proof_bytes: &[u8]) -> Result<(), String> {
    no_panic(|| verify_unguarded(statement, fri_params, proof_bytes))
}

fn verify_unguarded(statement: &Statement, fri_params: &FriParams, proof_bytes: &[u8]) -> Result<(), String> {
    let proof = decode(proof_bytes)?;
    // The statement identifier comes from the sound core; it exists only for the sizes it supports.
    let statement_id = WideFibonacciStatement::new(statement.log_n_rows).map_err(|e| kind(&e))?.id();
    let config = pcs_config(statement, fri_params);
    let component = component(statement);
    let channel = &mut Keccak256Channel::default();
    bind_transcript(channel, statement_id, config);
    let commitment_scheme = &mut CommitmentSchemeVerifier::<Keccak256MerkleChannel>::new(config);
    let sizes = component.trace_log_degree_bounds();
    let [preprocessed, trace, ..] = proof.commitments[..] else {
        return Err("FewerThanTwoCommitments".into());
    };
    commitment_scheme.commit(preprocessed, &sizes[0], channel);
    commitment_scheme.commit(trace, &sizes[1], channel);
    verify(&[&component], channel, commitment_scheme, proof).map_err(|e| kind(&e))
}

/// The sound core's FRI parameters: `SECURITY_TEST_SMALL` and `SECURITY_CAIRO_DEFAULT`.
fn sound_core_params() -> (FriParams, FriParams) {
    let s = WideFibonacciStatement::new(WIDE_FIB_MIN_LOG_N_ROWS).expect("the smallest supported statement");
    (s.pcs_config_test_small().fri_params, s.pcs_config_default().fri_params)
}

/// `<error_code> <kind>`, for example `2 ConfigMismatch` or `4 Verify(Fri(ProofOfWork))`.
pub fn error_code(e: &VerifierError) -> String {
    format!("{} {}", e.error_code(), kind(e))
}

/// The sound core's verdict: `aten_verifier::verify_test_small` when `fri_params` are the small test
/// configuration's, `aten_verifier::verify` when they are the production configuration's. An error is
/// its [`error_code`]; a panic comes back as an error starting with [`PANIC_PREFIX`].
/// `None`: the sound core's configuration is a program constant, so it cannot be asked to verify under
/// any other parameters (a coordinated configuration mutant does not exist for it).
pub fn verify_sound_core(statement: &Statement, fri_params: &FriParams, proof_bytes: &[u8]) -> Option<Result<(), String>> {
    let (small, default) = sound_core_params();
    let verify: fn(&[u8], &WideFibonacciStatement) -> Result<aten_verifier::Verdict, VerifierError> = if *fri_params == small {
        aten_verifier::verify_test_small::<WideFibonacciStatement>
    } else if *fri_params == default {
        aten_verifier::verify::<WideFibonacciStatement>
    } else {
        return None;
    };
    // Bite check only (testkit/scripts/bite-check.sh): raw upstream stands in for the sound core, and
    // the gate assertions must then fail.
    if cfg!(feature = "raw-as-core") {
        return Some(verify_native(statement, fri_params, proof_bytes));
    }
    Some(no_panic(|| {
        let statement = WideFibonacciStatement::new(statement.log_n_rows).map_err(|e| error_code(&e))?;
        verify(proof_bytes, &statement).map(|_| ()).map_err(|e| error_code(&e))
    }))
}

/// The split verifier's verdict: `aten_verifier::split::plan_test_small` when `fri_params` are the
/// small test configuration's, `aten_verifier::split::plan` when they are the production
/// configuration's, running every step `0..plan.n_steps()` with `step`. Returns `None` when
/// `fri_params` matches neither pinned configuration.
pub fn verify_split_core(statement: &Statement, fri_params: &FriParams, proof_bytes: &[u8]) -> Option<Result<(), String>> {
    let (small, default) = sound_core_params();
    let is_small = if *fri_params == small {
        true
    } else if *fri_params == default {
        false
    } else {
        return None;
    };
    Some(no_panic(|| {
        let stmt = WideFibonacciStatement::new(statement.log_n_rows).map_err(|e| error_code(&e))?;
        let plan = if is_small {
            aten_verifier::split::plan_test_small(&stmt).map_err(|e| error_code(&e))?
        } else {
            aten_verifier::split::plan(&stmt).map_err(|e| error_code(&e))?
        };
        let mut payload = vec![0u8; plan.payload_len()];
        let mut verdict = None;
        for idx in 0..plan.n_steps() {
            let out = aten_verifier::split::step(&plan, idx, proof_bytes, &mut payload).map_err(|e| error_code(&e))?;
            if idx + 1 < plan.n_steps() {
                if out.is_some() {
                    return Err("NonFinalVerdict".into());
                }
            } else {
                verdict = out;
            }
        }
        verdict.map(|_| ()).ok_or_else(|| "MissingFinalVerdict".into())
    }))
}

thread_local! {
    /// Location (`file:line`) of the last panic on this thread, once [`quietly`] has run.
    pub static PANIC_AT: RefCell<String> = RefCell::default();
    static QUIET: Cell<bool> = const { Cell::new(false) };
}

/// Runs `f` with this thread's panic messages silenced (the oracles catch panics; thousands of them
/// would flood the log). The location of the last panic on this thread is kept in `PANIC_AT`.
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

/// `tests/fixtures/` at the repository root.
pub fn fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/fixtures")
}

/// Where the fuzz targets save panic reproducers.
pub fn crashes_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/crashes")
}

/// Every `tests/fixtures/*.json` with its proof, sorted by name. Checks the recorded size, and that the
/// folder holds exactly [`BASE`], [`NAMED_REJECTS`] and [`OVER_BUDGET`], so a new fixture cannot be skipped silently.
pub fn load_fixtures() -> Vec<Fixture> {
    let mut paths: Vec<_> = std::fs::read_dir(fixtures_dir())
        .expect("tests/fixtures/ exists")
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    paths.sort();
    let fixtures: Vec<Fixture> = paths
        .into_iter()
        .map(|json| {
            let meta: FixtureMeta = serde_json::from_slice(&std::fs::read(&json).unwrap()).unwrap();
            let proof = std::fs::read(fixtures_dir().join(&meta.proof_file)).unwrap();
            assert_eq!(proof.len(), meta.proof_bytes, "{}: size", meta.name);
            Fixture {
                statement: Statement { log_n_rows: meta.log_n_instances },
                fri_params: FriParams {
                    pow_bits: meta.pow_bits,
                    log_blowup_factor: meta.log_blowup_factor,
                    log_last_layer_degree_bound: meta.log_last_layer_degree_bound,
                    n_queries: meta.n_queries,
                    fold_step: meta.fold_step,
                },
                name: meta.name,
                proof,
            }
        })
        .collect();
    let mut names: Vec<&str> = fixtures.iter().map(|f| f.name.as_str()).collect();
    let mut known: Vec<&str> = BASE
        .iter()
        .chain(&NAMED_REJECTS)
        .chain(&OVER_BUDGET)
        .chain(&FALSE_STATEMENTS)
        .chain(&BAD_LAST_LAYER)
        .copied()
        .collect();
    names.sort();
    known.sort();
    assert_eq!(
        names, known,
        "tests/fixtures/ must hold exactly BASE, NAMED_REJECTS, OVER_BUDGET, FALSE_STATEMENTS and BAD_LAST_LAYER"
    );
    fixtures
}

/// The base proofs: [`BASE`], sorted by name.
pub fn base_fixtures() -> Vec<Fixture> {
    load_fixtures().into_iter().filter(|f| BASE.contains(&f.name.as_str())).collect()
}

/// One fixture by name.
pub fn fixture(name: &str) -> Fixture {
    load_fixtures().into_iter().find(|f| f.name == name).unwrap_or_else(|| panic!("no fixture {name}"))
}

//! Split S-two verification as pure, deterministic functions over byte slices (D6, D9).
//!
//! This module breaks a single STARK verification into a fixed sequence of steps
//! sized to fit inside Solana's per-transaction compute and heap budgets. It holds
//! no account code, reads no clock and no remaining-compute counter, and compiles
//! identically for host and Solana SBF (`no_std` + `alloc`).
//!
//! # Determinism and error handling
//!
//! Every step is a pure deterministic function of `(plan, index, proof_bytes, payload)`.
//! A step may write intermediate bytes into `payload` before returning `Err`; **on any
//! error, the caller must discard the payload** (on Solana, returning the error from the
//! transaction reverts all account writes atomically).
//!
//! # Fixed payload layout
//!
//! For a given [`Plan`], `payload` has exact length [`Plan::payload_len`] bytes. Every
//! multi-byte integer is little-endian; every `QM31` is stored as four canonical `M31`
//! `u32` limbs (`a, b, c, d`). Let `n_inner = n_fri_inner_layers`, `q_max = n_queries`,
//! and `n_lc = total_sampled_values` (`108` for `WideFibonacci<100>`):
//!
//! | Offset | Length (B) | Field | Notes |
//! |---|---:|---|---|
//! | `0` | `2` | `q: u16` | Distinct trace query count (`1..=q_max`) |
//! | `2` | `2` | `answers_cursor: u16` | Next answer row index (`0..=q`); must equal `q` before FRI |
//! | `4` | `2` | `cur_layer_len: u16` | Active FRI layer query/eval count (`1..=q`) |
//! | `6` | `1` | `cur_layer_log_size: u8` | Active FRI layer `Queries::log_domain_size` |
//! | `7` | `1` | `fri_verified_layer: u8` | `0` = none, `1` = first verified, `2 + k` = inner `k` verified |
//! | `8` | `12` | `off_commitments`, `off_oods_pow`, `off_sampled_values` (`3 x u32`) | Proof byte offsets |
//! | `20` | `12` | `off_decommitments: [u32; 3]` | Proof byte offsets for trees 0, 1, 2 |
//! | `32` | `12` | `off_queried_values: [u32; 3]` | Proof byte offsets for trees 0, 1, 2 |
//! | `44` | `12` | `off_fri_first_layer`, `off_fri_last_layer_poly`, `off_fri_pow` (`3 x u32`) | FRI byte offsets |
//! | `56` | `16` | `random_coeff: QM31` | DEEP-ALI composition coefficient |
//! | `72` | `32` | `oods_point: CirclePoint<QM31>` | Out-of-domain sample point `(x, y)` |
//! | `104` | `16` | `quotient_coeff: QM31` | FRI quotient combination coefficient |
//! | `120` | `32` | `fri_commit_digest: [u8; 32]` | Channel digest immediately before `FriVerifier::commit` |
//! | `152` | `4 * n_inner` | `off_fri_inner_layers: [u32; n_inner]` | Proof byte offset of each inner FRI layer |
//! | `off_trace_positions` | `4 * q_max` | `trace_query_positions: [u32; q_max]` | First `q` entries: sorted distinct trace queries |
//! | `off_layer_positions` | `4 * q_max` | `cur_layer_positions: [u32; q_max]` | First `cur_layer_len` entries: active FRI queries |
//! | `off_layer_evals` | `16 * q_max` | `cur_layer_evals: [QM31; q_max]` | First `cur_layer_len` entries: answers / folded evals |
//! | `off_line_coeffs` | `48 * n_lc` | `line_coeffs: [(QM31, QM31, QM31); n_lc]` | Precomputed complex-conjugate line coefficients |
//!
//! Every read from `payload` checks `payload.len() == plan.payload_len()` and bounds-checks
//! all offsets and indices; a wrong-sized payload returns [`VerifierError::InvalidPayloadLength`]
//! and never panics.

use alloc::vec::Vec;

use stwo::core::channel::MerkleChannel;
use stwo::core::vcs::keccak256_hash::Keccak256Hash;
use stwo::core::vcs_lifted::hasher::Hasher;
use stwo::core::vcs_lifted::keccak256_merkle::Keccak256MerkleChannel;

use crate::config::{SECURITY_CAIRO_DEFAULT, SecurityConfig, config_id};
#[cfg(any(test, feature = "test-params"))]
use crate::config::SECURITY_TEST_SMALL;
use crate::statement::{ProofShape, Statement};
use crate::syscall_keccak::SolanaKeccak256MerkleChannel;
use crate::{Verdict, VerifierError};

/// Fixed byte length of the scalar prefix in every split verification payload (`0..152`).
pub const PAYLOAD_FIXED_HEADER_LEN: usize = 152;

/// Maximum query rows evaluated per [`StepKind::AnswersBatch`] step (D9).
pub const ANSWERS_BATCH_ROWS: u16 = 18;

/// Byte offsets of the variable-length arrays inside a [`Plan`]'s working payload.
///
/// Every offset is a pure function of `(n_fri_inner_layers, n_queries, n_line_coeffs)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PayloadLayout {
    pub n_fri_inner_layers: usize,
    pub max_queries: usize,
    pub n_line_coeffs: usize,
    pub off_fri_inner_layers: usize,
    pub off_trace_positions: usize,
    pub off_layer_positions: usize,
    pub off_layer_evals: usize,
    pub off_line_coeffs: usize,
    pub total_len: usize,
}

impl PayloadLayout {
    fn for_shape(shape: &ProofShape) -> Self {
        let n_fri_inner_layers = shape.n_fri_inner_layers;
        let max_queries = shape.pcs_config.fri_params.n_queries;
        let n_line_coeffs: usize = shape
            .sampled_values_lens
            .iter()
            .flat_map(|tree| tree.iter())
            .sum();

        let off_fri_inner_layers = PAYLOAD_FIXED_HEADER_LEN;
        let off_trace_positions = off_fri_inner_layers + n_fri_inner_layers * 4;
        let off_layer_positions = off_trace_positions + max_queries * 4;
        let off_layer_evals = off_layer_positions + max_queries * 4;
        let off_line_coeffs = off_layer_evals + max_queries * 16;
        let total_len = off_line_coeffs + n_line_coeffs * 48;

        Self {
            n_fri_inner_layers,
            max_queries,
            n_line_coeffs,
            off_fri_inner_layers,
            off_trace_positions,
            off_layer_positions,
            off_layer_evals,
            off_line_coeffs,
            total_len,
        }
    }
}

/// Work performed by a single step in a split verification [`Plan`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepKind {
    /// Step 0: zero-allocation walk (`validate_proof_bytes_inner`), write offset table,
    /// run transcript (P1, P2, P3, P5, P6) and exact queried-value count check, and store
    /// carried transcript outputs (`random_coeff`, `oods_point`, `quotient_coeff`,
    /// `fri_commit_digest`, `trace_query_positions`).
    WalkAndTranscript,
    /// Out-of-domain DEEP-ALI check (P4) using upstream `extract_composition_oods_eval`
    /// and `Components::eval_composition_polynomial_at_point`.
    OodsCheck,
    /// Trace Merkle tree verification (tree 1, 100 columns for `WideFibonacci<100>`).
    MerkleTree1,
    /// Preprocessed (tree 0) and composition (tree 2) Merkle tree verification.
    MerkleTrees0And2,
    /// Precompute `quotient_constants` line-coefficient triples once into `payload`.
    AnswersSetup,
    /// Evaluate up to `max_rows` query rows starting at `start_row` via upstream
    /// `accumulate_row_quotients`, advancing `answers_cursor`.
    AnswersBatch { start_row: u16, max_rows: u16 },
    /// First FRI layer Merkle verification only (`FriFirstLayerVerifier::verify`); sets
    /// `fri_verified_layer = 1`.
    FriFirstVerify,
    /// First FRI layer folding only (requires `fri_verified_layer == 1`; rebuilds sparse
    /// evaluations from proof bytes and calls `SparseEvaluation::fold_circle` + `Queries::fold`).
    FriFirstFold,
    /// Combined first FRI layer verify + fold for small domains/query counts.
    FriFirstVerifyAndFold,
    /// Single inner FRI layer Merkle verification only; sets `fri_verified_layer = 2 + layer_idx`.
    FriInnerVerify { layer_idx: u8 },
    /// Single inner FRI layer folding only (requires `fri_verified_layer == 2 + layer_idx`;
    /// rebuilds sparse evaluations and calls `SparseEvaluation::fold_line` + `Queries::fold`).
    FriInnerFold { layer_idx: u8 },
    /// One or more light inner FRI layers `[start_layer..end_layer)` verified and folded
    /// via upstream `FriInnerLayerVerifier::verify_and_fold`.
    FriInnerCombined { start_layer: u8, end_layer: u8 },
    /// Final step: optional trailing light inner layers `[start_layer..end_layer)`,
    /// strict carried query/eval length verification against folded `trace_query_positions`,
    /// and upstream `FriVerifier::decommit_last_layer`, returning `Some(Verdict)`.
    FriTailAndLast { start_layer: u8, end_layer: u8 },
}

/// Fixed, deterministic split-verification plan derived from a sealed [`Statement`]
/// and pinned [`SecurityConfig`].
///
/// Fields are private so callers cannot forge a schedule that skips a verification half
/// or substitutes a weaker configuration:
///
/// ```compile_fail
/// use aten_verifier::WideFibonacciStatement;
/// use aten_verifier::split::Plan;
/// let stmt = WideFibonacciStatement::new(10).unwrap();
/// let _forged = Plan { statement: stmt };
/// ```
#[derive(Clone, Debug)]
pub struct Plan<S: Statement> {
    statement: S,
    shape: ProofShape,
    steps: Vec<StepKind>,
    layout: PayloadLayout,
}

impl<S: Statement> Plan<S> {
    /// Total number of steps in this plan (stored in `aten-vstate`'s header).
    pub fn n_steps(&self) -> u16 {
        self.steps.len() as u16
    }

    /// Exact byte length of the `payload` slice required by [`step`] and [`step_syscall`].
    pub const fn payload_len(&self) -> usize {
        self.layout.total_len
    }

    /// Byte-offset layout of the working payload for this plan.
    pub const fn layout(&self) -> PayloadLayout {
        self.layout
    }

    /// Work performed by step `index`, or `None` if `index >= self.n_steps()`.
    pub fn step_kind(&self, index: u16) -> Option<StepKind> {
        self.steps.get(usize::from(index)).copied()
    }

    /// All steps in execution order.
    pub fn steps(&self) -> &[StepKind] {
        &self.steps
    }

    /// Statement bound by this plan.
    pub fn statement(&self) -> &S {
        &self.statement
    }

    /// Canonical 32-byte statement identifier bound into the transcript and verdict.
    pub fn statement_id(&self) -> [u8; 32] {
        self.statement.id()
    }

    /// Canonical 32-byte configuration identifier bound into the transcript and verdict.
    pub fn config_id(&self) -> [u8; 32] {
        config_id(self.shape.pcs_config)
    }
}

fn build_plan<S: Statement + Clone>(
    statement: &S,
    security: &SecurityConfig,
) -> Result<Plan<S>, VerifierError> {
    let shape = ProofShape::for_statement(statement, security)?;
    let layout = PayloadLayout::for_shape(&shape);

    let cfg = shape.pcs_config;
    let n_queries = cfg.fri_params.n_queries;
    let trace_log_size = cfg.trace_lifting_log_size;
    let fold_step = cfg.fri_params.fold_step;
    let n_inner = shape.n_fri_inner_layers;

    let mut steps = Vec::new();
    steps.push(StepKind::WalkAndTranscript);
    steps.push(StepKind::OodsCheck);
    steps.push(StepKind::MerkleTree1);
    steps.push(StepKind::MerkleTrees0And2);
    steps.push(StepKind::AnswersSetup);

    let batch_size = usize::from(ANSWERS_BATCH_ROWS);
    let mut start = 0usize;
    while start < n_queries {
        let len = (n_queries - start).min(batch_size);
        steps.push(StepKind::AnswersBatch {
            start_row: start as u16,
            max_rows: len as u16,
        });
        start += len;
    }

    // First FRI layer: split into verify + fold whenever domain and query count can exceed 1.0M CU.
    if n_queries > 16 && trace_log_size >= 8 {
        steps.push(StepKind::FriFirstVerify);
        steps.push(StepKind::FriFirstFold);
    } else {
        steps.push(StepKind::FriFirstVerifyAndFold);
    }

    // Inner FRI layers: classify strictly by `layer_log_size` and `n_queries`.
    // - For `n_queries > 16`:
    //   - `layer_log_size >= 8` (up to 70 distinct cosets possible): split verify + fold (D9, Review G #3).
    //   - `layer_log_size == 7` (<= 64 cosets) or `6` (<= 32 cosets): one layer per step.
    //   - `layer_log_size in 4..=5` (<= 16 + 8 cosets): grouped into one combined step.
    //   - `layer_log_size <= 3` (<= 4 + 2 cosets): folded into `FriTailAndLast`.
    // - For `n_queries <= 16` (e.g., test-small): all inner layers fit in `FriTailAndLast`.
    let mut k = 0usize;
    if n_queries > 16 {
        while k < n_inner {
            let layer_log_size = trace_log_size.saturating_sub(((k + 1) as u32) * fold_step);
            if layer_log_size >= 8 {
                steps.push(StepKind::FriInnerVerify { layer_idx: k as u8 });
                steps.push(StepKind::FriInnerFold { layer_idx: k as u8 });
                k += 1;
            } else if layer_log_size >= 6 {
                steps.push(StepKind::FriInnerCombined {
                    start_layer: k as u8,
                    end_layer: (k + 1) as u8,
                });
                k += 1;
            } else if layer_log_size >= 4 {
                let start_k = k;
                while k < n_inner {
                    let ls = trace_log_size.saturating_sub(((k + 1) as u32) * fold_step);
                    if ls < 4 {
                        break;
                    }
                    k += 1;
                }
                steps.push(StepKind::FriInnerCombined {
                    start_layer: start_k as u8,
                    end_layer: k as u8,
                });
            } else {
                break;
            }
        }
    }

    steps.push(StepKind::FriTailAndLast {
        start_layer: k as u8,
        end_layer: n_inner as u8,
    });

    Ok(Plan {
        statement: statement.clone(),
        shape,
        steps,
        layout,
    })
}

/// Build the production split-verification [`Plan`] for `statement` under
/// `SECURITY_CAIRO_DEFAULT` (>= 96-bit security).
pub fn plan<S: Statement + Clone>(statement: &S) -> Result<Plan<S>, VerifierError> {
    build_plan(statement, &SECURITY_CAIRO_DEFAULT)
}

/// Test-only split-verification [`Plan`] under `SECURITY_TEST_SMALL`.
/// Unavailable in production program builds.
#[cfg(any(test, feature = "test-params"))]
pub fn plan_test_small<S: Statement + Clone>(statement: &S) -> Result<Plan<S>, VerifierError> {
    build_plan(statement, &SECURITY_TEST_SMALL)
}

/// Run step `index` of `plan` against `proof_bytes` and `payload` using software Keccak
/// (`Keccak256MerkleChannel`), matching [`crate::verify`].
///
/// Only the final step (`index + 1 == plan.n_steps()`) can return `Ok(Some(Verdict))`.
/// All earlier steps return `Ok(None)`. On any `Err`, the caller must discard `payload`.
pub fn step<S: Statement>(
    plan: &Plan<S>,
    index: u16,
    proof_bytes: &[u8],
    payload: &mut [u8],
) -> Result<Option<Verdict>, VerifierError> {
    step_inner::<Keccak256MerkleChannel, S>(plan, index, proof_bytes, payload)
}

/// Run step `index` of `plan` against `proof_bytes` and `payload` using
/// `SolanaKeccak256MerkleChannel` (`sol_keccak256` on SBF, `sha3` on host),
/// matching [`crate::verify_syscall`].
///
/// Only the final step (`index + 1 == plan.n_steps()`) can return `Ok(Some(Verdict))`.
/// All earlier steps return `Ok(None)`. On any `Err`, the caller must discard `payload`.
pub fn step_syscall<S: Statement>(
    plan: &Plan<S>,
    index: u16,
    proof_bytes: &[u8],
    payload: &mut [u8],
) -> Result<Option<Verdict>, VerifierError> {
    step_inner::<SolanaKeccak256MerkleChannel, S>(plan, index, proof_bytes, payload)
}

fn step_inner<MC, S>(
    plan: &Plan<S>,
    index: u16,
    _proof_bytes: &[u8],
    payload: &mut [u8],
) -> Result<Option<Verdict>, VerifierError>
where
    MC: MerkleChannel,
    MC::C: Default,
    MC::H: Hasher<Hash = Keccak256Hash>,
    S: Statement,
{
    if payload.len() != plan.payload_len() {
        return Err(VerifierError::InvalidPayloadLength {
            expected: plan.payload_len(),
            actual: payload.len(),
        });
    }
    let Some(_kind) = plan.step_kind(index) else {
        return Err(VerifierError::InvalidStepIndex {
            index,
            n_steps: plan.n_steps(),
        });
    };
    // Implementation follows in the next commit after interface review.
    Err(VerifierError::SplitStateCorrupt)
}

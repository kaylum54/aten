//! Split S-two verification as pure, deterministic functions over byte slices (D6, D9).
//!
//! This module breaks a single STARK verification into a fixed sequence of steps
//! sized to fit inside Solana's per-transaction compute and heap budgets. It holds
//! no account code, reads no clock and no remaining-compute counter, and compiles
//! identically for host and Solana SBF (`no_std` + `alloc`).
//!
//! # Determinism, step order, and error handling
//!
//! Every step is a pure deterministic function of `(plan, index, proof_bytes, payload)`.
//! `payload` carries its own `next_step: u16` counter at [`OFF_NEXT_STEP`] (`152`):
//! - Step `0` requires the entire `payload` slice to be zero (`SplitStateCorrupt` otherwise).
//! - Every step requires `index == next_step` before dispatch (`StepOutOfOrder { expected, got }`
//!   otherwise) and writes `next_step = index + 1` only on `Ok`, as its last write.
//!
//! Starting from an all-zero `payload`, any sequence of `step` calls that returns
//! `Ok(Some(Verdict))` ran every step `0..plan.n_steps()` exactly once in order.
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
//! | `152` | `2` | `next_step: u16` | Next permitted step index (`0..=n_steps`); advanced on `Ok` |
//! | `154` | `4 * n_inner` | `off_fri_inner_layers: [u32; n_inner]` | Proof byte offset of each inner FRI layer |
//! | `off_trace_positions` | `4 * q_max` | `trace_query_positions: [u32; q_max]` | First `q` entries: sorted distinct trace queries |
//! | `off_layer_positions` | `4 * q_max` | `cur_layer_positions: [u32; q_max]` | First `cur_layer_len` entries: active FRI queries |
//! | `off_layer_evals` | `16 * q_max` | `cur_layer_evals: [QM31; q_max]` | First `cur_layer_len` entries: answers / folded evals |
//! | `off_line_coeffs` | `48 * n_lc` | `line_coeffs: [(QM31, QM31, QM31); n_lc]` | Precomputed complex-conjugate line coefficients |
//!
//! Every read from `payload` checks `payload.len() == plan.payload_len()`
//! ([`VerifierError::InvalidPayloadLength`]), bounds-checks offsets and indices, requires
//! carried query positions to be strictly increasing and inside their domain
//! ([`VerifierError::SplitStateCorrupt`]), and requires `oods_point` to lie on the unit
//! circle outside the `CM31` subfield ([`VerifierError::SplitStateCorrupt`]). Any other
//! inconsistency in a payload that the ordered steps did not write may panic; on Solana a
//! panic aborts the transaction and reverts all writes, which is a rejection.

use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;
use core::iter::zip;

use bincode::Options;
use num_traits::{One, Zero};
use stwo::core::air::{Component, Components};
use stwo::core::channel::{Channel, Keccak256Channel, MerkleChannel};
use stwo::core::circle::CirclePoint;
use stwo::core::fields::cm31::CM31;
use stwo::core::fields::m31::{BaseField, M31, P};
use stwo::core::fields::qm31::{QM31, SECURE_EXTENSION_DEGREE, SecureField};
use stwo::core::fri::{
    CirclePolyDegreeBound, FriLayerProof, FriProof, FriVerificationError, FriVerifier,
    InsufficientWitnessError, build_merkle_verification_inputs,
    compute_decommitment_positions_and_rebuild_evals,
};
use stwo::core::pcs::CommitmentSchemeVerifier;
use stwo::core::pcs::quotients::{
    ColumnSampleBatch, CommitmentSchemeProof, PointSample, QuotientConstants,
    accumulate_row_quotients, build_samples_with_randomness_and_periodicity, quotient_constants,
};
use stwo::core::pcs::utils::{TreeVec, prepare_preprocessed_query_positions};
use stwo::core::poly::circle::CanonicCoset;
use stwo::core::poly::line::LinePoly;
use stwo::core::proof::StarkProof;
use stwo::core::proof_of_work::OODS_POW_BITS;
use stwo::core::queries::Queries;
use stwo::core::utils::bit_reverse_index;
use stwo::core::vcs::keccak256_hash::Keccak256Hash;
use stwo::core::vcs_lifted::MerkleHasherLifted;
use stwo::core::vcs_lifted::hasher::Hasher;
use stwo::core::vcs_lifted::keccak256_merkle::Keccak256MerkleChannel;
use stwo::core::vcs_lifted::verifier::{
    LOG_PACKED_LEAF_SIZE, MerkleDecommitmentLifted, MerkleVerifierLifted,
};
use stwo::core::verifier::{COMPOSITION_LOG_SPLIT, PREPROCESSED_TRACE_IDX, VerificationError};

use crate::config::{SECURITY_CAIRO_DEFAULT, SecurityConfig, config_id};
#[cfg(any(test, feature = "test-params"))]
use crate::config::SECURITY_TEST_SMALL;
use crate::decode::{KECCAK_HASH_BYTES, validate_proof_bytes_inner};
use crate::statement::{ProofShape, Statement, StatementInternal};
use crate::syscall_keccak::{SolanaKeccak256Channel, SolanaKeccak256MerkleChannel};
use crate::{Verdict, VerifierError, bind_transcript, proof_hash};

/// Fixed byte length of the scalar prefix in every split verification payload (`0..154`).
pub const PAYLOAD_FIXED_HEADER_LEN: usize = 154;

/// Byte offset of the `next_step: u16` counter inside the split verification payload.
pub const OFF_NEXT_STEP: usize = 152;

/// Maximum query rows evaluated per [`StepKind::AnswersBatch`] step (D9: split from 18 to 12
/// after VM measurement showed 18 rows took 1,275,824 CU > 1,200,000 CU limit).
pub const ANSWERS_BATCH_ROWS: u16 = 12;

// Fixed header byte offsets inside `payload`.
const OFF_Q: usize = 0;
const OFF_ANSWERS_CURSOR: usize = 2;
const OFF_CUR_LAYER_LEN: usize = 4;
const OFF_CUR_LAYER_LOG_SIZE: usize = 6;
const OFF_FRI_VERIFIED_LAYER: usize = 7;
const OFF_PROOF_COMMITMENTS: usize = 8;
const OFF_PROOF_OODS_POW: usize = 12;
const OFF_PROOF_SAMPLED_VALUES: usize = 16;
const OFF_PROOF_DECOMMITMENTS: usize = 20; // 3 x u32
const OFF_PROOF_QUERIED_VALUES: usize = 32; // 3 x u32
const OFF_PROOF_FRI_FIRST_LAYER: usize = 44;
const OFF_PROOF_FRI_LAST_POLY: usize = 48;
const OFF_PROOF_FRI_POW: usize = 52;
const OFF_RANDOM_COEFF: usize = 56; // 16 B
const OFF_OODS_POINT: usize = 72; // 32 B
const OFF_QUOTIENT_COEFF: usize = 104; // 16 B
const OFF_FRI_COMMIT_DIGEST: usize = 120; // 32 B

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

// --- Channel digest abstraction (private) ---

trait DigestChannel: Channel {
    fn get_digest(&self) -> Keccak256Hash;
    fn set_digest(&mut self, digest: Keccak256Hash);
}

impl DigestChannel for Keccak256Channel {
    #[inline]
    fn get_digest(&self) -> Keccak256Hash {
        self.digest()
    }

    #[inline]
    fn set_digest(&mut self, digest: Keccak256Hash) {
        self.update_digest(digest);
    }
}

impl DigestChannel for SolanaKeccak256Channel {
    #[inline]
    fn get_digest(&self) -> Keccak256Hash {
        self.digest()
    }

    #[inline]
    fn set_digest(&mut self, digest: Keccak256Hash) {
        self.update_digest(digest);
    }
}

// --- Bounds-checked payload readers/writers ---

#[inline]
fn read_u8(buf: &[u8], off: usize) -> Result<u8, VerifierError> {
    buf.get(off).copied().ok_or(VerifierError::SplitStateCorrupt)
}

#[inline]
fn write_u8(buf: &mut [u8], off: usize, v: u8) -> Result<(), VerifierError> {
    let slot = buf.get_mut(off).ok_or(VerifierError::SplitStateCorrupt)?;
    *slot = v;
    Ok(())
}

#[inline]
fn read_u16(buf: &[u8], off: usize) -> Result<u16, VerifierError> {
    let end = off.checked_add(2).ok_or(VerifierError::SplitStateCorrupt)?;
    let slice = buf.get(off..end).ok_or(VerifierError::SplitStateCorrupt)?;
    Ok(u16::from_le_bytes(slice.try_into().unwrap()))
}

#[inline]
fn write_u16(buf: &mut [u8], off: usize, v: u16) -> Result<(), VerifierError> {
    let end = off.checked_add(2).ok_or(VerifierError::SplitStateCorrupt)?;
    let slice = buf.get_mut(off..end).ok_or(VerifierError::SplitStateCorrupt)?;
    slice.copy_from_slice(&v.to_le_bytes());
    Ok(())
}

#[inline]
fn read_u32(buf: &[u8], off: usize) -> Result<u32, VerifierError> {
    let end = off.checked_add(4).ok_or(VerifierError::SplitStateCorrupt)?;
    let slice = buf.get(off..end).ok_or(VerifierError::SplitStateCorrupt)?;
    Ok(u32::from_le_bytes(slice.try_into().unwrap()))
}

#[inline]
fn write_u32(buf: &mut [u8], off: usize, v: u32) -> Result<(), VerifierError> {
    let end = off.checked_add(4).ok_or(VerifierError::SplitStateCorrupt)?;
    let slice = buf.get_mut(off..end).ok_or(VerifierError::SplitStateCorrupt)?;
    slice.copy_from_slice(&v.to_le_bytes());
    Ok(())
}

#[inline]
fn read_hash(buf: &[u8], off: usize) -> Result<Keccak256Hash, VerifierError> {
    let end = off.checked_add(32).ok_or(VerifierError::SplitStateCorrupt)?;
    let slice = buf.get(off..end).ok_or(VerifierError::SplitStateCorrupt)?;
    let mut h = [0u8; 32];
    h.copy_from_slice(slice);
    Ok(Keccak256Hash(h))
}

#[inline]
fn write_hash(buf: &mut [u8], off: usize, h: Keccak256Hash) -> Result<(), VerifierError> {
    let end = off.checked_add(32).ok_or(VerifierError::SplitStateCorrupt)?;
    let slice = buf.get_mut(off..end).ok_or(VerifierError::SplitStateCorrupt)?;
    slice.copy_from_slice(&h.0);
    Ok(())
}

#[inline]
fn read_m31_payload(buf: &[u8], off: usize) -> Result<BaseField, VerifierError> {
    let w = read_u32(buf, off)?;
    if w >= P {
        return Err(VerifierError::NonCanonicalFieldElement);
    }
    Ok(M31::from_u32_unchecked(w))
}

#[inline]
fn read_qm31(buf: &[u8], off: usize) -> Result<SecureField, VerifierError> {
    let a = read_m31_payload(buf, off)?;
    let b = read_m31_payload(buf, off + 4)?;
    let c = read_m31_payload(buf, off + 8)?;
    let d = read_m31_payload(buf, off + 12)?;
    Ok(QM31(CM31(a, b), CM31(c, d)))
}

#[inline]
fn write_qm31(buf: &mut [u8], off: usize, v: SecureField) -> Result<(), VerifierError> {
    let limbs = v.to_m31_array();
    write_u32(buf, off, limbs[0].0)?;
    write_u32(buf, off + 4, limbs[1].0)?;
    write_u32(buf, off + 8, limbs[2].0)?;
    write_u32(buf, off + 12, limbs[3].0)?;
    Ok(())
}

fn is_all_zero(buf: &[u8]) -> bool {
    let chunks = buf.chunks_exact(8);
    let rem = chunks.remainder();
    chunks
        .into_iter()
        .all(|c| u64::from_le_bytes(c.try_into().unwrap()) == 0)
        && rem.iter().all(|&b| b == 0)
}

fn read_oods_point(buf: &[u8]) -> Result<CirclePoint<SecureField>, VerifierError> {
    let x = read_qm31(buf, OFF_OODS_POINT)?;
    let y = read_qm31(buf, OFF_OODS_POINT + 16)?;
    if x * x + y * y != SecureField::one() || (x.1.is_zero() && y.1.is_zero()) {
        return Err(VerifierError::SplitStateCorrupt);
    }
    Ok(CirclePoint { x, y })
}

fn write_oods_point(buf: &mut [u8], pt: CirclePoint<SecureField>) -> Result<(), VerifierError> {
    write_qm31(buf, OFF_OODS_POINT, pt.x)?;
    write_qm31(buf, OFF_OODS_POINT + 16, pt.y)
}

fn read_trace_positions(
    payload: &[u8],
    layout: &PayloadLayout,
    trace_lifting_log_size: u32,
) -> Result<Vec<usize>, VerifierError> {
    let q = usize::from(read_u16(payload, OFF_Q)?);
    if q == 0 || q > layout.max_queries {
        return Err(VerifierError::SplitStateCorrupt);
    }
    let domain_size = 1usize
        .checked_shl(trace_lifting_log_size)
        .ok_or(VerifierError::SplitStateCorrupt)?;
    let mut positions = Vec::with_capacity(q);
    let mut prev = 0usize;
    for i in 0..q {
        let pos = read_u32(payload, layout.off_trace_positions + i * 4)? as usize;
        if pos >= domain_size || (i > 0 && pos <= prev) {
            return Err(VerifierError::SplitStateCorrupt);
        }
        prev = pos;
        positions.push(pos);
    }
    Ok(positions)
}

fn read_cur_layer_state(
    payload: &[u8],
    layout: &PayloadLayout,
    max_log_domain_size: u32,
) -> Result<(Queries, Vec<SecureField>), VerifierError> {
    let len = usize::from(read_u16(payload, OFF_CUR_LAYER_LEN)?);
    let log_domain_size = u32::from(read_u8(payload, OFF_CUR_LAYER_LOG_SIZE)?);
    if len == 0 || len > layout.max_queries {
        return Err(VerifierError::CarriedLengthMismatch {
            expected: layout.max_queries,
            actual: len,
        });
    }
    if log_domain_size == 0 || log_domain_size > max_log_domain_size {
        return Err(VerifierError::SplitStateCorrupt);
    }
    let domain_size = 1usize
        .checked_shl(log_domain_size)
        .ok_or(VerifierError::SplitStateCorrupt)?;
    let mut positions = Vec::with_capacity(len);
    let mut evals = Vec::with_capacity(len);
    let mut prev = 0usize;
    for i in 0..len {
        let pos = read_u32(payload, layout.off_layer_positions + i * 4)? as usize;
        if pos >= domain_size || (i > 0 && pos <= prev) {
            return Err(VerifierError::SplitStateCorrupt);
        }
        prev = pos;
        positions.push(pos);
        evals.push(read_qm31(payload, layout.off_layer_evals + i * 16)?);
    }
    Ok((
        Queries {
            positions,
            log_domain_size,
        },
        evals,
    ))
}

fn write_cur_layer_state(
    payload: &mut [u8],
    layout: &PayloadLayout,
    queries: &Queries,
    evals: &[SecureField],
) -> Result<(), VerifierError> {
    if queries.positions.len() != evals.len()
        || queries.positions.is_empty()
        || queries.positions.len() > layout.max_queries
    {
        return Err(VerifierError::SplitStateCorrupt);
    }
    let log_u8 = u8::try_from(queries.log_domain_size).map_err(|_| VerifierError::SplitStateCorrupt)?;
    write_u16(payload, OFF_CUR_LAYER_LEN, queries.positions.len() as u16)?;
    write_u8(payload, OFF_CUR_LAYER_LOG_SIZE, log_u8)?;
    for (i, (&pos, &ev)) in queries.positions.iter().zip(evals.iter()).enumerate() {
        let pos_u32 = u32::try_from(pos).map_err(|_| VerifierError::SplitStateCorrupt)?;
        write_u32(payload, layout.off_layer_positions + i * 4, pos_u32)?;
        write_qm31(payload, layout.off_layer_evals + i * 16, ev)?;
    }
    Ok(())
}

// --- Zero-copy bincode fixint slice readers over validated proof bytes ---

#[inline]
fn decode_eof() -> VerifierError {
    VerifierError::Decode(bincode::ErrorKind::SizeLimit.into())
}

struct ProofCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> ProofCursor<'a> {
    #[inline]
    fn at(bytes: &'a [u8], pos: usize) -> Result<Self, VerifierError> {
        if pos > bytes.len() {
            return Err(decode_eof());
        }
        Ok(Self { bytes, pos })
    }

    #[inline]
    fn read_u32(&mut self) -> Result<u32, VerifierError> {
        let end = self
            .pos
            .checked_add(4)
            .filter(|&e| e <= self.bytes.len())
            .ok_or_else(decode_eof)?;
        let v = u32::from_le_bytes(self.bytes[self.pos..end].try_into().unwrap());
        self.pos = end;
        Ok(v)
    }

    #[inline]
    fn read_u64(&mut self) -> Result<u64, VerifierError> {
        let end = self
            .pos
            .checked_add(8)
            .filter(|&e| e <= self.bytes.len())
            .ok_or_else(decode_eof)?;
        let v = u64::from_le_bytes(self.bytes[self.pos..end].try_into().unwrap());
        self.pos = end;
        Ok(v)
    }

    #[inline]
    fn read_usize(&mut self) -> Result<usize, VerifierError> {
        usize::try_from(self.read_u64()?).map_err(|_| decode_eof())
    }

    #[inline]
    fn read_hash(&mut self) -> Result<Keccak256Hash, VerifierError> {
        let end = self
            .pos
            .checked_add(KECCAK_HASH_BYTES)
            .filter(|&e| e <= self.bytes.len())
            .ok_or_else(decode_eof)?;
        let mut h = [0u8; 32];
        h.copy_from_slice(&self.bytes[self.pos..end]);
        self.pos = end;
        Ok(Keccak256Hash(h))
    }

    #[inline]
    fn read_m31(&mut self) -> Result<BaseField, VerifierError> {
        let w = self.read_u32()?;
        if w >= P {
            return Err(VerifierError::NonCanonicalFieldElement);
        }
        Ok(M31::from_u32_unchecked(w))
    }

    #[inline]
    fn read_qm31(&mut self) -> Result<SecureField, VerifierError> {
        let a = self.read_m31()?;
        let b = self.read_m31()?;
        let c = self.read_m31()?;
        let d = self.read_m31()?;
        Ok(QM31(CM31(a, b), CM31(c, d)))
    }

    #[inline]
    fn skip(&mut self, n: usize) -> Result<(), VerifierError> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|&e| e <= self.bytes.len())
            .ok_or_else(decode_eof)?;
        self.pos = end;
        Ok(())
    }
}

fn read_commitments(
    proof_bytes: &[u8],
    off: usize,
    n_trees: usize,
) -> Result<Vec<Keccak256Hash>, VerifierError> {
    let mut cur = ProofCursor::at(proof_bytes, off)?;
    let n = cur.read_usize()?;
    if n != n_trees {
        return Err(VerifierError::CommitmentCountMismatch {
            expected: n_trees,
            actual: n,
        });
    }
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        out.push(cur.read_hash()?);
    }
    Ok(out)
}

fn read_sampled_values(
    proof_bytes: &[u8],
    off: usize,
    shape: &ProofShape,
) -> Result<TreeVec<Vec<Vec<SecureField>>>, VerifierError> {
    let mut cur = ProofCursor::at(proof_bytes, off)?;
    let n_trees = cur.read_usize()?;
    if n_trees != shape.n_trees {
        return Err(VerifierError::SampledValuesShapeMismatch);
    }
    let mut trees = Vec::with_capacity(n_trees);
    for expected_cols in &shape.sampled_values_lens {
        let n_cols = cur.read_usize()?;
        if n_cols != expected_cols.len() {
            return Err(VerifierError::SampledValuesShapeMismatch);
        }
        let mut cols = Vec::with_capacity(n_cols);
        for &expected_pts in expected_cols {
            let n_pts = cur.read_usize()?;
            if n_pts != expected_pts {
                return Err(VerifierError::SampledValuesShapeMismatch);
            }
            let mut pts = Vec::with_capacity(n_pts);
            for _ in 0..n_pts {
                pts.push(cur.read_qm31()?);
            }
            cols.push(pts);
        }
        trees.push(cols);
    }
    Ok(TreeVec(trees))
}

fn read_single_decommitment<H: Hasher<Hash = Keccak256Hash> + MerkleHasherLifted>(
    proof_bytes: &[u8],
    off: usize,
    max_hashes: usize,
) -> Result<MerkleDecommitmentLifted<H>, VerifierError> {
    let mut cur = ProofCursor::at(proof_bytes, off)?;
    let n_hashes = cur.read_usize()?;
    if n_hashes > max_hashes {
        return Err(VerifierError::QueryDependentLengthExceeded);
    }
    let mut hash_witness = Vec::with_capacity(n_hashes);
    for _ in 0..n_hashes {
        hash_witness.push(cur.read_hash()?);
    }
    Ok(MerkleDecommitmentLifted { hash_witness })
}

fn read_single_tree_queried_values(
    proof_bytes: &[u8],
    off: usize,
    expected_cols: usize,
    expected_q: usize,
) -> Result<Vec<Vec<BaseField>>, VerifierError> {
    let mut cur = ProofCursor::at(proof_bytes, off)?;
    let n_cols = cur.read_usize()?;
    if n_cols != expected_cols {
        return Err(VerifierError::QueriedValuesShapeMismatch);
    }
    let mut cols = Vec::with_capacity(n_cols);
    for _ in 0..n_cols {
        let n_vals = cur.read_usize()?;
        if n_vals != expected_q {
            return Err(VerifierError::QueriedValuesCountMismatch {
                expected: expected_q,
                actual: n_vals,
            });
        }
        let mut vals = Vec::with_capacity(n_vals);
        for _ in 0..n_vals {
            vals.push(cur.read_m31()?);
        }
        cols.push(vals);
    }
    Ok(cols)
}

fn read_queried_values_row_slice(
    proof_bytes: &[u8],
    off_trees: [usize; 3],
    shape: &ProofShape,
    start_row: usize,
    n_rows: usize,
    expected_q: usize,
) -> Result<(Vec<BaseField>, usize), VerifierError> {
    let end_row = start_row.checked_add(n_rows).ok_or_else(decode_eof)?;
    if end_row > expected_q {
        return Err(VerifierError::SplitStateCorrupt);
    }
    let total_cols: usize = shape.queried_column_counts.iter().copied().sum();
    let total_elems = n_rows.checked_mul(total_cols).ok_or_else(decode_eof)?;
    let mut rows = vec![BaseField::zero(); total_elems];
    let mut col_offset = 0usize;
    for (tree_idx, &expected_cols) in shape.queried_column_counts.iter().enumerate() {
        let mut cur = ProofCursor::at(proof_bytes, off_trees[tree_idx])?;
        let n_cols = cur.read_usize()?;
        if n_cols != expected_cols {
            return Err(VerifierError::QueriedValuesShapeMismatch);
        }
        for _ in 0..n_cols {
            let total_rows = cur.read_usize()?;
            if total_rows != expected_q {
                return Err(VerifierError::QueriedValuesCountMismatch {
                    expected: expected_q,
                    actual: total_rows,
                });
            }
            let col_start = cur.pos;
            let slice_start = col_start
                .checked_add(start_row.checked_mul(4).ok_or_else(decode_eof)?)
                .ok_or_else(decode_eof)?;
            let col_end = col_start
                .checked_add(total_rows.checked_mul(4).ok_or_else(decode_eof)?)
                .filter(|&e| e <= proof_bytes.len())
                .ok_or_else(decode_eof)?;
            cur.pos = slice_start;
            for local_row in 0..n_rows {
                rows[local_row * total_cols + col_offset] = cur.read_m31()?;
            }
            cur.pos = col_end;
            col_offset += 1;
        }
    }
    Ok((rows, total_cols))
}

fn read_fri_layer_witness_only(
    proof_bytes: &[u8],
    off: usize,
    max_fri_witness: usize,
) -> Result<Vec<SecureField>, VerifierError> {
    let mut cur = ProofCursor::at(proof_bytes, off)?;
    let fw_len = cur.read_usize()?;
    if fw_len > max_fri_witness {
        return Err(VerifierError::QueryDependentLengthExceeded);
    }
    let mut fri_witness = Vec::with_capacity(fw_len);
    for _ in 0..fw_len {
        fri_witness.push(cur.read_qm31()?);
    }
    Ok(fri_witness)
}

fn read_fri_layer_full<H: Hasher<Hash = Keccak256Hash> + MerkleHasherLifted>(
    proof_bytes: &[u8],
    off: usize,
    max_fri_witness: usize,
    max_hashes: usize,
) -> Result<FriLayerProof<H>, VerifierError> {
    let mut cur = ProofCursor::at(proof_bytes, off)?;
    let fw_len = cur.read_usize()?;
    if fw_len > max_fri_witness {
        return Err(VerifierError::QueryDependentLengthExceeded);
    }
    let mut fri_witness = Vec::with_capacity(fw_len);
    for _ in 0..fw_len {
        fri_witness.push(cur.read_qm31()?);
    }
    let hw_len = cur.read_usize()?;
    if hw_len > max_hashes {
        return Err(VerifierError::QueryDependentLengthExceeded);
    }
    let mut hash_witness = Vec::with_capacity(hw_len);
    for _ in 0..hw_len {
        hash_witness.push(cur.read_hash()?);
    }
    let commitment = cur.read_hash()?;
    Ok(FriLayerProof {
        fri_witness,
        decommitment: MerkleDecommitmentLifted { hash_witness },
        commitment,
    })
}

fn read_fri_layer_commitment_only<H: Hasher<Hash = Keccak256Hash> + MerkleHasherLifted>(
    proof_bytes: &[u8],
    off: usize,
) -> Result<FriLayerProof<H>, VerifierError> {
    let mut cur = ProofCursor::at(proof_bytes, off)?;
    let fw_len = cur.read_usize()?;
    cur.skip(fw_len.checked_mul(16).ok_or_else(decode_eof)?)?;
    let hw_len = cur.read_usize()?;
    cur.skip(hw_len.checked_mul(KECCAK_HASH_BYTES).ok_or_else(decode_eof)?)?;
    let commitment = cur.read_hash()?;
    Ok(FriLayerProof {
        fri_witness: Vec::new(),
        decommitment: MerkleDecommitmentLifted {
            hash_witness: Vec::new(),
        },
        commitment,
    })
}

fn read_last_layer_poly(
    proof_bytes: &[u8],
    off_poly: usize,
    off_pow: usize,
    shape: &ProofShape,
) -> Result<LinePoly, VerifierError> {
    let slice = proof_bytes.get(off_poly..off_pow).ok_or_else(decode_eof)?;
    let expected_len = 8 + shape.last_layer_len * 16 + 4;
    if slice.len() != expected_len {
        return Err(VerifierError::LastLayerPolyShapeMismatch);
    }
    let poly: LinePoly = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .reject_trailing_bytes()
        .deserialize(slice)?;
    Ok(poly)
}

#[derive(Clone, Copy)]
enum FriPopulate {
    None,
    FirstLayer,
    InnerRange(usize, usize),
}

fn read_skeleton_fri_proof<H: Hasher<Hash = Keccak256Hash> + MerkleHasherLifted>(
    proof_bytes: &[u8],
    payload: &[u8],
    shape: &ProofShape,
    layout: &PayloadLayout,
    populate: FriPopulate,
) -> Result<FriProof<H>, VerifierError> {
    let cfg = shape.pcs_config;
    let n_q = cfg.fri_params.n_queries;
    let trace_h = cfg.trace_lifting_log_size as usize;
    let fold_step = cfg.fri_params.fold_step as usize;
    let group_size = 1usize << fold_step;
    let max_fw = n_q.saturating_mul(group_size - 1);

    let off_first = read_u32(payload, OFF_PROOF_FRI_FIRST_LAYER)? as usize;
    let first_layer = match populate {
        FriPopulate::FirstLayer => {
            let max_hw = n_q.saturating_mul(group_size).saturating_mul(trace_h);
            read_fri_layer_full(proof_bytes, off_first, max_fw, max_hw)?
        }
        _ => read_fri_layer_commitment_only(proof_bytes, off_first)?,
    };

    let n_inner = layout.n_fri_inner_layers;
    let mut inner_layers = Vec::with_capacity(n_inner);
    for k in 0..n_inner {
        let off_k = read_u32(payload, layout.off_fri_inner_layers + k * 4)? as usize;
        let load_full = matches!(populate, FriPopulate::InnerRange(a, b) if k >= a && k < b);
        if load_full {
            let layer_h = trace_h.saturating_sub((k + 1).saturating_mul(fold_step));
            let max_hw = n_q.saturating_mul(group_size).saturating_mul(layer_h);
            inner_layers.push(read_fri_layer_full(proof_bytes, off_k, max_fw, max_hw)?);
        } else {
            inner_layers.push(read_fri_layer_commitment_only(proof_bytes, off_k)?);
        }
    }

    let off_last = read_u32(payload, OFF_PROOF_FRI_LAST_POLY)? as usize;
    let off_pow = read_u32(payload, OFF_PROOF_FRI_POW)? as usize;
    let last_layer_poly = read_last_layer_poly(proof_bytes, off_last, off_pow, shape)?;
    let mut pow_cur = ProofCursor::at(proof_bytes, off_pow)?;
    let proof_of_work = pow_cur.read_u64()?;

    Ok(FriProof {
        first_layer,
        inner_layers,
        last_layer_poly,
        proof_of_work,
    })
}

fn replay_fri_commit<MC>(
    proof_bytes: &[u8],
    payload: &[u8],
    shape: &ProofShape,
    layout: &PayloadLayout,
    populate: FriPopulate,
) -> Result<FriVerifier<MC>, VerifierError>
where
    MC: MerkleChannel,
    MC::C: Default + DigestChannel,
    MC::H: Hasher<Hash = Keccak256Hash>,
{
    let cfg = shape.pcs_config;
    let bound = CirclePolyDegreeBound::new(
        cfg.trace_lifting_log_size - cfg.fri_params.log_blowup_factor,
    );
    let fri_proof = read_skeleton_fri_proof::<MC::H>(proof_bytes, payload, shape, layout, populate)?;
    let mut channel = MC::C::default();
    channel.set_digest(read_hash(payload, OFF_FRI_COMMIT_DIGEST)?);
    let verifier = FriVerifier::<MC>::commit(&mut channel, cfg.fri_params, fri_proof, bound)
        .map_err(VerificationError::from)?;
    Ok(verifier)
}

/// Deterministic reconstruction of `column_log_sizes` (with blowup applied) for all 3 trees.
fn lifted_column_log_sizes<S: Statement>(
    statement: &S,
    shape: &ProofShape,
) -> TreeVec<Vec<u32>> {
    let cfg = shape.pcs_config;
    let blowup = cfg.fri_params.log_blowup_factor;
    let lifting_log_size = cfg.trace_lifting_log_size;
    let sizes = <S as StatementInternal>::trace_log_degree_bounds(statement);
    let mut trees: Vec<Vec<u32>> = sizes
        .0
        .into_iter()
        .map(|col_sizes| col_sizes.into_iter().map(|s| s + blowup).collect())
        .collect();
    trees.push(vec![lifting_log_size; 2 * SECURE_EXTENSION_DEGREE]);
    TreeVec(trees)
}

/// Build `ColumnSampleBatch` deterministically from `statement.sample_points(...)`.
/// When `sampled_values` is `None`, placeholder zero values are used (suitable for
/// `accumulate_row_quotients`, which reads only `.point` and `.column_index`).
fn build_sample_batches<S: Statement>(
    statement: &S,
    shape: &ProofShape,
    oods_point: CirclePoint<SecureField>,
    sampled_values: Option<&TreeVec<Vec<Vec<SecureField>>>>,
    quotient_coeff: SecureField,
) -> Vec<ColumnSampleBatch> {
    let cfg = shape.pcs_config;
    let lifting_log_size = cfg.trace_lifting_log_size;
    let max_log_degree_bound = lifting_log_size - cfg.fri_params.log_blowup_factor;
    let sample_points =
        <S as StatementInternal>::sample_points(statement, oods_point, max_log_degree_bound);

    let samples: TreeVec<Vec<Vec<PointSample>>> = match sampled_values {
        Some(sv) => TreeVec(
            zip(sample_points.0, sv.0.iter())
                .map(|(t_pts, t_vals)| {
                    zip(t_pts, t_vals.iter())
                        .map(|(c_pts, c_vals)| {
                            zip(c_pts, c_vals.iter())
                                .map(|(point, &value)| PointSample { point, value })
                                .collect()
                        })
                        .collect()
                })
                .collect(),
        ),
        None => TreeVec(
            sample_points
                .0
                .into_iter()
                .map(|t_pts| {
                    t_pts
                        .into_iter()
                        .map(|c_pts| {
                            c_pts
                                .into_iter()
                                .map(|point| PointSample {
                                    point,
                                    value: SecureField::zero(),
                                })
                                .collect()
                        })
                        .collect()
                })
                .collect(),
        ),
    };

    let column_log_sizes = lifted_column_log_sizes(statement, shape);
    let samples_with_randomness = build_samples_with_randomness_and_periodicity(
        &samples,
        column_log_sizes.0.into_iter().map(|x| x.into_iter()).collect(),
        lifting_log_size,
        quotient_coeff,
    );
    ColumnSampleBatch::new_vec(
        &samples_with_randomness
            .iter()
            .flatten()
            .collect::<Vec<_>>(),
    )
}

/// Fold `trace_query_positions` through `first_layer` and the first `n_inner_done`
/// inner layers using the exact fold steps from `fri_verifier`.
fn expected_queries_after_layers<MC: MerkleChannel>(
    trace_positions: Vec<usize>,
    trace_lifting_log_size: u32,
    fri_verifier: &FriVerifier<MC>,
    n_inner_done: usize,
) -> Queries {
    let mut q = Queries {
        positions: trace_positions,
        log_domain_size: trace_lifting_log_size,
    };
    q = q.fold(fri_verifier.params.fold_step);
    for layer in fri_verifier.inner_layers.iter().take(n_inner_done) {
        q = q.fold(layer.fold_step);
    }
    q
}

// --- Core step dispatcher ---

fn step_inner<MC, S>(
    plan: &Plan<S>,
    index: u16,
    proof_bytes: &[u8],
    payload: &mut [u8],
) -> Result<Option<Verdict>, VerifierError>
where
    MC: MerkleChannel,
    MC::C: Default + DigestChannel,
    MC::H: Hasher<Hash = Keccak256Hash>,
    S: Statement,
{
    if payload.len() != plan.payload_len() {
        return Err(VerifierError::InvalidPayloadLength {
            expected: plan.payload_len(),
            actual: payload.len(),
        });
    }
    let Some(kind) = plan.step_kind(index) else {
        return Err(VerifierError::InvalidStepIndex {
            index,
            n_steps: plan.n_steps(),
        });
    };
    let expected_step = read_u16(payload, OFF_NEXT_STEP)?;
    if index != expected_step {
        return Err(VerifierError::StepOutOfOrder {
            expected: expected_step,
            got: index,
        });
    }

    let layout = &plan.layout;
    let shape = &plan.shape;

    let verdict = match kind {
        StepKind::WalkAndTranscript => {
            exec_walk_and_transcript::<MC, S>(plan, proof_bytes, payload)?;
            None
        }
        StepKind::OodsCheck => {
            exec_oods_check::<MC, S>(plan, proof_bytes, payload)?;
            None
        }
        StepKind::MerkleTree1 => {
            exec_merkle_tree::<MC, S>(plan, proof_bytes, payload, 1)?;
            None
        }
        StepKind::MerkleTrees0And2 => {
            exec_merkle_tree::<MC, S>(plan, proof_bytes, payload, 0)?;
            exec_merkle_tree::<MC, S>(plan, proof_bytes, payload, 2)?;
            None
        }
        StepKind::AnswersSetup => {
            exec_answers_setup(plan, proof_bytes, payload)?;
            None
        }
        StepKind::AnswersBatch {
            start_row,
            max_rows,
        } => {
            exec_answers_batch(plan, proof_bytes, payload, start_row, max_rows)?;
            None
        }
        StepKind::FriFirstVerify => {
            exec_fri_first_verify::<MC>(shape, layout, proof_bytes, payload)?;
            None
        }
        StepKind::FriFirstFold => {
            exec_fri_first_fold::<MC>(shape, layout, proof_bytes, payload)?;
            None
        }
        StepKind::FriFirstVerifyAndFold => {
            exec_fri_first_verify_and_fold::<MC>(shape, layout, proof_bytes, payload)?;
            None
        }
        StepKind::FriInnerVerify { layer_idx } => {
            exec_fri_inner_verify::<MC>(shape, layout, proof_bytes, payload, usize::from(layer_idx))?;
            None
        }
        StepKind::FriInnerFold { layer_idx } => {
            exec_fri_inner_fold::<MC>(shape, layout, proof_bytes, payload, usize::from(layer_idx))?;
            None
        }
        StepKind::FriInnerCombined {
            start_layer,
            end_layer,
        } => {
            exec_fri_inner_combined::<MC>(
                shape,
                layout,
                proof_bytes,
                payload,
                usize::from(start_layer),
                usize::from(end_layer),
            )?;
            None
        }
        StepKind::FriTailAndLast {
            start_layer,
            end_layer,
        } => {
            if usize::from(index) + 1 != plan.steps.len() {
                return Err(VerifierError::SplitStateCorrupt);
            }
            exec_fri_tail_and_last::<MC>(
                shape,
                layout,
                proof_bytes,
                payload,
                usize::from(start_layer),
                usize::from(end_layer),
            )?;
            Some(Verdict::new(
                proof_hash(proof_bytes),
                plan.statement_id(),
                plan.config_id(),
            ))
        }
    };

    // Advance `next_step` only on `Ok`, as the final write to `payload`.
    let next_index = index.checked_add(1).ok_or(VerifierError::SplitStateCorrupt)?;
    write_u16(payload, OFF_NEXT_STEP, next_index)?;
    Ok(verdict)
}

fn exec_walk_and_transcript<MC, S>(
    plan: &Plan<S>,
    proof_bytes: &[u8],
    payload: &mut [u8],
) -> Result<(), VerifierError>
where
    MC: MerkleChannel,
    MC::C: Default + DigestChannel,
    MC::H: Hasher<Hash = Keccak256Hash>,
    S: Statement,
{
    let shape = &plan.shape;
    let layout = &plan.layout;

    // Step 0 requires an all-zero payload so no prior state can be smuggled in.
    if !is_all_zero(payload) {
        return Err(VerifierError::SplitStateCorrupt);
    }

    // 1. Run the single shared zero-allocation structural + canonical-M31 walk
    //    (without the one-tx full-decode allocation budget, per D7).
    let detailed = validate_proof_bytes_inner(proof_bytes, shape, KECCAK_HASH_BYTES, false)?;
    if detailed.n_fri_inner_layers != layout.n_fri_inner_layers {
        return Err(VerifierError::FriInnerLayerCountMismatch {
            expected: layout.n_fri_inner_layers,
            actual: detailed.n_fri_inner_layers,
        });
    }

    // 2. Write offset table into `payload`.
    let to_u32 = |v: usize| u32::try_from(v).map_err(|_| decode_eof());
    write_u32(payload, OFF_PROOF_COMMITMENTS, to_u32(detailed.regions.commitments)?)?;
    write_u32(payload, OFF_PROOF_OODS_POW, to_u32(detailed.regions.oods_proof_of_work)?)?;
    write_u32(payload, OFF_PROOF_SAMPLED_VALUES, to_u32(detailed.regions.sampled_values)?)?;
    for t in 0..shape.n_trees {
        write_u32(payload, OFF_PROOF_DECOMMITMENTS + t * 4, detailed.decommitments[t])?;
        write_u32(payload, OFF_PROOF_QUERIED_VALUES + t * 4, detailed.queried_values[t])?;
    }
    write_u32(payload, OFF_PROOF_FRI_FIRST_LAYER, to_u32(detailed.regions.fri_first_layer)?)?;
    write_u32(payload, OFF_PROOF_FRI_LAST_POLY, to_u32(detailed.regions.fri_last_layer_poly)?)?;
    write_u32(payload, OFF_PROOF_FRI_POW, to_u32(detailed.regions.fri_proof_of_work)?)?;
    for k in 0..layout.n_fri_inner_layers {
        write_u32(
            payload,
            layout.off_fri_inner_layers + k * 4,
            detailed.fri_inner_layers[k],
        )?;
    }

    // 3. Transcript phase (P1, P2, P3, P5, P6) reading only commitments, PoW nonces,
    //    sampled values, FRI commitments, and last_layer_poly.
    let cfg = shape.pcs_config;
    let statement_id = plan.statement_id();
    let commitments = read_commitments(proof_bytes, detailed.regions.commitments, shape.n_trees)?;
    let mut pow_cur = ProofCursor::at(proof_bytes, detailed.regions.oods_proof_of_work)?;
    let oods_pow = pow_cur.read_u64()?;
    let sampled_values = read_sampled_values(proof_bytes, detailed.regions.sampled_values, shape)?;
    let skeleton_fri =
        read_skeleton_fri_proof::<MC::H>(proof_bytes, payload, shape, layout, FriPopulate::None)?;

    let sizes = <S as StatementInternal>::trace_log_degree_bounds(&plan.statement);
    let mut channel = MC::C::default();
    bind_transcript(&mut channel, statement_id, cfg);

    let mut commitment_scheme = CommitmentSchemeVerifier::<MC>::new(cfg);
    for (commitment, col_sizes) in commitments[..sizes.len()].iter().zip(sizes.0.iter()) {
        commitment_scheme.commit(*commitment, col_sizes, &mut channel);
    }

    let max_log_degree_bound = cfg.trace_lifting_log_size - cfg.fri_params.log_blowup_factor;
    let random_coeff = channel.draw_secure_felt();

    commitment_scheme.commit(
        *commitments.last().ok_or(VerifierError::SplitStateCorrupt)?,
        &[max_log_degree_bound; 2 * SECURE_EXTENSION_DEGREE],
        &mut channel,
    );

    if !channel.verify_pow_nonce(OODS_POW_BITS, oods_pow) {
        return Err(VerificationError::OodsProofOfWork.into());
    }
    channel.mix_u64(oods_pow);
    let oods_point = CirclePoint::<SecureField>::get_random_point(&mut channel);

    channel.mix_felts(&sampled_values.flatten_cols());
    let quotient_coeff = channel.draw_secure_felt();
    let fri_commit_digest = channel.get_digest();

    let bound = CirclePolyDegreeBound::new(max_log_degree_bound);
    let mut fri_verifier =
        FriVerifier::<MC>::commit(&mut channel, cfg.fri_params, skeleton_fri, bound)
            .map_err(VerificationError::from)?;
    fri_verifier
        .verify_proof_of_work(&mut channel)
        .map_err(VerificationError::from)?;
    let query_positions = fri_verifier.sample_query_positions(&mut channel);
    let expected_q = query_positions.len();
    if expected_q == 0 || expected_q > layout.max_queries {
        return Err(VerifierError::QueryDependentLengthExceeded);
    }

    // 4. Exact queried-value column length check on every tree without decoding values.
    for (tree_idx, &expected_cols) in shape.queried_column_counts.iter().enumerate() {
        let mut qcur = ProofCursor::at(proof_bytes, detailed.queried_values[tree_idx] as usize)?;
        let n_cols = qcur.read_usize()?;
        if tree_idx == 0 && shape.preprocessed_empty {
            if n_cols != 0 {
                return Err(VerifierError::PreprocessedNotEmpty);
            }
            continue;
        }
        if n_cols != expected_cols {
            return Err(VerifierError::QueriedValuesShapeMismatch);
        }
        let expected_len = if tree_idx == 0 {
            prepare_preprocessed_query_positions(
                &query_positions,
                cfg.trace_lifting_log_size,
                cfg.preprocessed_lifting_log_size,
            )
            .len()
        } else {
            expected_q
        };
        for _ in 0..n_cols {
            let n_vals = qcur.read_usize()?;
            if n_vals != expected_len {
                return Err(VerifierError::QueriedValuesCountMismatch {
                    expected: expected_len,
                    actual: n_vals,
                });
            }
            qcur.skip(n_vals.checked_mul(4).ok_or_else(decode_eof)?)?;
        }
    }

    // 5. Write carried transcript outputs into `payload`.
    write_u16(payload, OFF_Q, expected_q as u16)?;
    write_u16(payload, OFF_ANSWERS_CURSOR, 0)?;
    write_u16(payload, OFF_CUR_LAYER_LEN, 0)?;
    write_u8(payload, OFF_CUR_LAYER_LOG_SIZE, 0)?;
    write_u8(payload, OFF_FRI_VERIFIED_LAYER, 0)?;
    write_qm31(payload, OFF_RANDOM_COEFF, random_coeff)?;
    write_oods_point(payload, oods_point)?;
    write_qm31(payload, OFF_QUOTIENT_COEFF, quotient_coeff)?;
    write_hash(payload, OFF_FRI_COMMIT_DIGEST, fri_commit_digest)?;
    for (i, &pos) in query_positions.iter().enumerate() {
        write_u32(
            payload,
            layout.off_trace_positions + i * 4,
            u32::try_from(pos).map_err(|_| VerifierError::SplitStateCorrupt)?,
        )?;
    }

    Ok(())
}

fn exec_oods_check<MC, S>(
    plan: &Plan<S>,
    proof_bytes: &[u8],
    payload: &[u8],
) -> Result<(), VerifierError>
where
    MC: MerkleChannel,
    MC::H: Hasher<Hash = Keccak256Hash>,
    S: Statement,
{
    let shape = &plan.shape;
    let cfg = shape.pcs_config;
    let off_sv = read_u32(payload, OFF_PROOF_SAMPLED_VALUES)? as usize;
    let random_coeff = read_qm31(payload, OFF_RANDOM_COEFF)?;
    let oods_point = read_oods_point(payload)?;

    let sampled_values = read_sampled_values(proof_bytes, off_sv, shape)?;
    let component = <S as StatementInternal>::component(&plan.statement);
    let n_preprocessed_columns = shape
        .queried_column_counts
        .get(PREPROCESSED_TRACE_IDX)
        .copied()
        .unwrap_or(0);
    let components = Components {
        components: vec![&component as &dyn Component],
        n_preprocessed_columns,
    };
    let split_composition_log_degree_bound =
        components.composition_log_degree_bound() - COMPOSITION_LOG_SPLIT;
    let lifting_log_size = cfg
        .trace_lifting_log_size
        .max(split_composition_log_degree_bound + cfg.fri_params.log_blowup_factor);
    let max_log_degree_bound = lifting_log_size - cfg.fri_params.log_blowup_factor;

    // Minimal StarkProof holding only `sampled_values` to call upstream's public
    // `extract_composition_oods_eval` without copying upstream logic.
    let minimal_proof: StarkProof<MC::H> = StarkProof(CommitmentSchemeProof {
        config: cfg,
        commitments: TreeVec(Vec::new()),
        oods_proof_of_work: 0,
        sampled_values,
        decommitments: TreeVec(Vec::new()),
        queried_values: TreeVec(Vec::new()),
        fri_proof: FriProof {
            first_layer: FriLayerProof {
                fri_witness: Vec::new(),
                decommitment: MerkleDecommitmentLifted {
                    hash_witness: Vec::new(),
                },
                commitment: Keccak256Hash([0u8; 32]),
            },
            inner_layers: Vec::new(),
            last_layer_poly: LinePoly::new(vec![SecureField::zero()]),
            proof_of_work: 0,
        },
    });

    let composition_oods_eval = minimal_proof
        .extract_composition_oods_eval(oods_point, max_log_degree_bound)
        .ok_or_else(|| {
            VerificationError::InvalidStructure("Unexpected sampled_values structure".to_string())
        })?;

    if composition_oods_eval
        != components.eval_composition_polynomial_at_point(
            oods_point,
            &minimal_proof.sampled_values,
            random_coeff,
            max_log_degree_bound,
        )
    {
        return Err(VerificationError::OodsNotMatching.into());
    }

    Ok(())
}

fn exec_merkle_tree<MC, S>(
    plan: &Plan<S>,
    proof_bytes: &[u8],
    payload: &[u8],
    tree_idx: usize,
) -> Result<(), VerifierError>
where
    MC: MerkleChannel,
    MC::H: Hasher<Hash = Keccak256Hash>,
    S: Statement,
{
    let shape = &plan.shape;
    let layout = &plan.layout;
    let cfg = shape.pcs_config;
    if tree_idx >= shape.n_trees {
        return Err(VerifierError::InvalidStatement);
    }

    let off_comm = read_u32(payload, OFF_PROOF_COMMITMENTS)? as usize;
    let commitments = read_commitments(proof_bytes, off_comm, shape.n_trees)?;
    let lifting_log_size = cfg.trace_lifting_log_size;
    let trace_positions = read_trace_positions(payload, layout, lifting_log_size)?;
    let col_sizes_all = lifted_column_log_sizes(&plan.statement, shape);

    let (col_log_sizes, tree_height, positions, max_hashes) = if tree_idx == 0 {
        let pp_height = cfg.preprocessed_lifting_log_size;
        let pp_pos =
            prepare_preprocessed_query_positions(&trace_positions, lifting_log_size, pp_height);
        let max_h = if shape.preprocessed_empty {
            0
        } else {
            cfg.fri_params.n_queries.saturating_mul(pp_height as usize)
        };
        (col_sizes_all.0[0].clone(), pp_height, pp_pos, max_h)
    } else {
        let max_h = cfg
            .fri_params
            .n_queries
            .saturating_mul(lifting_log_size as usize);
        (
            col_sizes_all.0[tree_idx].clone(),
            lifting_log_size,
            trace_positions,
            max_h,
        )
    };

    let off_qv = read_u32(payload, OFF_PROOF_QUERIED_VALUES + tree_idx * 4)? as usize;
    let off_dc = read_u32(payload, OFF_PROOF_DECOMMITMENTS + tree_idx * 4)? as usize;
    let qvals = read_single_tree_queried_values(
        proof_bytes,
        off_qv,
        shape.queried_column_counts[tree_idx],
        positions.len(),
    )?;
    let decomm = read_single_decommitment::<MC::H>(proof_bytes, off_dc, max_hashes)?;

    let merkle_verifier =
        MerkleVerifierLifted::<MC::H>::new(commitments[tree_idx], col_log_sizes, tree_height);
    merkle_verifier
        .verify(&positions, qvals, decomm)
        .map_err(VerificationError::from)?;

    Ok(())
}

fn exec_answers_setup<S: Statement>(
    plan: &Plan<S>,
    proof_bytes: &[u8],
    payload: &mut [u8],
) -> Result<(), VerifierError> {
    let shape = &plan.shape;
    let layout = &plan.layout;
    let off_sv = read_u32(payload, OFF_PROOF_SAMPLED_VALUES)? as usize;
    let oods_point = read_oods_point(payload)?;
    let quotient_coeff = read_qm31(payload, OFF_QUOTIENT_COEFF)?;

    let sampled_values = read_sampled_values(proof_bytes, off_sv, shape)?;
    let sample_batches = build_sample_batches(
        &plan.statement,
        shape,
        oods_point,
        Some(&sampled_values),
        quotient_coeff,
    );
    let qc = quotient_constants(&sample_batches);

    let mut written = 0usize;
    for batch_coeffs in &qc.line_coeffs {
        for &(a, b, c) in batch_coeffs {
            if written >= layout.n_line_coeffs {
                return Err(VerifierError::SplitStateCorrupt);
            }
            let base = layout.off_line_coeffs + written * 48;
            write_qm31(payload, base, a)?;
            write_qm31(payload, base + 16, b)?;
            write_qm31(payload, base + 32, c)?;
            written += 1;
        }
    }
    if written != layout.n_line_coeffs {
        return Err(VerifierError::SplitStateCorrupt);
    }
    write_u16(payload, OFF_ANSWERS_CURSOR, 0)?;
    Ok(())
}

fn exec_answers_batch<S: Statement>(
    plan: &Plan<S>,
    proof_bytes: &[u8],
    payload: &mut [u8],
    start_row: u16,
    max_rows: u16,
) -> Result<(), VerifierError> {
    let shape = &plan.shape;
    let layout = &plan.layout;
    let cfg = shape.pcs_config;
    let lifting_log_size = cfg.trace_lifting_log_size;

    let trace_positions = read_trace_positions(payload, layout, lifting_log_size)?;
    let q = trace_positions.len();
    let cursor = usize::from(read_u16(payload, OFF_ANSWERS_CURSOR)?);
    let start = usize::from(start_row);
    let max_r = usize::from(max_rows);

    if start >= q {
        if cursor != q {
            return Err(VerifierError::SplitStateCorrupt);
        }
        return Ok(());
    }
    if cursor != start {
        return Err(VerifierError::SplitStateCorrupt);
    }

    let end = start.saturating_add(max_r).min(q);
    let batch_len = end - start;

    let oods_point = read_oods_point(payload)?;
    let sample_batches =
        build_sample_batches(&plan.statement, shape, oods_point, None, SecureField::one());

    // Rehydrate stored `QuotientConstants` matching exact batch sizes.
    let mut line_coeffs = Vec::with_capacity(sample_batches.len());
    let mut read_idx = 0usize;
    for batch in &sample_batches {
        let mut batch_vec = Vec::with_capacity(batch.cols_vals_randpows.len());
        for _ in 0..batch.cols_vals_randpows.len() {
            if read_idx >= layout.n_line_coeffs {
                return Err(VerifierError::SplitStateCorrupt);
            }
            let base = layout.off_line_coeffs + read_idx * 48;
            let a = read_qm31(payload, base)?;
            let b = read_qm31(payload, base + 16)?;
            let c = read_qm31(payload, base + 32)?;
            batch_vec.push((a, b, c));
            read_idx += 1;
        }
        line_coeffs.push(batch_vec);
    }
    if read_idx != layout.n_line_coeffs {
        return Err(VerifierError::SplitStateCorrupt);
    }
    let qc = QuotientConstants { line_coeffs };

    let off_qv = [
        read_u32(payload, OFF_PROOF_QUERIED_VALUES)? as usize,
        read_u32(payload, OFF_PROOF_QUERIED_VALUES + 4)? as usize,
        read_u32(payload, OFF_PROOF_QUERIED_VALUES + 8)? as usize,
    ];
    let (flat_rows, total_cols) =
        read_queried_values_row_slice(proof_bytes, off_qv, shape, start, batch_len, q)?;
    let lifting_domain = CanonicCoset::new(lifting_log_size).circle_domain();

    for local_idx in 0..batch_len {
        let row_slice = &flat_rows[local_idx * total_cols..(local_idx + 1) * total_cols];
        let pos = trace_positions[start + local_idx];
        let domain_point = lifting_domain.at(bit_reverse_index(pos, lifting_log_size));
        let answer = accumulate_row_quotients(&sample_batches, row_slice, &qc, domain_point);
        write_qm31(payload, layout.off_layer_evals + (start + local_idx) * 16, answer)?;
    }

    write_u16(payload, OFF_ANSWERS_CURSOR, end as u16)?;

    // Once all `q` answer rows are written, initialize the active FRI layer positions.
    if end == q {
        let log_u8 = u8::try_from(lifting_log_size).map_err(|_| VerifierError::SplitStateCorrupt)?;
        write_u16(payload, OFF_CUR_LAYER_LEN, q as u16)?;
        write_u8(payload, OFF_CUR_LAYER_LOG_SIZE, log_u8)?;
        write_u8(payload, OFF_FRI_VERIFIED_LAYER, 0)?;
        for (i, &pos) in trace_positions.iter().enumerate() {
            write_u32(
                payload,
                layout.off_layer_positions + i * 4,
                u32::try_from(pos).map_err(|_| VerifierError::SplitStateCorrupt)?,
            )?;
        }
    }

    Ok(())
}

fn require_answers_complete(payload: &[u8], layout: &PayloadLayout) -> Result<(), VerifierError> {
    let q = usize::from(read_u16(payload, OFF_Q)?);
    let cursor = usize::from(read_u16(payload, OFF_ANSWERS_CURSOR)?);
    if q == 0 || q > layout.max_queries || cursor != q {
        return Err(VerifierError::SplitStateCorrupt);
    }
    Ok(())
}

fn exec_fri_first_verify<MC>(
    shape: &ProofShape,
    layout: &PayloadLayout,
    proof_bytes: &[u8],
    payload: &mut [u8],
) -> Result<(), VerifierError>
where
    MC: MerkleChannel,
    MC::C: Default + DigestChannel,
    MC::H: Hasher<Hash = Keccak256Hash>,
{
    require_answers_complete(payload, layout)?;
    if read_u8(payload, OFF_FRI_VERIFIED_LAYER)? != 0 {
        return Err(VerifierError::SplitStateCorrupt);
    }
    let fri_verifier =
        replay_fri_commit::<MC>(proof_bytes, payload, shape, layout, FriPopulate::FirstLayer)?;
    let (queries, evals) =
        read_cur_layer_state(payload, layout, shape.pcs_config.trace_lifting_log_size)?;
    if queries.log_domain_size != fri_verifier.first_layer.column_commitment_domain.log_size() {
        return Err(VerifierError::SplitStateCorrupt);
    }
    let _sparse = fri_verifier
        .first_layer
        .verify(&queries, evals)
        .map_err(VerificationError::from)?;
    write_u8(payload, OFF_FRI_VERIFIED_LAYER, 1)?;
    Ok(())
}

fn exec_fri_first_fold<MC>(
    shape: &ProofShape,
    layout: &PayloadLayout,
    proof_bytes: &[u8],
    payload: &mut [u8],
) -> Result<(), VerifierError>
where
    MC: MerkleChannel,
    MC::C: Default + DigestChannel,
    MC::H: Hasher<Hash = Keccak256Hash>,
{
    require_answers_complete(payload, layout)?;
    if read_u8(payload, OFF_FRI_VERIFIED_LAYER)? != 1 {
        return Err(VerifierError::SplitStateCorrupt);
    }
    let fri_verifier =
        replay_fri_commit::<MC>(proof_bytes, payload, shape, layout, FriPopulate::None)?;
    let (queries, evals) =
        read_cur_layer_state(payload, layout, shape.pcs_config.trace_lifting_log_size)?;
    if queries.log_domain_size != fri_verifier.first_layer.column_commitment_domain.log_size() {
        return Err(VerifierError::SplitStateCorrupt);
    }

    let fold_step = fri_verifier.first_layer.fold_step;
    let max_fw = shape
        .pcs_config
        .fri_params
        .n_queries
        .saturating_mul((1usize << fold_step) - 1);
    let off_first = read_u32(payload, OFF_PROOF_FRI_FIRST_LAYER)? as usize;
    let witness_vec = read_fri_layer_witness_only(proof_bytes, off_first, max_fw)?;
    let mut fri_witness = witness_vec.iter().copied();

    let (_positions, sparse) = compute_decommitment_positions_and_rebuild_evals(
        &queries,
        &evals,
        &mut fri_witness,
        fold_step,
    )
    .map_err(|InsufficientWitnessError| {
        VerificationError::from(FriVerificationError::FirstLayerEvaluationsInvalid)
    })?;
    if fri_witness.next().is_some() {
        return Err(VerificationError::from(
            FriVerificationError::FirstLayerEvaluationsInvalid,
        )
        .into());
    }

    let next_queries = queries.fold(fri_verifier.params.fold_step);
    let next_evals = sparse.fold_circle(
        fri_verifier.first_layer.folding_alpha,
        fri_verifier.first_layer.column_commitment_domain,
        fri_verifier.params.fold_step,
    );
    write_cur_layer_state(payload, layout, &next_queries, &next_evals)?;
    write_u8(payload, OFF_FRI_VERIFIED_LAYER, 0)?;
    Ok(())
}

fn exec_fri_first_verify_and_fold<MC>(
    shape: &ProofShape,
    layout: &PayloadLayout,
    proof_bytes: &[u8],
    payload: &mut [u8],
) -> Result<(), VerifierError>
where
    MC: MerkleChannel,
    MC::C: Default + DigestChannel,
    MC::H: Hasher<Hash = Keccak256Hash>,
{
    require_answers_complete(payload, layout)?;
    if read_u8(payload, OFF_FRI_VERIFIED_LAYER)? != 0 {
        return Err(VerifierError::SplitStateCorrupt);
    }
    let fri_verifier =
        replay_fri_commit::<MC>(proof_bytes, payload, shape, layout, FriPopulate::FirstLayer)?;
    let (queries, evals) =
        read_cur_layer_state(payload, layout, shape.pcs_config.trace_lifting_log_size)?;
    if queries.log_domain_size != fri_verifier.first_layer.column_commitment_domain.log_size() {
        return Err(VerifierError::SplitStateCorrupt);
    }
    let sparse = fri_verifier
        .first_layer
        .verify(&queries, evals)
        .map_err(VerificationError::from)?;
    let next_queries = queries.fold(fri_verifier.params.fold_step);
    let next_evals = sparse.fold_circle(
        fri_verifier.first_layer.folding_alpha,
        fri_verifier.first_layer.column_commitment_domain,
        fri_verifier.params.fold_step,
    );
    write_cur_layer_state(payload, layout, &next_queries, &next_evals)?;
    write_u8(payload, OFF_FRI_VERIFIED_LAYER, 0)?;
    Ok(())
}

fn exec_fri_inner_verify<MC>(
    shape: &ProofShape,
    layout: &PayloadLayout,
    proof_bytes: &[u8],
    payload: &mut [u8],
    layer_idx: usize,
) -> Result<(), VerifierError>
where
    MC: MerkleChannel,
    MC::C: Default + DigestChannel,
    MC::H: Hasher<Hash = Keccak256Hash>,
{
    if read_u8(payload, OFF_FRI_VERIFIED_LAYER)? != 0 {
        return Err(VerifierError::SplitStateCorrupt);
    }
    let mut fri_verifier = replay_fri_commit::<MC>(
        proof_bytes,
        payload,
        shape,
        layout,
        FriPopulate::InnerRange(layer_idx, layer_idx + 1),
    )?;
    if layer_idx >= fri_verifier.inner_layers.len() {
        return Err(VerifierError::InvalidStatement);
    }
    let layer = fri_verifier.inner_layers.swap_remove(layer_idx);
    let (queries, evals) =
        read_cur_layer_state(payload, layout, shape.pcs_config.trace_lifting_log_size)?;
    if queries.log_domain_size != layer.domain.log_size() {
        return Err(VerifierError::SplitStateCorrupt);
    }

    let mut fri_witness = layer.proof.fri_witness.iter().copied();
    let (decommitment_positions, sparse_evaluation) =
        compute_decommitment_positions_and_rebuild_evals(
            &queries,
            &evals,
            &mut fri_witness,
            layer.fold_step,
        )
        .map_err(|InsufficientWitnessError| {
            VerificationError::from(FriVerificationError::InnerLayerEvaluationsInvalid {
                inner_layer: layer.layer_index,
            })
        })?;

    if fri_witness.next().is_some() {
        return Err(VerificationError::from(
            FriVerificationError::InnerLayerEvaluationsInvalid {
                inner_layer: layer.layer_index,
            },
        )
        .into());
    }

    let leaf_log_size = if layer.pack_leaves {
        LOG_PACKED_LEAF_SIZE
    } else {
        0
    };
    let (shifted_decommitment_positions, decommitted_values) = build_merkle_verification_inputs(
        &decommitment_positions,
        sparse_evaluation.subset_evals.iter().flatten().copied(),
        leaf_log_size,
    );

    let log_column_size = layer.domain.log_size() - leaf_log_size;
    let merkle_verifier = MerkleVerifierLifted::<MC::H>::new(
        layer.proof.commitment,
        vec![log_column_size; SECURE_EXTENSION_DEGREE * (1 << leaf_log_size)],
        log_column_size,
    );
    merkle_verifier
        .verify(
            &shifted_decommitment_positions,
            decommitted_values,
            layer.proof.decommitment,
        )
        .map_err(|error| {
            VerificationError::from(FriVerificationError::InnerLayerCommitmentInvalid {
                inner_layer: layer.layer_index,
                error,
            })
        })?;

    let tag = u8::try_from(2 + layer_idx).map_err(|_| VerifierError::SplitStateCorrupt)?;
    write_u8(payload, OFF_FRI_VERIFIED_LAYER, tag)?;
    Ok(())
}

fn exec_fri_inner_fold<MC>(
    shape: &ProofShape,
    layout: &PayloadLayout,
    proof_bytes: &[u8],
    payload: &mut [u8],
    layer_idx: usize,
) -> Result<(), VerifierError>
where
    MC: MerkleChannel,
    MC::C: Default + DigestChannel,
    MC::H: Hasher<Hash = Keccak256Hash>,
{
    let expected_tag = u8::try_from(2 + layer_idx).map_err(|_| VerifierError::SplitStateCorrupt)?;
    if read_u8(payload, OFF_FRI_VERIFIED_LAYER)? != expected_tag {
        return Err(VerifierError::SplitStateCorrupt);
    }
    let fri_verifier =
        replay_fri_commit::<MC>(proof_bytes, payload, shape, layout, FriPopulate::None)?;
    let layer = fri_verifier
        .inner_layers
        .get(layer_idx)
        .ok_or(VerifierError::InvalidStatement)?;
    let (queries, evals) =
        read_cur_layer_state(payload, layout, shape.pcs_config.trace_lifting_log_size)?;
    if queries.log_domain_size != layer.domain.log_size() {
        return Err(VerifierError::SplitStateCorrupt);
    }

    let max_fw = shape
        .pcs_config
        .fri_params
        .n_queries
        .saturating_mul((1usize << layer.fold_step) - 1);
    let off_k = read_u32(payload, layout.off_fri_inner_layers + layer_idx * 4)? as usize;
    let witness_vec = read_fri_layer_witness_only(proof_bytes, off_k, max_fw)?;
    let mut fri_witness = witness_vec.iter().copied();

    let (_positions, sparse_evaluation) = compute_decommitment_positions_and_rebuild_evals(
        &queries,
        &evals,
        &mut fri_witness,
        layer.fold_step,
    )
    .map_err(|InsufficientWitnessError| {
        VerificationError::from(FriVerificationError::InnerLayerEvaluationsInvalid {
            inner_layer: layer.layer_index,
        })
    })?;
    if fri_witness.next().is_some() {
        return Err(VerificationError::from(
            FriVerificationError::InnerLayerEvaluationsInvalid {
                inner_layer: layer.layer_index,
            },
        )
        .into());
    }

    let next_queries = queries.fold(layer.fold_step);
    let next_evals =
        sparse_evaluation.fold_line(layer.folding_alpha, layer.domain, layer.fold_step);
    write_cur_layer_state(payload, layout, &next_queries, &next_evals)?;
    write_u8(payload, OFF_FRI_VERIFIED_LAYER, 0)?;
    Ok(())
}

fn exec_fri_inner_combined<MC>(
    shape: &ProofShape,
    layout: &PayloadLayout,
    proof_bytes: &[u8],
    payload: &mut [u8],
    start_layer: usize,
    end_layer: usize,
) -> Result<(), VerifierError>
where
    MC: MerkleChannel,
    MC::C: Default + DigestChannel,
    MC::H: Hasher<Hash = Keccak256Hash>,
{
    if read_u8(payload, OFF_FRI_VERIFIED_LAYER)? != 0 {
        return Err(VerifierError::SplitStateCorrupt);
    }
    let fri_verifier = replay_fri_commit::<MC>(
        proof_bytes,
        payload,
        shape,
        layout,
        FriPopulate::InnerRange(start_layer, end_layer),
    )?;
    if end_layer > fri_verifier.inner_layers.len() || start_layer > end_layer {
        return Err(VerifierError::InvalidStatement);
    }
    let (mut cur_queries, mut cur_evals) =
        read_cur_layer_state(payload, layout, shape.pcs_config.trace_lifting_log_size)?;
    for layer in &fri_verifier.inner_layers[start_layer..end_layer] {
        if cur_queries.log_domain_size != layer.domain.log_size() {
            return Err(VerifierError::SplitStateCorrupt);
        }
        (cur_queries, cur_evals) = layer
            .verify_and_fold(cur_queries, cur_evals)
            .map_err(VerificationError::from)?;
    }
    write_cur_layer_state(payload, layout, &cur_queries, &cur_evals)?;
    Ok(())
}

fn exec_fri_tail_and_last<MC>(
    shape: &ProofShape,
    layout: &PayloadLayout,
    proof_bytes: &[u8],
    payload: &mut [u8],
    start_layer: usize,
    end_layer: usize,
) -> Result<(), VerifierError>
where
    MC: MerkleChannel,
    MC::C: Default + DigestChannel,
    MC::H: Hasher<Hash = Keccak256Hash>,
{
    require_answers_complete(payload, layout)?;
    if read_u8(payload, OFF_FRI_VERIFIED_LAYER)? != 0 {
        return Err(VerifierError::SplitStateCorrupt);
    }
    let fri_verifier = replay_fri_commit::<MC>(
        proof_bytes,
        payload,
        shape,
        layout,
        FriPopulate::InnerRange(start_layer, end_layer),
    )?;
    if end_layer != fri_verifier.inner_layers.len() || start_layer > end_layer {
        return Err(VerifierError::InvalidStatement);
    }

    let trace_lifting_log_size = shape.pcs_config.trace_lifting_log_size;
    let trace_positions = read_trace_positions(payload, layout, trace_lifting_log_size)?;

    // Check carried query/eval lengths on entry against folded trace queries.
    let expected_entry = expected_queries_after_layers(
        trace_positions.clone(),
        trace_lifting_log_size,
        &fri_verifier,
        start_layer,
    );
    let carried_len = usize::from(read_u16(payload, OFF_CUR_LAYER_LEN)?);
    if carried_len != expected_entry.positions.len() {
        return Err(VerifierError::CarriedLengthMismatch {
            expected: expected_entry.positions.len(),
            actual: carried_len,
        });
    }
    let (mut cur_queries, mut cur_evals) =
        read_cur_layer_state(payload, layout, trace_lifting_log_size)?;
    if cur_queries.positions.len() != expected_entry.positions.len() {
        return Err(VerifierError::CarriedLengthMismatch {
            expected: expected_entry.positions.len(),
            actual: cur_queries.positions.len(),
        });
    }
    if cur_evals.len() != expected_entry.positions.len() {
        return Err(VerifierError::CarriedLengthMismatch {
            expected: expected_entry.positions.len(),
            actual: cur_evals.len(),
        });
    }
    if cur_queries.log_domain_size != expected_entry.log_domain_size
        || cur_queries.positions != expected_entry.positions
    {
        return Err(VerifierError::SplitStateCorrupt);
    }

    for layer in &fri_verifier.inner_layers[start_layer..end_layer] {
        (cur_queries, cur_evals) = layer
            .verify_and_fold(cur_queries, cur_evals)
            .map_err(VerificationError::from)?;
    }

    // Strict length & position check immediately before upstream `decommit_last_layer`,
    // whose loop (`core/fri.rs:328`) zips `queries` and `query_evals` without checking lengths.
    let expected_last = expected_queries_after_layers(
        trace_positions,
        trace_lifting_log_size,
        &fri_verifier,
        end_layer,
    );
    if cur_queries.positions.len() != expected_last.positions.len() {
        return Err(VerifierError::CarriedLengthMismatch {
            expected: expected_last.positions.len(),
            actual: cur_queries.positions.len(),
        });
    }
    if cur_evals.len() != expected_last.positions.len() {
        return Err(VerifierError::CarriedLengthMismatch {
            expected: expected_last.positions.len(),
            actual: cur_evals.len(),
        });
    }
    if cur_queries.log_domain_size != expected_last.log_domain_size
        || cur_queries.positions != expected_last.positions
    {
        return Err(VerifierError::SplitStateCorrupt);
    }

    fri_verifier
        .decommit_last_layer(cur_queries, cur_evals)
        .map_err(VerificationError::from)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;
    use core::iter::zip;

    use bincode::Options;
    use stwo::core::air::{Component, Components};
    use stwo::core::channel::{Channel, Keccak256Channel};
    use stwo::core::circle::CirclePoint;
    use stwo::core::fields::qm31::SecureField;
    use stwo::core::pcs::CommitmentSchemeVerifier;
    use stwo::core::pcs::quotients::{PointSample, fri_answers};
    use stwo::core::proof::StarkProof;
    use stwo::core::vcs_lifted::keccak256_merkle::{Keccak256MerkleChannel, Keccak256MerkleHasher};
    use stwo::core::verifier::verify as stwo_verify;

    use super::*;
    use crate::statement::{WIDE_FIB_MAX_LOG_N_ROWS, WIDE_FIB_MIN_LOG_N_ROWS, WideFibonacciStatement};
    use crate::{verify, verify_syscall, verify_syscall_test_small, verify_test_small};

    fn small_bytes() -> &'static [u8] {
        include_bytes!("../../../tests/fixtures/wide_fib_small.bincode")
    }

    fn cairo_log5_bytes() -> &'static [u8] {
        include_bytes!("../../../tests/fixtures/wide_fib_cairo_log5.bincode")
    }

    fn cairo_defaults_bytes() -> &'static [u8] {
        include_bytes!("../../../tests/fixtures/wide_fib_cairo_defaults.bincode")
    }

    fn cairo_log14_bytes() -> &'static [u8] {
        include_bytes!("../../../tests/fixtures/wide_fib_cairo_log14.bincode")
    }

    fn run_all_steps<S: Statement>(
        p: &Plan<S>,
        bytes: &[u8],
        use_syscall: bool,
    ) -> Result<Verdict, VerifierError> {
        let mut payload = vec![0u8; p.payload_len()];
        let mut verdict = None;
        for idx in 0..p.n_steps() {
            let out = if use_syscall {
                step_syscall(p, idx, bytes, &mut payload)?
            } else {
                step(p, idx, bytes, &mut payload)?
            };
            if idx + 1 < p.n_steps() {
                assert!(out.is_none(), "non-final step {idx} returned Some(Verdict)");
            } else {
                verdict = out;
            }
        }
        Ok(verdict.expect("final step must return Some(Verdict)"))
    }

    /// Host test 1: Whole split path matches `verify` / `verify_syscall` across all four
    /// fixtures (small, cairo-log5, cairo-defaults, cairo-log14).
    #[test]
    fn split_test_1_whole_path_matches_verify_and_upstream() {
        // small (test-params)
        let s4 = WideFibonacciStatement::new(4).unwrap();
        let p4 = plan_test_small(&s4).unwrap();
        assert_eq!(p4.n_steps(), 8);
        let v4_soft = run_all_steps(&p4, small_bytes(), false).unwrap();
        let v4_sys = run_all_steps(&p4, small_bytes(), true).unwrap();
        assert_eq!(v4_soft, verify_test_small(small_bytes(), &s4).unwrap());
        assert_eq!(v4_sys, verify_syscall_test_small(small_bytes(), &s4).unwrap());

        // cairo-log5
        let s5 = WideFibonacciStatement::new(5).unwrap();
        let p5 = plan(&s5).unwrap();
        assert_eq!(p5.n_steps(), 14);
        let v5_soft = run_all_steps(&p5, cairo_log5_bytes(), false).unwrap();
        let v5_sys = run_all_steps(&p5, cairo_log5_bytes(), true).unwrap();
        assert_eq!(v5_soft, verify(cairo_log5_bytes(), &s5).unwrap());
        assert_eq!(v5_sys, verify_syscall(cairo_log5_bytes(), &s5).unwrap());

        // cairo-defaults (log10)
        let s10 = WideFibonacciStatement::new(10).unwrap();
        let p10 = plan(&s10).unwrap();
        assert_eq!(p10.n_steps(), 23);
        assert_eq!(p10.payload_len(), 7_054);
        let v10_soft = run_all_steps(&p10, cairo_defaults_bytes(), false).unwrap();
        let v10_sys = run_all_steps(&p10, cairo_defaults_bytes(), true).unwrap();
        assert_eq!(v10_soft, verify(cairo_defaults_bytes(), &s10).unwrap());
        assert_eq!(v10_sys, verify_syscall(cairo_defaults_bytes(), &s10).unwrap());

        // cairo-log14 (one-tx returns AllocBudgetExceeded; split verifies and agrees with raw upstream)
        let s14 = WideFibonacciStatement::new(14).unwrap();
        let p14 = plan(&s14).unwrap();
        assert_eq!(p14.n_steps(), 31);
        assert_eq!(p14.payload_len(), 7_070);
        assert!(matches!(
            verify(cairo_log14_bytes(), &s14),
            Err(VerifierError::AllocBudgetExceeded { .. })
        ));
        let v14_soft = run_all_steps(&p14, cairo_log14_bytes(), false).unwrap();
        let v14_sys = run_all_steps(&p14, cairo_log14_bytes(), true).unwrap();
        assert_eq!(v14_soft, v14_sys);
        assert_eq!(*v14_soft.proof_hash(), proof_hash(cairo_log14_bytes()));
        assert_eq!(*v14_soft.statement_id(), s14.id());
        assert_eq!(*v14_soft.config_id(), p14.config_id());

        // Cross-check log14 against raw upstream `stwo_verify` bound with `bind_transcript`.
        let proof14: StarkProof<Keccak256MerkleHasher> = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .reject_trailing_bytes()
            .deserialize(cairo_log14_bytes())
            .unwrap();
        let cfg14 = s14.pcs_config_default();
        let mut ch = Keccak256Channel::default();
        bind_transcript(&mut ch, s14.id(), cfg14);
        let mut cs = CommitmentSchemeVerifier::<Keccak256MerkleChannel>::new(cfg14);
        let sizes = <WideFibonacciStatement as StatementInternal>::trace_log_degree_bounds(&s14);
        for (c, sz) in proof14.commitments.0[..sizes.len()].iter().zip(sizes.0.iter()) {
            cs.commit(*c, sz, &mut ch);
        }
        let comp = <WideFibonacciStatement as StatementInternal>::component(&s14);
        stwo_verify(&[&comp], &mut ch, &mut cs, proof14).unwrap();

        // Wrong payload length and out-of-range step index return errors, never panic.
        let mut bad_payload = vec![0u8; p10.payload_len() - 1];
        assert!(matches!(
            step(&p10, 0, cairo_defaults_bytes(), &mut bad_payload),
            Err(VerifierError::InvalidPayloadLength { .. })
        ));
        let mut ok_payload = vec![0u8; p10.payload_len()];
        assert!(matches!(
            step(&p10, p10.n_steps(), cairo_defaults_bytes(), &mut ok_payload),
            Err(VerifierError::InvalidStepIndex { .. })
        ));
    }

    /// Host test 2 (D9 condition 1): `Statement::sample_points` equals upstream `Components::mask_points`
    /// plus composition tree for every `log_n_rows` in 4..=14 and 1,000 random OODS points.
    #[test]
    fn split_test_2_sample_points_equal_upstream_mask_points() {
        let mut ch = Keccak256Channel::default();
        ch.mix_u64(0x04c0_2222);

        for log_n in WIDE_FIB_MIN_LOG_N_ROWS..=WIDE_FIB_MAX_LOG_N_ROWS {
            let stmt = WideFibonacciStatement::new(log_n).unwrap();
            let comp = <WideFibonacciStatement as StatementInternal>::component(&stmt);
            let components = Components {
                components: vec![&comp as &dyn Component],
                n_preprocessed_columns: 0,
            };
            let max_log_degree_bound = log_n;

            for _ in 0..1_000 {
                let oods_point = CirclePoint::<SecureField>::get_random_point(&mut ch);
                let mut upstream_pts =
                    components.mask_points(oods_point, max_log_degree_bound, false);
                upstream_pts.push(vec![vec![oods_point]; 2 * SECURE_EXTENSION_DEGREE]);

                let ours = <WideFibonacciStatement as StatementInternal>::sample_points(
                    &stmt,
                    oods_point,
                    max_log_degree_bound,
                );
                assert_eq!(ours.0, upstream_pts.0, "mismatch at log_n_rows={log_n}");
            }
        }
    }

    /// Host test 3 (D9 condition 2): Answers batch loop returns the exact vector upstream
    /// `fri_answers` returns on every fixture and on 1,000 random sets of query positions
    /// for batch sizes 1, 18, and 70.
    #[test]
    fn split_test_3_answers_batch_loop_matches_fri_answers() {
        let fixtures: [(&str, u32, bool, &[u8]); 4] = [
            ("small", 4, true, small_bytes()),
            ("cairo-log5", 5, false, cairo_log5_bytes()),
            ("cairo-defaults", 10, false, cairo_defaults_bytes()),
            ("cairo-log14", 14, false, cairo_log14_bytes()),
        ];

        // 1. Check all four fixtures across batch sizes 1, 18, and 70.
        for (name, log_n, is_small, bytes) in fixtures {
            let stmt = WideFibonacciStatement::new(log_n).unwrap();
            let p = if is_small {
                plan_test_small(&stmt).unwrap()
            } else {
                plan(&stmt).unwrap()
            };

            let mut base_payload = vec![0u8; p.payload_len()];
            for idx in 0..=4 {
                step(&p, idx, bytes, &mut base_payload).unwrap();
            }

            let cfg = p.shape.pcs_config;
            let lifting_log_size = cfg.trace_lifting_log_size;
            let q = usize::from(read_u16(&base_payload, OFF_Q).unwrap());
            let oods_point = read_oods_point(&base_payload).unwrap();
            let quotient_coeff = read_qm31(&base_payload, OFF_QUOTIENT_COEFF).unwrap();
            let trace_pos = read_trace_positions(&base_payload, &p.layout, lifting_log_size).unwrap();

            // Upstream reference `fri_answers`.
            let proof: StarkProof<Keccak256MerkleHasher> = bincode::DefaultOptions::new()
                .with_fixint_encoding()
                .reject_trailing_bytes()
                .deserialize(bytes)
                .unwrap();
            let max_log_deg = lifting_log_size - cfg.fri_params.log_blowup_factor;
            let sample_pts = <WideFibonacciStatement as StatementInternal>::sample_points(
                &stmt,
                oods_point,
                max_log_deg,
            );
            let samples = sample_pts.zip_cols(proof.0.sampled_values).map_cols(|(pts, vals)| {
                zip(pts, vals)
                    .map(|(point, value)| PointSample { point, value })
                    .collect::<Vec<_>>()
            });
            let col_log_sizes = lifted_column_log_sizes(&stmt, &p.shape);
            let expected = fri_answers(
                col_log_sizes,
                samples,
                quotient_coeff,
                &trace_pos,
                proof.0.queried_values,
                lifting_log_size,
            )
            .unwrap();

            for batch_size in [1u16, 12, 18, 70] {
                let mut payload = base_payload.clone();
                let mut start = 0usize;
                let max_q = p.layout.max_queries;
                while start < max_q {
                    let len = (max_q - start).min(usize::from(batch_size));
                    exec_answers_batch(&p, bytes, &mut payload, start as u16, len as u16).unwrap();
                    start += len;
                }
                assert_eq!(usize::from(read_u16(&payload, OFF_ANSWERS_CURSOR).unwrap()), q);
                let (_queries, got) =
                    read_cur_layer_state(&payload, &p.layout, lifting_log_size).unwrap();
                assert_eq!(got, expected, "{name} batch_size={batch_size} mismatch");
            }

            // Stale cursor must be rejected by `exec_answers_batch`.
            let mut stale_payload = base_payload.clone();
            write_u16(&mut stale_payload, OFF_ANSWERS_CURSOR, 1).unwrap();
            assert!(matches!(
                exec_answers_batch(&p, bytes, &mut stale_payload, 0, 1),
                Err(VerifierError::SplitStateCorrupt)
            ));
        }

        // 2. Check 1,000 random query-position sets on `cairo-defaults` across batch sizes 1, 18, and 70.
        let stmt10 = WideFibonacciStatement::new(10).unwrap();
        let p10 = plan(&stmt10).unwrap();
        let bytes10 = cairo_defaults_bytes();
        let mut setup_payload = vec![0u8; p10.payload_len()];
        for idx in 0..=4 {
            step(&p10, idx, bytes10, &mut setup_payload).unwrap();
        }

        let q = usize::from(read_u16(&setup_payload, OFF_Q).unwrap());
        let oods_point = read_oods_point(&setup_payload).unwrap();
        let quotient_coeff = read_qm31(&setup_payload, OFF_QUOTIENT_COEFF).unwrap();
        let proof10: StarkProof<Keccak256MerkleHasher> = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .reject_trailing_bytes()
            .deserialize(bytes10)
            .unwrap();
        let cfg10 = p10.shape.pcs_config;
        let lifting_log_size = cfg10.trace_lifting_log_size;
        let domain_mask = (1usize << lifting_log_size) - 1;
        let max_log_deg = lifting_log_size - cfg10.fri_params.log_blowup_factor;
        let sample_pts = <WideFibonacciStatement as StatementInternal>::sample_points(
            &stmt10,
            oods_point,
            max_log_deg,
        );
        let base_samples = sample_pts
            .zip_cols(proof10.0.sampled_values)
            .map_cols(|(pts, vals)| {
                zip(pts, vals)
                    .map(|(point, value)| PointSample { point, value })
                    .collect::<Vec<_>>()
            });
        let col_log_sizes = lifted_column_log_sizes(&stmt10, &p10.shape);

        let mut rng_state: u64 = 0x5eed_cafe_1234_5678;
        let mut next_u64 = || -> u64 {
            rng_state = rng_state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            rng_state
        };

        for iter in 0..1_000usize {
            let mut positions = Vec::with_capacity(q);
            while positions.len() < q {
                let candidate = (next_u64() as usize) & domain_mask;
                if !positions.contains(&candidate) {
                    positions.push(candidate);
                }
            }
            positions.sort_unstable();

            let expected = fri_answers(
                col_log_sizes.clone(),
                base_samples.clone(),
                quotient_coeff,
                &positions,
                proof10.0.queried_values.clone(),
                lifting_log_size,
            )
            .unwrap();

            let batch_size = match iter % 3 {
                0 => 1u16,
                1 => 18u16,
                _ => 70u16,
            };
            let mut payload = setup_payload.clone();
            for (i, &pos) in positions.iter().enumerate() {
                write_u32(&mut payload, p10.layout.off_trace_positions + i * 4, pos as u32).unwrap();
            }
            let mut start = 0usize;
            while start < p10.layout.max_queries {
                let len = (p10.layout.max_queries - start).min(usize::from(batch_size));
                exec_answers_batch(&p10, bytes10, &mut payload, start as u16, len as u16).unwrap();
                start += len;
            }
            let (_q_out, got) =
                read_cur_layer_state(&payload, &p10.layout, lifting_log_size).unwrap();
            assert_eq!(got, expected, "random iter={iter} batch_size={batch_size} mismatch");
        }
    }

    /// Host test 4 (D9 condition 3): Layer verify + fold halves match upstream `first_layer.verify`
    /// + `fold_circle` and `inner_layers[k].verify_and_fold` on every layer of every fixture,
    /// reject the same altered witnesses, and prevent folding without verifying.
    #[test]
    fn split_test_4_layer_halves_match_upstream_and_block_unverified_fold() {
        let fixtures: [(&str, u32, bool, &[u8]); 4] = [
            ("small", 4, true, small_bytes()),
            ("cairo-log5", 5, false, cairo_log5_bytes()),
            ("cairo-defaults", 10, false, cairo_defaults_bytes()),
            ("cairo-log14", 14, false, cairo_log14_bytes()),
        ];

        for (name, log_n, is_small, bytes) in fixtures {
            let stmt = WideFibonacciStatement::new(log_n).unwrap();
            let p = if is_small {
                plan_test_small(&stmt).unwrap()
            } else {
                plan(&stmt).unwrap()
            };

            // Structural plan check: every fold half is immediately preceded by its verify half.
            for (i, &kind) in p.steps().iter().enumerate() {
                match kind {
                    StepKind::FriFirstFold => {
                        assert_eq!(p.step_kind((i - 1) as u16), Some(StepKind::FriFirstVerify));
                    }
                    StepKind::FriInnerFold { layer_idx } => {
                        assert_eq!(
                            p.step_kind((i - 1) as u16),
                            Some(StepKind::FriInnerVerify { layer_idx })
                        );
                    }
                    _ => {}
                }
            }

            // Run split path up to FRI entry, simultaneously stepping upstream `FriVerifier`.
            let mut payload = vec![0u8; p.payload_len()];
            let mut idx = 0u16;
            while idx < p.n_steps() {
                match p.step_kind(idx).unwrap() {
                    StepKind::FriFirstVerify | StepKind::FriFirstVerifyAndFold => break,
                    _ => {
                        step(&p, idx, bytes, &mut payload).unwrap();
                        idx += 1;
                    }
                }
            }

            let proof: StarkProof<Keccak256MerkleHasher> = bincode::DefaultOptions::new()
                .with_fixint_encoding()
                .reject_trailing_bytes()
                .deserialize(bytes)
                .unwrap();
            let fri_up = {
                let mut ch = Keccak256Channel::default();
                ch.set_digest(read_hash(&payload, OFF_FRI_COMMIT_DIGEST).unwrap());
                let cfg = p.shape.pcs_config;
                let bound = CirclePolyDegreeBound::new(
                    cfg.trace_lifting_log_size - cfg.fri_params.log_blowup_factor,
                );
                FriVerifier::<Keccak256MerkleChannel>::commit(
                    &mut ch,
                    cfg.fri_params,
                    proof.0.fri_proof.clone(),
                    bound,
                )
                .unwrap()
            };

            let max_log_dom = p.shape.pcs_config.trace_lifting_log_size;
            let (mut up_queries, mut up_evals) =
                read_cur_layer_state(&payload, &p.layout, max_log_dom).unwrap();

            // Check first layer (whether split or combined).
            match p.step_kind(idx).unwrap() {
                StepKind::FriFirstVerify => {
                    // Attempting FriFirstFold directly before FriFirstVerify must fail with StepOutOfOrder,
                    // and even with a forged `next_step` counter, `OFF_FRI_VERIFIED_LAYER` still blocks it.
                    let mut skipped = payload.clone();
                    assert!(matches!(
                        step(&p, idx + 1, bytes, &mut skipped),
                        Err(VerifierError::StepOutOfOrder { expected, got })
                            if expected == idx && got == idx + 1
                    ));
                    write_u16(&mut skipped, OFF_NEXT_STEP, idx + 1).unwrap();
                    assert!(matches!(
                        step(&p, idx + 1, bytes, &mut skipped),
                        Err(VerifierError::SplitStateCorrupt)
                    ));

                    // Alter first layer's hash_witness so only the verify half notices (fold never reads hash_witness).
                    let mut bad_proof = proof.clone();
                    bad_proof.0.fri_proof.first_layer.decommitment.hash_witness[0].0[0] ^= 0x01;
                    let bad_bytes = bincode::DefaultOptions::new()
                        .with_fixint_encoding()
                        .serialize(&bad_proof)
                        .unwrap();
                    let mut bad_payload = payload.clone();
                    assert!(matches!(
                        step(&p, idx, &bad_bytes, &mut bad_payload),
                        Err(VerifierError::Verify(_))
                    ));
                    // Even after failed verify, fold still cannot proceed (both counter and flag block it).
                    assert!(matches!(
                        step(&p, idx + 1, &bad_bytes, &mut bad_payload),
                        Err(VerifierError::StepOutOfOrder { expected, got })
                            if expected == idx && got == idx + 1
                    ));
                    write_u16(&mut bad_payload, OFF_NEXT_STEP, idx + 1).unwrap();
                    assert!(matches!(
                        step(&p, idx + 1, &bad_bytes, &mut bad_payload),
                        Err(VerifierError::SplitStateCorrupt)
                    ));

                    // Run real verify + fold and compare with upstream.
                    step(&p, idx, bytes, &mut payload).unwrap();
                    step(&p, idx + 1, bytes, &mut payload).unwrap();
                    idx += 2;
                }
                StepKind::FriFirstVerifyAndFold => {
                    step(&p, idx, bytes, &mut payload).unwrap();
                    idx += 1;
                }
                other => panic!("unexpected step {other:?}"),
            }

            let up_sparse = fri_up.first_layer.verify(&up_queries, up_evals).unwrap();
            up_queries = up_queries.fold(fri_up.params.fold_step);
            up_evals = up_sparse.fold_circle(
                fri_up.first_layer.folding_alpha,
                fri_up.first_layer.column_commitment_domain,
                fri_up.params.fold_step,
            );
            let (got_q, got_e) = read_cur_layer_state(&payload, &p.layout, max_log_dom).unwrap();
            assert_eq!(got_q.log_domain_size, up_queries.log_domain_size, "{name} first layer log_size");
            assert_eq!(got_q.positions, up_queries.positions, "{name} first layer positions");
            assert_eq!(got_e, up_evals, "{name} first layer evals");

            // Check every inner layer step against upstream `verify_and_fold`.
            let mut up_layer = 0usize;
            while idx < p.n_steps() {
                match p.step_kind(idx).unwrap() {
                    StepKind::FriInnerVerify { layer_idx } => {
                        let k = usize::from(layer_idx);
                        assert_eq!(k, up_layer);
                        // Unverified fold must fail (both counter and verified-layer flag).
                        let mut skipped = payload.clone();
                        assert!(matches!(
                            step(&p, idx + 1, bytes, &mut skipped),
                            Err(VerifierError::StepOutOfOrder { expected, got })
                                if expected == idx && got == idx + 1
                        ));
                        write_u16(&mut skipped, OFF_NEXT_STEP, idx + 1).unwrap();
                        assert!(matches!(
                            step(&p, idx + 1, bytes, &mut skipped),
                            Err(VerifierError::SplitStateCorrupt)
                        ));

                        // Altered hash witness rejected by verify half (and fold still blocked).
                        if !proof.0.fri_proof.inner_layers[k]
                            .decommitment
                            .hash_witness
                            .is_empty()
                        {
                            let mut bad_proof = proof.clone();
                            bad_proof.0.fri_proof.inner_layers[k]
                                .decommitment
                                .hash_witness[0]
                                .0[0] ^= 0x01;
                            let bad_bytes = bincode::DefaultOptions::new()
                                .with_fixint_encoding()
                                .serialize(&bad_proof)
                                .unwrap();
                            let mut bad_payload = payload.clone();
                            assert!(matches!(
                                step(&p, idx, &bad_bytes, &mut bad_payload),
                                Err(VerifierError::Verify(_))
                            ));
                            assert!(matches!(
                                step(&p, idx + 1, &bad_bytes, &mut bad_payload),
                                Err(VerifierError::StepOutOfOrder { expected, got })
                                    if expected == idx && got == idx + 1
                            ));
                            write_u16(&mut bad_payload, OFF_NEXT_STEP, idx + 1).unwrap();
                            assert!(matches!(
                                step(&p, idx + 1, &bad_bytes, &mut bad_payload),
                                Err(VerifierError::SplitStateCorrupt)
                            ));
                        }

                        step(&p, idx, bytes, &mut payload).unwrap();
                        step(&p, idx + 1, bytes, &mut payload).unwrap();
                        idx += 2;

                        (up_queries, up_evals) = fri_up.inner_layers[k]
                            .verify_and_fold(up_queries, up_evals)
                            .unwrap();
                        up_layer += 1;

                        let (got_q, got_e) =
                            read_cur_layer_state(&payload, &p.layout, max_log_dom).unwrap();
                        assert_eq!(got_q.log_domain_size, up_queries.log_domain_size, "{name} inner {k}");
                        assert_eq!(got_q.positions, up_queries.positions, "{name} inner {k}");
                        assert_eq!(got_e, up_evals, "{name} inner {k}");
                    }
                    StepKind::FriInnerCombined {
                        start_layer,
                        end_layer,
                    } => {
                        assert_eq!(usize::from(start_layer), up_layer);
                        step(&p, idx, bytes, &mut payload).unwrap();
                        idx += 1;
                        for k in usize::from(start_layer)..usize::from(end_layer) {
                            (up_queries, up_evals) = fri_up.inner_layers[k]
                                .verify_and_fold(up_queries, up_evals)
                                .unwrap();
                            up_layer += 1;
                        }
                        let (got_q, got_e) =
                            read_cur_layer_state(&payload, &p.layout, max_log_dom).unwrap();
                        assert_eq!(got_q.positions, up_queries.positions);
                        assert_eq!(got_e, up_evals);
                    }
                    StepKind::FriTailAndLast {
                        start_layer,
                        end_layer,
                    } => {
                        assert_eq!(usize::from(start_layer), up_layer);
                        for k in usize::from(start_layer)..usize::from(end_layer) {
                            (up_queries, up_evals) = fri_up.inner_layers[k]
                                .verify_and_fold(up_queries, up_evals)
                                .unwrap();
                            up_layer += 1;
                        }
                        fri_up.decommit_last_layer(up_queries, up_evals).unwrap();
                        let verdict = step(&p, idx, bytes, &mut payload).unwrap();
                        assert!(verdict.is_some());
                        assert_eq!(idx + 1, p.n_steps());
                        break;
                    }
                    other => panic!("unexpected step {other:?}"),
                }
            }
            assert_eq!(up_layer, p.shape.n_fri_inner_layers);
        }
    }

    /// Host test 5: A payload whose carried query/eval length is one short or one long
    /// is rejected by the last step with `VerifierError::CarriedLengthMismatch`.
    #[test]
    fn split_test_5_last_step_rejects_short_or_long_carried_lengths() {
        let stmt = WideFibonacciStatement::new(10).unwrap();
        let p = plan(&stmt).unwrap();
        let bytes = cairo_defaults_bytes();
        let last_idx = p.n_steps() - 1;

        let mut payload = vec![0u8; p.payload_len()];
        for idx in 0..last_idx {
            step(&p, idx, bytes, &mut payload).unwrap();
        }
        let valid_len = read_u16(&payload, OFF_CUR_LAYER_LEN).unwrap();
        assert!(valid_len >= 2);

        // One short: must fail with CarriedLengthMismatch.
        let mut short_payload = payload.clone();
        write_u16(&mut short_payload, OFF_CUR_LAYER_LEN, valid_len - 1).unwrap();
        assert!(matches!(
            step(&p, last_idx, bytes, &mut short_payload),
            Err(VerifierError::CarriedLengthMismatch { expected, actual })
                if expected == usize::from(valid_len) && actual == usize::from(valid_len - 1)
        ));

        // One long: must fail with CarriedLengthMismatch.
        let mut long_payload = payload.clone();
        write_u16(&mut long_payload, OFF_CUR_LAYER_LEN, valid_len + 1).unwrap();
        assert!(matches!(
            step(&p, last_idx, bytes, &mut long_payload),
            Err(VerifierError::CarriedLengthMismatch { expected, actual })
                if expected == usize::from(valid_len) && actual == usize::from(valid_len + 1)
        ));

        // Unmodified payload still succeeds and produces the Verdict.
        assert!(step(&p, last_idx, bytes, &mut payload).unwrap().is_some());
    }

    /// Host test 6: Running every step twice from the same starting payload produces
    /// byte-identical output payloads.
    #[test]
    fn split_test_6_every_step_is_byte_deterministic() {
        let stmt = WideFibonacciStatement::new(10).unwrap();
        let p = plan(&stmt).unwrap();
        let bytes = cairo_defaults_bytes();

        let mut payload_a = vec![0u8; p.payload_len()];
        for idx in 0..p.n_steps() {
            let mut payload_b = payload_a.clone();
            let res_a = step(&p, idx, bytes, &mut payload_a).unwrap();
            let res_b = step(&p, idx, bytes, &mut payload_b).unwrap();
            assert_eq!(res_a, res_b, "verdict differed at step {idx}");
            assert_eq!(payload_a, payload_b, "payload bytes differed at step {idx}");
        }

        // Step 0 requires an all-zero payload: non-zero `next_step` returns StepOutOfOrder,
        // and any other non-zero byte with `next_step == 0` returns SplitStateCorrupt.
        let mut dirty_counter = vec![0xaa; p.payload_len()];
        assert!(matches!(
            step(&p, 0, bytes, &mut dirty_counter),
            Err(VerifierError::StepOutOfOrder {
                expected: 0xaaaa,
                got: 0
            })
        ));
        let mut dirty_body = vec![0u8; p.payload_len()];
        dirty_body[p.payload_len() - 1] = 1;
        assert!(matches!(
            step(&p, 0, bytes, &mut dirty_body),
            Err(VerifierError::SplitStateCorrupt)
        ));
        let mut dirty_head = vec![0u8; p.payload_len()];
        dirty_head[0] = 1;
        assert!(matches!(
            step(&p, 0, bytes, &mut dirty_head),
            Err(VerifierError::SplitStateCorrupt)
        ));

        // After the final step succeeds, replaying any valid step index returns StepOutOfOrder.
        for idx in 0..p.n_steps() {
            assert!(matches!(
                step(&p, idx, bytes, &mut payload_a),
                Err(VerifierError::StepOutOfOrder { expected, got })
                    if expected == p.n_steps() && got == idx
            ));
        }
    }

    /// Review I finding 1 (Astra reproduction 1): XOR byte 2792 of `wide_fib_cairo_log5.bincode`
    /// with 1 (first trace-tree witness byte), start from an all-zero payload, and call indices
    /// `0, 1, 3, 4, ..., 13` (skipping step 2 `MerkleTree1`). Step 3 and every later call must
    /// fail with `StepOutOfOrder` and `Some(Verdict)` must never be returned.
    #[test]
    fn review_i_astra_repro_1_skip_merkle_tree1_rejected() {
        let mut proof = cairo_log5_bytes().to_vec();
        proof[2792] ^= 1;
        let stmt = WideFibonacciStatement::new(5).unwrap();
        assert!(verify(&proof, &stmt).is_err());

        let p = plan(&stmt).unwrap();
        assert_eq!(p.n_steps(), 14);
        assert_eq!(p.step_kind(2), Some(StepKind::MerkleTree1));

        let mut payload = vec![0u8; p.payload_len()];
        assert_eq!(step(&p, 0, &proof, &mut payload).unwrap(), None);
        assert_eq!(step(&p, 1, &proof, &mut payload).unwrap(), None);

        for idx in 3..p.n_steps() {
            let res = step(&p, idx, &proof, &mut payload);
            assert!(
                matches!(
                    res,
                    Err(VerifierError::StepOutOfOrder { expected: 2, got }) if got == idx
                ),
                "step {idx} after skipping step 2 returned {res:?}"
            );
        }
    }

    /// Review I finding 1 (Astra reproduction 2): on `wide_fib_cairo_defaults.bincode` (`log 10`),
    /// run through index 13 (`FriInnerVerify(0)`), then call indices `4, 5, 14` (trying to rewind
    /// `AnswersSetup` + `AnswersBatch(0)` to overwrite carried evaluations while keeping
    /// `fri_verified_layer = 2`). Steps 4 and 5 must return `StepOutOfOrder` without modifying
    /// the payload.
    #[test]
    fn review_i_astra_repro_2_rewind_answers_before_inner_fold_rejected() {
        let bytes = cairo_defaults_bytes();
        let stmt = WideFibonacciStatement::new(10).unwrap();
        let p = plan(&stmt).unwrap();
        assert_eq!(p.step_kind(4), Some(StepKind::AnswersSetup));
        assert_eq!(
            p.step_kind(5),
            Some(StepKind::AnswersBatch {
                start_row: 0,
                max_rows: ANSWERS_BATCH_ROWS
            })
        );
        assert_eq!(p.step_kind(13), Some(StepKind::FriInnerVerify { layer_idx: 0 }));
        assert_eq!(p.step_kind(14), Some(StepKind::FriInnerFold { layer_idx: 0 }));

        let mut payload = vec![0u8; p.payload_len()];
        for idx in 0..=13 {
            assert_eq!(step(&p, idx, bytes, &mut payload).unwrap(), None);
        }
        let snapshot_after_13 = payload.clone();
        assert_eq!(read_u8(&payload, OFF_FRI_VERIFIED_LAYER).unwrap(), 2);
        assert_eq!(read_u16(&payload, OFF_NEXT_STEP).unwrap(), 14);

        // Rewinding to 4 or 5 is refused before any payload write.
        assert!(matches!(
            step(&p, 4, bytes, &mut payload),
            Err(VerifierError::StepOutOfOrder {
                expected: 14,
                got: 4
            })
        ));
        assert_eq!(payload, snapshot_after_13);

        assert!(matches!(
            step(&p, 5, bytes, &mut payload),
            Err(VerifierError::StepOutOfOrder {
                expected: 14,
                got: 5
            })
        ));
        assert_eq!(payload, snapshot_after_13);

        // Even with tampered queried values in proof_bytes, rewinding 4 and 5 fails and cannot
        // poison step 14's carried evaluations.
        let mut tampered_proof: StarkProof<Keccak256MerkleHasher> = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .reject_trailing_bytes()
            .deserialize(bytes)
            .unwrap();
        tampered_proof.0.queried_values.0[1][0][0] += M31(1);
        let tampered_bytes = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .serialize(&tampered_proof)
            .unwrap();
        assert!(matches!(
            step(&p, 4, &tampered_bytes, &mut payload),
            Err(VerifierError::StepOutOfOrder {
                expected: 14,
                got: 4
            })
        ));
        assert!(matches!(
            step(&p, 5, &tampered_bytes, &mut payload),
            Err(VerifierError::StepOutOfOrder {
                expected: 14,
                got: 5
            })
        ));
        assert_eq!(payload, snapshot_after_13);

        // Step 14 still sees the exact authentic evaluations from step 13 and advances cleanly.
        assert_eq!(step(&p, 14, bytes, &mut payload).unwrap(), None);
    }

    /// Review I finding 1 model test: 20,000 random and adversarial index sequences over
    /// `wide_fib_cairo_log5` (valid), `wide_fib_cairo_log5_false` (fails step 1), and six
    /// mutants failing at steps 0, 2, 3, 11, 12, and 13. Asserts `Some(Verdict)` appears ONLY
    /// at the end of a complete in-order run `0..n_steps` of a proof upstream accepts, and
    /// never otherwise.
    #[test]
    fn review_i_model_test_20000_random_step_sequences() {
        let stmt = WideFibonacciStatement::new(5).unwrap();
        let p = plan(&stmt).unwrap();
        let n_steps = p.n_steps();
        let valid_bytes = cairo_log5_bytes();
        let expected_verdict = verify(valid_bytes, &stmt).unwrap();

        let base_proof: StarkProof<Keccak256MerkleHasher> = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .reject_trailing_bytes()
            .deserialize(valid_bytes)
            .unwrap();
        let encode = |pr: &StarkProof<Keccak256MerkleHasher>| {
            bincode::DefaultOptions::new()
                .with_fixint_encoding()
                .serialize(pr)
                .unwrap()
        };

        // Build six mutants failing at steps 0, 2, 3, 11, 12, 13.
        let mut p_s0 = base_proof.clone();
        p_s0.0.fri_proof.proof_of_work ^= 1;
        let m_step0 = encode(&p_s0);

        let mut m_step2 = valid_bytes.to_vec();
        m_step2[2792] ^= 1;

        let mut p_s3 = base_proof.clone();
        p_s3.0.decommitments.0[2].hash_witness[0].0[0] ^= 1;
        let m_step3 = encode(&p_s3);

        let mut p_s11 = base_proof.clone();
        p_s11.0.fri_proof.first_layer.decommitment.hash_witness[0].0[0] ^= 1;
        let m_step11 = encode(&p_s11);

        let mut p_s12 = base_proof.clone();
        p_s12.0.fri_proof.inner_layers[0]
            .decommitment
            .hash_witness
            .push(Keccak256Hash([1u8; 32]));
        let m_step12 = encode(&p_s12);

        let mut p_s13 = base_proof;
        p_s13.0.fri_proof.inner_layers[2]
            .decommitment
            .hash_witness
            .push(Keccak256Hash([1u8; 32]));
        let m_step13 = encode(&p_s13);

        let false_bytes =
            include_bytes!("../../../tests/fixtures/wide_fib_cairo_log5_false.bincode");
        let bad_last_bytes =
            include_bytes!("../../../tests/fixtures/wide_fib_cairo_log5_bad_last_layer.bincode");

        let cases: [(&str, &[u8], bool, Option<u16>); 9] = [
            ("valid_log5", valid_bytes, true, None),
            ("false_stmt_step1", false_bytes, false, Some(1)),
            ("bad_last_layer_step13", bad_last_bytes, false, Some(13)),
            ("mut_step0_pow", &m_step0, false, Some(0)),
            ("mut_step2_tree1", &m_step2, false, Some(2)),
            ("mut_step3_tree2", &m_step3, false, Some(3)),
            ("mut_step11_fri_first", &m_step11, false, Some(11)),
            ("mut_step12_fri_inner0", &m_step12, false, Some(12)),
            ("mut_step13_fri_tail", &m_step13, false, Some(13)),
        ];

        // Confirm upstream verdict and exact in-order failing step for every case.
        for &(name, bytes, upstream_ok, expected_fail_step) in &cases {
            assert_eq!(verify(bytes, &stmt).is_ok(), upstream_ok, "{name} upstream");
            let mut pl = vec![0u8; p.payload_len()];
            let mut failed_at = None;
            for idx in 0..n_steps {
                if step(&p, idx, bytes, &mut pl).is_err() {
                    failed_at = Some(idx);
                    break;
                }
            }
            assert_eq!(failed_at, expected_fail_step, "{name} in-order fail step");
        }

        let mut rng: u64 = 0xA7E4_04C1_2000_0001;
        let mut next_u64 = || -> u64 {
            let mut x = rng;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            rng = x;
            x
        };

        const N_SEQUENCES: usize = 20_000;
        let mut valid_accepts = 0usize;
        let mut payload = vec![0u8; p.payload_len()];
        let mut seq = Vec::with_capacity(usize::from(n_steps) * 2);
        let mut ok_steps = Vec::with_capacity(usize::from(n_steps));

        for trial in 0..N_SEQUENCES {
            let (name, bytes, upstream_ok, _) = cases[trial % cases.len()];
            payload.fill(0);
            seq.clear();
            ok_steps.clear();

            // Mix five adversarial sequence generators so every step position and bypass pattern
            // is heavily exercised while still running 20,000 sequences quickly.
            match trial % 25 {
                // Exact complete in-order run (plus optional trailing replay attempt).
                0 => {
                    for idx in 0..n_steps {
                        seq.push(idx);
                    }
                    if (next_u64() & 1) == 1 {
                        seq.push(n_steps - 1);
                        seq.push(0);
                    }
                }
                // Prefix-in-order, skip one step `skip_at`, continue to the end (Astra repro 1 family).
                1 | 2 => {
                    let skip_at = (next_u64() as u16) % n_steps;
                    for idx in 0..n_steps {
                        if idx != skip_at {
                            seq.push(idx);
                        }
                    }
                }
                // Prefix-in-order up to `k`, rewind to an earlier step, then jump forward (Astra repro 2 family).
                3 | 4 => {
                    let k = 1 + ((next_u64() as u16) % (n_steps - 1));
                    for idx in 0..=k {
                        seq.push(idx);
                    }
                    let back = (next_u64() as u16) % k;
                    seq.push(back);
                    if back + 1 < n_steps {
                        seq.push(back + 1);
                    }
                    for idx in (k + 1)..n_steps {
                        seq.push(idx);
                    }
                }
                // Prefix-in-order of random length, then jump straight to the final step or duplicate a step.
                5 => {
                    let k = (next_u64() as u16) % (n_steps - 1);
                    for idx in 0..k {
                        seq.push(idx);
                    }
                    seq.push(n_steps - 1);
                }
                // Purely uniform random sequence of 1..=20 indices in `0..=n_steps`.
                _ => {
                    let len = 1 + ((next_u64() as usize) % 20);
                    for _ in 0..len {
                        seq.push((next_u64() as u16) % (n_steps + 1));
                    }
                }
            }

            let mut verdicts_seen = 0usize;
            for &idx in &seq {
                match step(&p, idx, bytes, &mut payload) {
                    Ok(None) => {
                        ok_steps.push(idx);
                    }
                    Ok(Some(v)) => {
                        ok_steps.push(idx);
                        verdicts_seen += 1;
                        assert!(
                            upstream_ok,
                            "trial {trial} ({name}): invalid proof returned Some(Verdict) on seq={seq:?}"
                        );
                        assert_eq!(
                            v, expected_verdict,
                            "trial {trial}: verdict mismatch"
                        );
                        let expected_order: Vec<u16> = (0..n_steps).collect();
                        assert_eq!(
                            ok_steps, expected_order,
                            "trial {trial} ({name}): Some(Verdict) without exact in-order 0..n_steps (seq={seq:?})"
                        );
                        valid_accepts += 1;
                    }
                    Err(_) => {
                        // Adversarially keep going with the same payload buffer even after an error.
                    }
                }
            }
            assert!(
                verdicts_seen <= 1,
                "trial {trial} ({name}): multiple verdicts returned"
            );
            if upstream_ok && seq.len() >= usize::from(n_steps) && seq[..usize::from(n_steps)].iter().copied().eq(0..n_steps) {
                assert_eq!(verdicts_seen, 1, "trial {trial}: complete in-order valid run must accept");
            }
        }
        assert!(valid_accepts >= 100, "model test must exercise complete valid runs too");
    }

    /// Review I finding 2: Astra's two corrupt-payload panic reproducers now return
    /// `VerifierError::SplitStateCorrupt` instead of panicking.
    #[test]
    fn review_i_corrupt_payload_duplicate_positions_and_zero_oods_point() {
        let bytes = cairo_log5_bytes();
        let stmt = WideFibonacciStatement::new(5).unwrap();
        let p = plan(&stmt).unwrap();
        let layout = p.layout();
        let domain_size = 1u32 << p.shape.pcs_config.trace_lifting_log_size;

        // Case 1a: run step 0 on valid log5, replace trace_query_positions[1] with [0],
        // call step 2 (`MerkleTree1`). Previously panicked inside upstream MerkleVerifierLifted.
        let mut pl1 = vec![0u8; p.payload_len()];
        step(&p, 0, bytes, &mut pl1).unwrap();
        step(&p, 1, bytes, &mut pl1).unwrap();
        let first_pos = read_u32(&pl1, layout.off_trace_positions).unwrap();
        write_u32(&mut pl1, layout.off_trace_positions + 4, first_pos).unwrap();
        assert!(matches!(
            step(&p, 2, bytes, &mut pl1),
            Err(VerifierError::SplitStateCorrupt)
        ));

        // Case 1b: out-of-domain trace position (>= 2^trace_lifting_log_size) returns SplitStateCorrupt.
        let mut pl1b = vec![0u8; p.payload_len()];
        step(&p, 0, bytes, &mut pl1b).unwrap();
        step(&p, 1, bytes, &mut pl1b).unwrap();
        let q = usize::from(read_u16(&pl1b, OFF_Q).unwrap());
        write_u32(&mut pl1b, layout.off_trace_positions + (q - 1) * 4, domain_size).unwrap();
        assert!(matches!(
            step(&p, 2, bytes, &mut pl1b),
            Err(VerifierError::SplitStateCorrupt)
        ));

        // Case 1c: duplicate position in `cur_layer_positions` before FRI first layer returns SplitStateCorrupt.
        let mut pl1c = vec![0u8; p.payload_len()];
        for idx in 0..11 {
            step(&p, idx, bytes, &mut pl1c).unwrap();
        }
        let layer_first = read_u32(&pl1c, layout.off_layer_positions).unwrap();
        write_u32(&mut pl1c, layout.off_layer_positions + 4, layer_first).unwrap();
        assert!(matches!(
            step(&p, 11, bytes, &mut pl1c),
            Err(VerifierError::SplitStateCorrupt)
        ));

        // Case 2: run through `AnswersSetup` (step 4), zero bytes 72..104 (`oods_point`),
        // call step 5 (`AnswersBatch`). Previously panicked in `CM31::batch_inverse`.
        let mut pl2 = vec![0u8; p.payload_len()];
        for idx in 0..=4 {
            step(&p, idx, bytes, &mut pl2).unwrap();
        }
        pl2[OFF_OODS_POINT..OFF_OODS_POINT + 32].fill(0);
        assert!(matches!(
            step(&p, 5, bytes, &mut pl2),
            Err(VerifierError::SplitStateCorrupt)
        ));
    }

    /// Review I finding 3(a): directly exercises upstream `decommit_last_layer` through both
    /// a tampered carried evaluation in `payload` at the last layer and an altered `last_layer_poly`
    /// through the public `step()` API. Both must return `FriVerificationError::LastLayerEvaluationsInvalid`.
    #[test]
    fn review_i_final_fri_comparison_rejects_tampered_eval_and_last_poly() {
        let bytes = cairo_log5_bytes();
        let stmt = WideFibonacciStatement::new(5).unwrap();
        let p = plan(&stmt).unwrap();
        let last_idx = p.n_steps() - 1;
        let (start_layer, end_layer) = match p.step_kind(last_idx).unwrap() {
            StepKind::FriTailAndLast {
                start_layer,
                end_layer,
            } => (usize::from(start_layer), usize::from(end_layer)),
            other => panic!("unexpected final step {other:?}"),
        };

        // Run valid proof up to the last step.
        let mut payload_before_last = vec![0u8; p.payload_len()];
        for idx in 0..last_idx {
            step(&p, idx, bytes, &mut payload_before_last).unwrap();
        }

        // Route A: advance remaining tail inner layers so `payload` holds the exact last-layer
        // evaluations, tamper one carried evaluation in `payload`, and call `exec_fri_tail_and_last`
        // with `start_layer == end_layer` (directly entering `decommit_last_layer`).
        let mut pl_eval = payload_before_last.clone();
        exec_fri_inner_combined::<Keccak256MerkleChannel>(
            &p.shape,
            &p.layout,
            bytes,
            &mut pl_eval,
            start_layer,
            end_layer,
        )
        .unwrap();
        let ev0 = read_qm31(&pl_eval, p.layout.off_layer_evals).unwrap();
        write_qm31(&mut pl_eval, p.layout.off_layer_evals, ev0 + SecureField::one()).unwrap();
        let err_eval = exec_fri_tail_and_last::<Keccak256MerkleChannel>(
            &p.shape,
            &p.layout,
            bytes,
            &mut pl_eval,
            end_layer,
            end_layer,
        );
        assert!(
            matches!(
                err_eval,
                Err(VerifierError::Verify(VerificationError::Fri(
                    FriVerificationError::LastLayerEvaluationsInvalid
                )))
            ),
            "tampered carried eval must trigger LastLayerEvaluationsInvalid, got {err_eval:?}"
        );

        // Route B: via public `step(&p, last_idx, ...)`, alter `last_layer_poly` coeff 0 in proof
        // bytes (mixed AFTER all inner-layer alphas, so trailing inner layers still pass Merkle + fold)
        // and require `LastLayerEvaluationsInvalid`.
        let mut proof: StarkProof<Keccak256MerkleHasher> = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .reject_trailing_bytes()
            .deserialize(bytes)
            .unwrap();
        proof.0.fri_proof.last_layer_poly[0] += SecureField::one();
        let mutated_bytes = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .serialize(&proof)
            .unwrap();
        let mut pl_poly = payload_before_last;
        let err_poly = step(&p, last_idx, &mutated_bytes, &mut pl_poly);
        assert!(
            matches!(
                err_poly,
                Err(VerifierError::Verify(VerificationError::Fri(
                    FriVerificationError::LastLayerEvaluationsInvalid
                )))
            ),
            "tampered last_layer_poly on final step must trigger LastLayerEvaluationsInvalid, got {err_poly:?}"
        );
    }

    #[test]
    fn split_and_verify_reject_false_statement_fixture_at_oods() {
        let bytes = include_bytes!("../../../tests/fixtures/wide_fib_cairo_log5_false.bincode");
        let stmt = WideFibonacciStatement::new(5).unwrap();
        assert!(matches!(
            verify(bytes, &stmt),
            Err(VerifierError::Verify(VerificationError::OodsNotMatching))
        ));
        assert!(matches!(
            verify_syscall(bytes, &stmt),
            Err(VerifierError::Verify(VerificationError::OodsNotMatching))
        ));

        let p = plan(&stmt).unwrap();
        assert_eq!(p.step_kind(0), Some(StepKind::WalkAndTranscript));
        assert_eq!(p.step_kind(1), Some(StepKind::OodsCheck));

        let mut payload = vec![0u8; p.payload_len()];
        assert_eq!(step(&p, 0, bytes, &mut payload).unwrap(), None);
        assert!(matches!(
            step(&p, 1, bytes, &mut payload),
            Err(VerifierError::Verify(VerificationError::OodsNotMatching))
        ));

        let mut payload_sys = vec![0u8; p.payload_len()];
        assert_eq!(step_syscall(&p, 0, bytes, &mut payload_sys).unwrap(), None);
        assert!(matches!(
            step_syscall(&p, 1, bytes, &mut payload_sys),
            Err(VerifierError::Verify(VerificationError::OodsNotMatching))
        ));
    }

    #[test]
    fn split_and_verify_reject_bad_last_layer_fixture_at_final_step() {
        let bytes =
            include_bytes!("../../../tests/fixtures/wide_fib_cairo_log5_bad_last_layer.bincode");
        let stmt = WideFibonacciStatement::new(5).unwrap();
        assert!(matches!(
            verify(bytes, &stmt),
            Err(VerifierError::Verify(VerificationError::Fri(
                FriVerificationError::LastLayerEvaluationsInvalid
            )))
        ));
        assert!(matches!(
            verify_syscall(bytes, &stmt),
            Err(VerifierError::Verify(VerificationError::Fri(
                FriVerificationError::LastLayerEvaluationsInvalid
            )))
        ));

        let p = plan(&stmt).unwrap();
        let last_idx = p.n_steps() - 1;
        let mut pl_soft = vec![0u8; p.payload_len()];
        let mut pl_sys = vec![0u8; p.payload_len()];
        for idx in 0..last_idx {
            assert_eq!(step(&p, idx, bytes, &mut pl_soft).unwrap(), None);
            assert_eq!(step_syscall(&p, idx, bytes, &mut pl_sys).unwrap(), None);
        }
        assert!(matches!(
            step(&p, last_idx, bytes, &mut pl_soft),
            Err(VerifierError::Verify(VerificationError::Fri(
                FriVerificationError::LastLayerEvaluationsInvalid
            )))
        ));
        assert!(matches!(
            step_syscall(&p, last_idx, bytes, &mut pl_sys),
            Err(VerifierError::Verify(VerificationError::Fri(
                FriVerificationError::LastLayerEvaluationsInvalid
            )))
        ));
    }
}

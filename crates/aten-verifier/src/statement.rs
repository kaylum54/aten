//! Statement abstraction and `WideFibonacciStatement` (D2, D5).
//!
//! A `Statement` binds an AIR, its concrete parameters, its canonical 32-byte
//! identifier, its upstream S-two `Component`, and the exact `ProofShape`
//! implied by a given `SecurityConfig`. Adding a second AIR requires only
//! implementing `Statement` without modifying the core verifier.

use alloc::vec;
use alloc::vec::Vec;

use num_traits::Zero;
use stwo::core::air::Component;
use stwo::core::circle::CirclePoint;
use stwo::core::fields::FieldExpOps;
use stwo::core::fields::qm31::{SECURE_EXTENSION_DEGREE, SecureField};
use stwo::core::pcs::{PcsConfig, TreeVec};
use stwo_constraint_framework::{EvalAtRow, FrameworkComponent, FrameworkEval, TraceLocationAllocator};

use crate::VerifierError;
use crate::config::{SECURITY_CAIRO_DEFAULT, SecurityConfig};
#[cfg(any(test, feature = "test-params"))]
use crate::config::SECURITY_TEST_SMALL;
use crate::syscall_keccak::keccak256v;

pub const STATEMENT_ID_DOMAIN_TAG: &[u8] = b"aten:statement:v1";
pub const WIDE_FIB_AIR_NAME: &[u8] = b"wide_fibonacci";
pub const FIB_SEQUENCE_LENGTH: usize = 100;
pub const WIDE_FIB_MIN_LOG_N_ROWS: u32 = 4;
/// Largest `log_n_rows` accepted by `WideFibonacciStatement::new` (DECISIONS.md D7).
/// 14 is the largest size the split path is measured for; the one-transaction path
/// takes every proof measured so far up to 13 and only some at 14 (decoded size depends
/// on query positions relative to `MAX_DECODE_ALLOC_BYTES`).
pub const WIDE_FIB_MAX_LOG_N_ROWS: u32 = 14;

/// Exact structural shape of a `StarkProof` fixed by a statement and security configuration.
///
/// Fields are private to prevent callers from constructing a shape with a
/// weakened configuration; obtain one via `ProofShape::for_default` (or
/// `ProofShape::for_test_small` under `test-params`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProofShape {
    pub(crate) pcs_config: PcsConfig,
    /// Expected number of commitment trees (preprocessed + trace + composition).
    pub(crate) n_trees: usize,
    /// Expected mask sample counts: `sampled_values_lens[tree][col]`.
    pub(crate) sampled_values_lens: Vec<Vec<usize>>,
    /// Expected column counts in `queried_values[tree]`.
    pub(crate) queried_column_counts: Vec<usize>,
    /// True when tree 0 (preprocessed) has height 0 and 0 columns (so both
    /// `queried_values[0]` and `decommitments[0].hash_witness` must be empty).
    pub(crate) preprocessed_empty: bool,
    /// Expected number of FRI inner layers.
    pub(crate) n_fri_inner_layers: usize,
    /// Expected `log_size` of `fri_proof.last_layer_poly`.
    pub(crate) last_layer_log_size: u32,
    /// Expected number of coefficients in `fri_proof.last_layer_poly`.
    pub(crate) last_layer_len: usize,
    /// Maximum proof byte length allowed for this statement and configuration.
    pub(crate) max_proof_bytes: usize,
}

impl ProofShape {
    /// Compute the exact proof shape for `statement` under `SECURITY_CAIRO_DEFAULT`.
    #[cfg(any(test, feature = "test-params"))]
    pub fn for_default<S: Statement>(statement: &S) -> Result<Self, VerifierError> {
        Self::for_statement(statement, &SECURITY_CAIRO_DEFAULT)
    }

    /// Compute the exact proof shape for `statement` under `SECURITY_TEST_SMALL`.
    #[cfg(any(test, feature = "test-params"))]
    pub fn for_test_small<S: Statement>(statement: &S) -> Result<Self, VerifierError> {
        Self::for_statement(statement, &SECURITY_TEST_SMALL)
    }

    pub const fn pcs_config(&self) -> PcsConfig {
        self.pcs_config
    }

    #[cfg(any(test, feature = "test-params"))]
    pub const fn n_trees(&self) -> usize {
        self.n_trees
    }

    #[cfg(any(test, feature = "test-params"))]
    pub const fn n_fri_inner_layers(&self) -> usize {
        self.n_fri_inner_layers
    }

    #[cfg(any(test, feature = "test-params"))]
    pub const fn max_proof_bytes(&self) -> usize {
        self.max_proof_bytes
    }

    /// Compute the exact proof shape for `statement` under `security`.
    pub(crate) fn for_statement<S: Statement>(
        statement: &S,
        security: &SecurityConfig,
    ) -> Result<Self, VerifierError> {
        let (trace_lifting_log_size, preprocessed_lifting_log_size) =
            statement.lifting_log_sizes(security.log_blowup_factor());
        let pcs_config = security.pcs_config(trace_lifting_log_size, preprocessed_lifting_log_size);
        let fri = pcs_config.fri_params;

        let max_log_degree_bound = trace_lifting_log_size
            .checked_sub(fri.log_blowup_factor)
            .ok_or(VerifierError::InvalidStatement)?;
        let initial_line_log_degree = max_log_degree_bound
            .checked_sub(fri.fold_step)
            .ok_or(VerifierError::InvalidStatement)?;
        let remaining_line_log_degree = initial_line_log_degree
            .checked_sub(fri.log_last_layer_degree_bound)
            .ok_or(VerifierError::InvalidStatement)?;
        let n_fri_inner_layers = remaining_line_log_degree.div_ceil(fri.fold_step) as usize;

        let sampled_values_lens = statement.sampled_values_lens();
        let n_trees = sampled_values_lens.len();
        let queried_column_counts: Vec<usize> =
            sampled_values_lens.iter().map(Vec::len).collect();
        let preprocessed_empty =
            preprocessed_lifting_log_size == 0 && queried_column_counts.first().copied() == Some(0);

        let last_layer_log_size = fri.log_last_layer_degree_bound;
        let last_layer_len = 1usize
            .checked_shl(last_layer_log_size)
            .ok_or(VerifierError::InvalidStatement)?;

        let max_proof_bytes = compute_max_proof_bytes(
            &sampled_values_lens,
            pcs_config,
            n_fri_inner_layers,
            last_layer_len,
        );

        Ok(Self {
            pcs_config,
            n_trees,
            sampled_values_lens,
            queried_column_counts,
            preprocessed_empty,
            n_fri_inner_layers,
            last_layer_log_size,
            last_layer_len,
            max_proof_bytes,
        })
    }
}

/// Computes a conservative but tight upper bound on bincode-serialized `StarkProof`
/// size from the statement's column structure and `PcsConfig`.
fn compute_max_proof_bytes(
    sampled_values_lens: &[Vec<usize>],
    config: PcsConfig,
    n_fri_inner_layers: usize,
    last_layer_len: usize,
) -> usize {
    let fri = config.fri_params;
    let q = fri.n_queries;
    let total_cols: usize = sampled_values_lens.iter().map(Vec::len).sum();
    let total_samples: usize = sampled_values_lens
        .iter()
        .flat_map(|tree| tree.iter())
        .sum();
    let non_empty_trees = sampled_values_lens
        .iter()
        .filter(|tree| !tree.is_empty())
        .count();

    // Fixed fields + bincode Vec length prefixes (u64 each):
    // PcsConfig (32 B) + commitments + PoW nonces + vector headers.
    let headers_and_fixed = 4096usize + total_cols * 32 + n_fri_inner_layers * 128;

    // Sampled OODS values: 16 bytes (QM31) per sample.
    let sampled_bytes = total_samples * 16;

    // Queried M31 values across all columns: at most `q` values (4 bytes each) per column.
    let queried_bytes = total_cols * q * 4;

    // Trace/composition Merkle decommitments: at most `q * tree_height` 32-byte hashes per non-empty tree.
    let trace_height = config.trace_lifting_log_size as usize;
    let trace_decommit_bytes = non_empty_trees * q * trace_height * 32;

    // FRI first layer + inner layers:
    // Each layer `k` (k = 0..=n_fri_inner_layers) has height <= trace_height - k * fold_step
    // and at most `q * ((1 << fold_step) - 1)` witness QM31s + `q * height` 32-byte Merkle hashes.
    let fold_step = fri.fold_step as usize;
    let sibling_factor = (1usize << fold_step).saturating_sub(1);
    let mut fri_bytes = 0usize;
    for layer_idx in 0..=n_fri_inner_layers {
        let layer_height = trace_height.saturating_sub(layer_idx * fold_step);
        let witness_bytes = q * sibling_factor * 16;
        let merkle_bytes = q * (1usize << fold_step) * layer_height * 32;
        fri_bytes += 32 + witness_bytes + merkle_bytes;
    }

    // Last-layer polynomial: 16 bytes per QM31 coefficient + 12 bytes metadata.
    let last_layer_bytes = last_layer_len * 16 + 16;

    headers_and_fixed
        + sampled_bytes
        + queried_bytes
        + trace_decommit_bytes
        + fri_bytes
        + last_layer_bytes
}

mod sealed {
    use alloc::vec::Vec;
    use stwo::core::air::Component;
    use stwo::core::circle::CirclePoint;
    use stwo::core::fields::qm31::SecureField;
    use stwo::core::pcs::TreeVec;

    pub trait Sealed {
        type Component: Component;

        /// Construct the upstream S-two component for this statement.
        fn component(&self) -> Self::Component;

        /// Return `(trace_lifting_log_size, preprocessed_lifting_log_size)` for `log_blowup_factor`.
        fn lifting_log_sizes(&self, log_blowup_factor: u32) -> (u32, u32);

        /// Column log degree bounds for trees committed before `verify` (preprocessed + trace trees).
        fn trace_log_degree_bounds(&self) -> TreeVec<Vec<u32>>;

        /// Expected mask sample count per column for every tree (including composition tree).
        fn sampled_values_lens(&self) -> Vec<Vec<usize>>;

        /// Exact out-of-domain sample points per tree and column for `oods_point` and
        /// `max_log_degree_bound`, matching upstream `Components::mask_points(..., false)`
        /// plus the composition tree's `2 * SECURE_EXTENSION_DEGREE` columns at `[oods_point]`.
        fn sample_points(
            &self,
            oods_point: CirclePoint<SecureField>,
            max_log_degree_bound: u32,
        ) -> TreeVec<Vec<Vec<CirclePoint<SecureField>>>>;
    }
}

pub(crate) use sealed::Sealed as StatementInternal;

/// Sealed trait for AIR statements registered inside `aten-verifier` (D2, D5).
///
/// External crates cannot implement `Statement`, preventing a caller from
/// substituting weaker constraints while returning another statement's `id()`.
///
/// ```compile_fail
/// use aten_verifier::Statement;
///
/// struct ForgedStatement;
/// impl Statement for ForgedStatement {
///     fn id(&self) -> [u8; 32] {
///         [0u8; 32]
///     }
/// }
/// ```
pub trait Statement: sealed::Sealed {
    /// Canonical 32-byte statement identifier derived inside `aten-verifier`
    /// (Keccak-256 over domain tag, AIR name, and concrete parameters).
    fn id(&self) -> [u8; 32];
}

/// WideFibonacci AIR evaluator matching upstream `crates/examples/src/wide_fibonacci/mod.rs`.
/// Unreachable from outside `aten-verifier` because `mod statement` is private.
#[derive(Clone)]
pub struct WideFibonacciEval<const N: usize> {
    log_n_rows: u32,
}

impl<const N: usize> FrameworkEval for WideFibonacciEval<N> {
    fn log_size(&self) -> u32 {
        self.log_n_rows
    }

    fn max_constraint_log_degree_bound(&self) -> u32 {
        self.log_n_rows + 1
    }

    fn evaluate<E: EvalAtRow>(&self, mut eval: E) -> E {
        let mut a = eval.next_trace_mask();
        let mut b = eval.next_trace_mask();
        for _ in 2..N {
            let c = eval.next_trace_mask();
            eval.add_constraint(c.clone() - (a.square() + b.square()));
            a = b;
            b = c;
        }
        eval
    }
}

pub type WideFibonacciComponent<const N: usize> = FrameworkComponent<WideFibonacciEval<N>>;

/// Fixed WideFibonacci<100> statement parameterized by `log_n_rows`.
///
/// ```compile_fail
/// use aten_verifier::WideFibonacciStatement;
/// let _forged = WideFibonacciStatement { log_n_rows: 10 };
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WideFibonacciStatement {
    log_n_rows: u32,
}

impl WideFibonacciStatement {
    /// Construct a validated WideFibonacci statement (`WIDE_FIB_MIN_LOG_N_ROWS <= log_n_rows <= WIDE_FIB_MAX_LOG_N_ROWS`).
    pub fn new(log_n_rows: u32) -> Result<Self, VerifierError> {
        if !(WIDE_FIB_MIN_LOG_N_ROWS..=WIDE_FIB_MAX_LOG_N_ROWS).contains(&log_n_rows) {
            return Err(VerifierError::InvalidStatement);
        }
        Ok(Self { log_n_rows })
    }

    pub const fn log_n_rows(&self) -> u32 {
        self.log_n_rows
    }

    pub const fn sequence_length(&self) -> usize {
        FIB_SEQUENCE_LENGTH
    }

    pub const fn n_rows(&self) -> u64 {
        1u64 << self.log_n_rows
    }

    /// Production `PcsConfig` (`SECURITY_CAIRO_DEFAULT`) for this statement (for prover fixture generation).
    pub fn pcs_config_default(&self) -> PcsConfig {
        let (trace_lift, pp_lift) =
            self.lifting_log_sizes(SECURITY_CAIRO_DEFAULT.log_blowup_factor());
        SECURITY_CAIRO_DEFAULT.pcs_config(trace_lift, pp_lift)
    }

    /// Test-only small `PcsConfig` (`SECURITY_TEST_SMALL`) for this statement.
    #[cfg(any(test, feature = "test-params"))]
    pub fn pcs_config_test_small(&self) -> PcsConfig {
        let (trace_lift, pp_lift) =
            self.lifting_log_sizes(SECURITY_TEST_SMALL.log_blowup_factor());
        SECURITY_TEST_SMALL.pcs_config(trace_lift, pp_lift)
    }

    /// Profiling-only read-only accessor returning the statement's upstream `Component`.
    #[cfg(any(test, feature = "test-params"))]
    pub fn profile_component(&self) -> impl Component {
        <Self as StatementInternal>::component(self)
    }

    /// Profiling-only read-only accessor returning the statement's trace log degree bounds.
    #[cfg(any(test, feature = "test-params"))]
    pub fn profile_trace_log_degree_bounds(&self) -> TreeVec<Vec<u32>> {
        <Self as StatementInternal>::trace_log_degree_bounds(self)
    }
}

impl Statement for WideFibonacciStatement {
    fn id(&self) -> [u8; 32] {
        keccak256v(&[
            STATEMENT_ID_DOMAIN_TAG,
            b"\0",
            WIDE_FIB_AIR_NAME,
            b"\0",
            &(FIB_SEQUENCE_LENGTH as u64).to_be_bytes(),
            &self.n_rows().to_be_bytes(),
        ])
        .0
    }
}

impl sealed::Sealed for WideFibonacciStatement {
    type Component = WideFibonacciComponent<FIB_SEQUENCE_LENGTH>;

    fn component(&self) -> Self::Component {
        WideFibonacciComponent::<FIB_SEQUENCE_LENGTH>::new(
            &mut TraceLocationAllocator::default(),
            WideFibonacciEval::<FIB_SEQUENCE_LENGTH> {
                log_n_rows: self.log_n_rows,
            },
            SecureField::zero(),
        )
    }

    fn lifting_log_sizes(&self, log_blowup_factor: u32) -> (u32, u32) {
        (self.log_n_rows + log_blowup_factor, 0)
    }

    fn trace_log_degree_bounds(&self) -> TreeVec<Vec<u32>> {
        self.component().trace_log_degree_bounds()
    }

    fn sampled_values_lens(&self) -> Vec<Vec<usize>> {
        vec![
            // Tree 0: preprocessed (empty).
            vec![],
            // Tree 1: main trace (100 columns, 1 mask point each at OODS).
            vec![1usize; FIB_SEQUENCE_LENGTH],
            // Tree 2: split composition polynomial (8 columns, 1 mask point each at OODS).
            vec![1usize; 2 * SECURE_EXTENSION_DEGREE],
        ]
    }

    fn sample_points(
        &self,
        oods_point: CirclePoint<SecureField>,
        _max_log_degree_bound: u32,
    ) -> TreeVec<Vec<Vec<CirclePoint<SecureField>>>> {
        TreeVec(vec![
            // Tree 0: preprocessed (empty).
            vec![],
            // Tree 1: main trace (100 columns, each sampled once at `oods_point`, offset 0).
            vec![vec![oods_point]; FIB_SEQUENCE_LENGTH],
            // Tree 2: split composition polynomial (8 columns, each sampled once at `oods_point`).
            vec![vec![oods_point]; 2 * SECURE_EXTENSION_DEGREE],
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statement_bounds_enforced() {
        assert!(matches!(
            WideFibonacciStatement::new(0),
            Err(VerifierError::InvalidStatement)
        ));
        assert!(matches!(
            WideFibonacciStatement::new(3),
            Err(VerifierError::InvalidStatement)
        ));
        assert!(WideFibonacciStatement::new(4).is_ok());
        assert!(WideFibonacciStatement::new(10).is_ok());
        assert!(WideFibonacciStatement::new(14).is_ok());
        assert!(matches!(
            WideFibonacciStatement::new(15),
            Err(VerifierError::InvalidStatement)
        ));
        assert!(matches!(
            WideFibonacciStatement::new(20),
            Err(VerifierError::InvalidStatement)
        ));
        assert!(matches!(
            WideFibonacciStatement::new(31),
            Err(VerifierError::InvalidStatement)
        ));
        assert!(matches!(
            WideFibonacciStatement::new(u32::MAX),
            Err(VerifierError::InvalidStatement)
        ));
    }

    #[test]
    fn statement_id_distinguishes_row_counts() {
        let s4 = WideFibonacciStatement::new(4).unwrap();
        let s5 = WideFibonacciStatement::new(5).unwrap();
        let s10 = WideFibonacciStatement::new(10).unwrap();
        assert_ne!(s4.id(), s5.id());
        assert_ne!(s5.id(), s10.id());
        assert_eq!(s10.id(), WideFibonacciStatement::new(10).unwrap().id());
    }

    #[test]
    fn proof_shape_matches_measured_fixtures() {
        let s4 = WideFibonacciStatement::new(4).unwrap();
        let shape_small = ProofShape::for_statement(&s4, &SECURITY_TEST_SMALL).unwrap();
        assert_eq!(shape_small.n_trees, 3);
        assert_eq!(shape_small.queried_column_counts, vec![0, 100, 8]);
        assert!(shape_small.preprocessed_empty);
        assert_eq!(shape_small.n_fri_inner_layers, 3);
        assert_eq!(shape_small.last_layer_log_size, 0);
        assert_eq!(shape_small.last_layer_len, 1);
        assert!(shape_small.max_proof_bytes > 6_412);

        let s10 = WideFibonacciStatement::new(10).unwrap();
        let shape_cairo = ProofShape::for_statement(&s10, &SECURITY_CAIRO_DEFAULT).unwrap();
        assert_eq!(shape_cairo.n_trees, 3);
        assert_eq!(shape_cairo.queried_column_counts, vec![0, 100, 8]);
        assert!(shape_cairo.preprocessed_empty);
        assert_eq!(shape_cairo.n_fri_inner_layers, 9);
        assert_eq!(shape_cairo.last_layer_log_size, 0);
        assert_eq!(shape_cairo.last_layer_len, 1);
        assert!(shape_cairo.max_proof_bytes > 70_076);
    }
}

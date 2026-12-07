extern crate alloc;

mod config;
mod decode;
pub mod split;
mod statement;
#[cfg(any(test, feature = "test-params"))]
pub mod syscall_keccak;
#[cfg(not(any(test, feature = "test-params")))]
mod syscall_keccak;
mod transcript;

/// True when the test-only `test-params` feature is enabled.
/// Production program crates assert `!TEST_PARAMS_ENABLED` at compile time
/// to prevent Cargo workspace feature unification from exposing weak test presets.
pub const TEST_PARAMS_ENABLED: bool = cfg!(feature = "test-params");

pub use config::{
    MIN_PRODUCTION_SECURITY_BITS, SECURITY_CAIRO_DEFAULT, SecurityConfig, config_id,
};
pub use statement::{
    FIB_SEQUENCE_LENGTH, Statement, WIDE_FIB_MAX_LOG_N_ROWS, WIDE_FIB_MIN_LOG_N_ROWS,
    WideFibonacciStatement,
};
pub use transcript::bind_transcript;

#[cfg(any(test, feature = "test-params"))]
pub use config::SECURITY_TEST_SMALL;
#[cfg(any(test, feature = "test-params"))]
pub use decode::{
    KECCAK_HASH_BYTES, MAX_DECODE_ALLOC_BYTES, ProofRegionOffsets, decode_checked,
    validate_proof_bytes_zero_alloc,
};
#[cfg(any(test, feature = "test-params"))]
pub use statement::ProofShape;

use crate::decode::decode_checked as decode_checked_internal;
use crate::statement::{ProofShape as ProofShapeInternal, StatementInternal};

use stwo::core::channel::{Channel, MerkleChannel};
use stwo::core::circle::CirclePoint;
use stwo::core::fields::qm31::SecureField;
use stwo::core::fri::FriVerificationError;
use stwo::core::pcs::{CommitmentSchemeVerifier, PcsConfig};
use stwo::core::proof::StarkProof;
use stwo::core::proof_of_work::OODS_POW_BITS;
use stwo::core::queries::{Queries, draw_queries};
use stwo::core::vcs_lifted::keccak256_merkle::Keccak256MerkleChannel;
use stwo::core::verifier::{VerificationError, verify as stwo_verify};
use thiserror::Error;

use crate::syscall_keccak::{SolanaKeccak256MerkleChannel, keccak256v};

/// Keccak-256 of the proof bytes: the hash a [`Verdict`] carries, computed by the `sol_keccak256`
/// syscall on chain. The program seals an uploaded proof with this same function, so the sealed
/// hash and the verdict's hash cannot come from two implementations.
pub fn proof_hash(bytes: &[u8]) -> [u8; 32] {
    keccak256v(&[bytes]).0
}

/// Proof verification verdict bound to the exact proof bytes, statement, and configuration (D2, D5).
///
/// Fields are private and there is no public constructor; the only way to obtain
/// a `Verdict` is through `verify*` after full upstream S-two verification succeeds.
///
/// ```compile_fail
/// use aten_verifier::Verdict;
/// let _forged = Verdict {
///     proof_hash: [0u8; 32],
///     statement_id: [0u8; 32],
///     config_id: [0u8; 32],
/// };
/// ```
///
/// ```compile_fail
/// use aten_verifier::SecurityConfig;
/// // No public constructor exists; pow_bits = 0 cannot be constructed.
/// let _weak = SecurityConfig {
///     pow_bits: 0,
///     log_blowup_factor: 1,
///     log_last_layer_degree_bound: 0,
///     n_queries: 70,
///     fold_step: 1,
/// };
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verdict {
    proof_hash: [u8; 32],
    statement_id: [u8; 32],
    config_id: [u8; 32],
}

impl Verdict {
    pub(crate) const fn new(
        proof_hash: [u8; 32],
        statement_id: [u8; 32],
        config_id: [u8; 32],
    ) -> Self {
        Self {
            proof_hash,
            statement_id,
            config_id,
        }
    }

    pub const fn proof_hash(&self) -> &[u8; 32] {
        &self.proof_hash
    }

    pub const fn statement_id(&self) -> &[u8; 32] {
        &self.statement_id
    }

    pub const fn config_id(&self) -> &[u8; 32] {
        &self.config_id
    }
}

#[derive(Debug, Error)]
pub enum VerifierError {
    #[error("invalid statement parameters")]
    InvalidStatement,
    #[error("proof length {len} exceeds maximum allowed {max} bytes")]
    ProofTooLarge { len: usize, max: usize },
    #[error("failed to decode proof bytes: {0}")]
    Decode(#[from] bincode::Error),
    #[error("proof config does not match pinned configuration")]
    ConfigMismatch,
    #[error("unexpected commitment root count: expected {expected}, got {actual}")]
    CommitmentCountMismatch { expected: usize, actual: usize },
    #[error("sampled values shape does not match statement")]
    SampledValuesShapeMismatch,
    #[error("decommitments shape does not match statement")]
    DecommitmentShapeMismatch,
    #[error("queried values shape does not match statement")]
    QueriedValuesShapeMismatch,
    #[error("empty preprocessed tree must have empty queried values and witness")]
    PreprocessedNotEmpty,
    #[error("unexpected FRI inner layer count: expected {expected}, got {actual}")]
    FriInnerLayerCountMismatch { expected: usize, actual: usize },
    #[error("FRI last-layer polynomial length or log_size does not match configuration")]
    LastLayerPolyShapeMismatch,
    #[error("query-dependent vector length exceeds bound for n_queries")]
    QueryDependentLengthExceeded,
    #[error("non-canonical M31 field element (>= 2^31 - 1)")]
    NonCanonicalFieldElement,
    #[error("queried values count {actual} does not match sampled query count {expected}")]
    QueriedValuesCountMismatch { expected: usize, actual: usize },
    #[error("decoded proof allocation {alloc_bytes} exceeds budget {max} bytes")]
    AllocBudgetExceeded { alloc_bytes: usize, max: usize },
    #[error("split step index {index} out of range for plan of {n_steps} steps")]
    InvalidStepIndex { index: u16, n_steps: u16 },
    #[error("split payload length {actual} does not match plan length {expected}")]
    InvalidPayloadLength { expected: usize, actual: usize },
    #[error("carried FRI query/evaluation length {actual} does not match expected {expected}")]
    CarriedLengthMismatch { expected: usize, actual: usize },
    #[error("corrupt or out-of-order split verification payload")]
    SplitStateCorrupt,
    #[error("split step {got} called out of order; expected step {expected}")]
    StepOutOfOrder { expected: u16, got: u16 },
    #[error("stwo verification failed: {0}")]
    Verify(#[from] VerificationError),
}

impl VerifierError {
    /// Stable non-zero custom error code per error variant for on-chain Solana programs.
    pub const fn error_code(&self) -> u32 {
        match self {
            VerifierError::Decode(_) => 1,
            VerifierError::ConfigMismatch => 2,
            VerifierError::CommitmentCountMismatch { .. } => 3,
            VerifierError::Verify(_) => 4,
            VerifierError::InvalidStatement => 5,
            VerifierError::ProofTooLarge { .. } => 6,
            VerifierError::SampledValuesShapeMismatch => 7,
            VerifierError::DecommitmentShapeMismatch => 8,
            VerifierError::QueriedValuesShapeMismatch => 9,
            VerifierError::PreprocessedNotEmpty => 10,
            VerifierError::FriInnerLayerCountMismatch { .. } => 11,
            VerifierError::LastLayerPolyShapeMismatch => 12,
            VerifierError::QueryDependentLengthExceeded => 13,
            VerifierError::NonCanonicalFieldElement => 14,
            VerifierError::QueriedValuesCountMismatch { .. } => 15,
            VerifierError::AllocBudgetExceeded { .. } => 16,
            VerifierError::InvalidStepIndex { .. } => 17,
            VerifierError::InvalidPayloadLength { .. } => 18,
            VerifierError::CarriedLengthMismatch { .. } => 19,
            VerifierError::SplitStateCorrupt => 20,
            VerifierError::StepOutOfOrder { .. } => 21,
        }
    }
}

/// Derives the exact deduplicated FRI query count from the Fiat-Shamir transcript
/// and checks that every non-empty column in `proof.queried_values` has that exact
/// length before calling upstream `verify`. This prevents the upstream `assert_eq!`
/// panic at `core/vcs_lifted/verifier.rs:119` and `core/pcs/quotients.rs:124`
/// without altering or bypassing upstream `verify`.
///
/// Shared between `verify_inner` and `programs/aten-profile` (under `test-params`).
#[cfg(any(test, feature = "test-params"))]
pub fn check_exact_queried_value_counts<MC: MerkleChannel>(
    proof: &StarkProof<MC::H>,
    statement_id: [u8; 32],
    config: PcsConfig,
    shape: &ProofShapeInternal,
) -> Result<(), VerifierError>
where
    MC::C: Default,
{
    check_exact_queried_value_counts_inner::<MC>(proof, statement_id, config, shape)
}

fn check_exact_queried_value_counts_inner<MC: MerkleChannel>(
    proof: &StarkProof<MC::H>,
    statement_id: [u8; 32],
    config: PcsConfig,
    shape: &ProofShapeInternal,
) -> Result<(), VerifierError>
where
    MC::C: Default,
{
    if shape.n_trees < 2 || proof.commitments.0.len() != shape.n_trees {
        return Err(VerifierError::CommitmentCountMismatch {
            expected: shape.n_trees,
            actual: proof.commitments.0.len(),
        });
    }
    if proof.queried_values.len() != shape.n_trees {
        return Err(VerifierError::QueriedValuesShapeMismatch);
    }

    let mut channel = MC::C::default();
    bind_transcript(&mut channel, statement_id, config);

    // Preprocessed + trace commitments (all trees except the last composition tree).
    for commitment in &proof.commitments.0[..shape.n_trees - 1] {
        MC::mix_hash(&mut channel, *commitment);
    }
    let _random_coeff = channel.draw_secure_felt();

    // Composition commitment.
    MC::mix_hash(&mut channel, proof.commitments.0[shape.n_trees - 1]);

    // OODS PoW + OODS point.
    if !channel.verify_pow_nonce(OODS_POW_BITS, proof.oods_proof_of_work) {
        return Err(VerificationError::OodsProofOfWork.into());
    }
    channel.mix_u64(proof.oods_proof_of_work);
    let _oods_point = CirclePoint::<SecureField>::get_random_point(&mut channel);

    // Sampled values + FRI commitments + last-layer poly.
    channel.mix_felts(&proof.sampled_values.clone().flatten_cols());
    let _fri_random_coeff = channel.draw_secure_felt();

    MC::mix_hash(&mut channel, proof.fri_proof.first_layer.commitment);
    let _first_alpha = channel.draw_secure_felt();
    for layer in &proof.fri_proof.inner_layers {
        MC::mix_hash(&mut channel, layer.commitment);
        let _inner_alpha = channel.draw_secure_felt();
    }
    channel.mix_felts(&proof.fri_proof.last_layer_poly);

    // FRI PoW + query sampling.
    if !channel.verify_pow_nonce(config.fri_params.pow_bits, proof.fri_proof.proof_of_work) {
        return Err(VerificationError::Fri(FriVerificationError::ProofOfWork).into());
    }
    channel.mix_u64(proof.fri_proof.proof_of_work);

    let unsorted = draw_queries(
        &mut channel,
        config.trace_lifting_log_size,
        config.fri_params.n_queries,
    );
    let query_positions = Queries::new(&unsorted, config.trace_lifting_log_size).positions;
    let expected_trace_q_len = query_positions.len();

    for (tree_idx, tree_vals) in proof.queried_values.iter().enumerate() {
        if tree_idx == 0 && shape.preprocessed_empty {
            if !tree_vals.is_empty() {
                return Err(VerifierError::PreprocessedNotEmpty);
            }
            continue;
        }
        let expected_len = if tree_idx == 0 {
            stwo::core::pcs::utils::prepare_preprocessed_query_positions(
                &query_positions,
                config.trace_lifting_log_size,
                config.preprocessed_lifting_log_size,
            )
            .len()
        } else {
            expected_trace_q_len
        };
        for col_vals in tree_vals {
            if col_vals.len() != expected_len {
                return Err(VerifierError::QueriedValuesCountMismatch {
                    expected: expected_len,
                    actual: col_vals.len(),
                });
            }
        }
    }

    Ok(())
}

/// Core sound verification routine. Runs `decode_checked`, post-sampling query
/// count validation, transcript binding, and full upstream `stwo::core::verifier::verify`.
fn verify_inner<MC, S>(
    bytes: &[u8],
    statement: &S,
    security: &SecurityConfig,
) -> Result<Verdict, VerifierError>
where
    MC: MerkleChannel,
    MC::C: Default,
    MC::H: serde::de::DeserializeOwned
        + stwo::core::vcs_lifted::hasher::Hasher<
            Hash = stwo::core::vcs::keccak256_hash::Keccak256Hash,
        >,
    StarkProof<MC::H>: serde::de::DeserializeOwned,
    S: Statement,
{
    let shape = ProofShapeInternal::for_statement(statement, security)?;
    let proof: StarkProof<MC::H> = decode_checked_internal(bytes, &shape)?;
    let statement_id = statement.id();
    let config = shape.pcs_config();

    check_exact_queried_value_counts_inner::<MC>(&proof, statement_id, config, &shape)?;

    let component = <S as StatementInternal>::component(statement);
    let sizes = <S as StatementInternal>::trace_log_degree_bounds(statement);
    let mut channel = MC::C::default();
    bind_transcript(&mut channel, statement_id, config);

    let mut commitment_scheme = CommitmentSchemeVerifier::<MC>::new(config);
    for (commitment, col_sizes) in proof.commitments.0[..sizes.len()].iter().zip(sizes.0.iter()) {
        commitment_scheme.commit(*commitment, col_sizes, &mut channel);
    }

    stwo_verify(&[&component], &mut channel, &mut commitment_scheme, proof)?;

    Ok(Verdict::new(proof_hash(bytes), statement_id, config_id(config)))
}

/// Verify `bytes` against `statement` using upstream software Keccak (`Keccak256MerkleChannel`)
/// and the pinned production security configuration (`SECURITY_CAIRO_DEFAULT`, >= 96 bits).
pub fn verify<S: Statement>(bytes: &[u8], statement: &S) -> Result<Verdict, VerifierError> {
    verify_inner::<Keccak256MerkleChannel, S>(bytes, statement, &SECURITY_CAIRO_DEFAULT)
}

/// Verify `bytes` against `statement` using `SolanaKeccak256MerkleChannel` (`sol_keccak256` on SBF,
/// `sha3` on host) and the pinned production security configuration (`SECURITY_CAIRO_DEFAULT`, >= 96 bits).
pub fn verify_syscall<S: Statement>(bytes: &[u8], statement: &S) -> Result<Verdict, VerifierError> {
    verify_inner::<SolanaKeccak256MerkleChannel, S>(bytes, statement, &SECURITY_CAIRO_DEFAULT)
}

/// Test-only verification under `SECURITY_TEST_SMALL` using software Keccak.
/// Unavailable in production program builds (never enable `test-params` in `programs/aten`).
#[cfg(any(test, feature = "test-params"))]
pub fn verify_test_small<S: Statement>(
    bytes: &[u8],
    statement: &S,
) -> Result<Verdict, VerifierError> {
    verify_inner::<Keccak256MerkleChannel, S>(bytes, statement, &SECURITY_TEST_SMALL)
}

/// Test-only verification under `SECURITY_TEST_SMALL` using `SolanaKeccak256MerkleChannel`.
/// Unavailable in production program builds (never enable `test-params` in `programs/aten`).
#[cfg(any(test, feature = "test-params"))]
pub fn verify_syscall_test_small<S: Statement>(
    bytes: &[u8],
    statement: &S,
) -> Result<Verdict, VerifierError> {
    verify_inner::<SolanaKeccak256MerkleChannel, S>(bytes, statement, &SECURITY_TEST_SMALL)
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use bincode::Options;
    use stwo::core::fields::cm31::CM31;
    use stwo::core::fields::m31::{BaseField, M31, P};
    use stwo::core::fields::qm31::QM31;
    use stwo::core::vcs_lifted::keccak256_merkle::Keccak256MerkleHasher;
    use stwo::core::vcs_lifted::verifier::MerkleDecommitmentLifted;

    use super::*;

    fn small_bytes() -> &'static [u8] {
        include_bytes!("../../../tests/fixtures/wide_fib_small.bincode")
    }

    fn cairo_log5_bytes() -> &'static [u8] {
        include_bytes!("../../../tests/fixtures/wide_fib_cairo_log5.bincode")
    }

    fn cairo_defaults_bytes() -> &'static [u8] {
        include_bytes!("../../../tests/fixtures/wide_fib_cairo_defaults.bincode")
    }

    fn serialize(proof: &StarkProof<Keccak256MerkleHasher>) -> Vec<u8> {
        bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .serialize(proof)
            .unwrap()
    }

    #[test]
    fn verify_accepts_bound_fixtures_and_returns_consistent_verdict() {
        let s4 = WideFibonacciStatement::new(4).unwrap();
        let v_soft = verify_test_small(small_bytes(), &s4).unwrap();
        let v_sys = verify_syscall_test_small(small_bytes(), &s4).unwrap();
        assert_eq!(v_soft, v_sys);
        assert_eq!(*v_soft.proof_hash(), keccak256v(&[small_bytes()]).0);
        assert_eq!(*v_soft.statement_id(), s4.id());
        assert_eq!(*v_soft.config_id(), config_id(s4.pcs_config_test_small()));

        let s5 = WideFibonacciStatement::new(5).unwrap();
        let v5_soft = verify(cairo_log5_bytes(), &s5).unwrap();
        let v5_sys = verify_syscall(cairo_log5_bytes(), &s5).unwrap();
        assert_eq!(v5_soft, v5_sys);
        assert_eq!(*v5_soft.statement_id(), s5.id());
        assert_eq!(*v5_soft.config_id(), config_id(s5.pcs_config_default()));

        let s10 = WideFibonacciStatement::new(10).unwrap();
        let v10_soft = verify(cairo_defaults_bytes(), &s10).unwrap();
        let v10_sys = verify_syscall(cairo_defaults_bytes(), &s10).unwrap();
        assert_eq!(v10_soft, v10_sys);
        assert_eq!(*v10_soft.statement_id(), s10.id());
        assert_eq!(*v10_soft.config_id(), config_id(s10.pcs_config_default()));
    }

    #[test]
    fn binding_rejects_unbound_wrong_statement_and_altered_configs() {
        let s4 = WideFibonacciStatement::new(4).unwrap();
        let s5 = WideFibonacciStatement::new(5).unwrap();

        // 1. Proof made without bind_transcript is rejected by verification (same config/shape).
        let unbound = include_bytes!("../../../tests/fixtures/wide_fib_small_unbound.bincode");
        assert!(matches!(
            verify_test_small(unbound, &s4),
            Err(VerifierError::Verify(_))
        ));
        assert!(matches!(
            verify_syscall_test_small(unbound, &s4),
            Err(VerifierError::Verify(_))
        ));

        // 2. Proof made with a different statement_id is rejected by verification.
        let wrong_id = include_bytes!("../../../tests/fixtures/wide_fib_small_wrong_stmt_id.bincode");
        assert!(matches!(
            verify_test_small(wrong_id, &s4),
            Err(VerifierError::Verify(_))
        ));

        // 3. Valid proof verified under a different statement (row count) is rejected.
        assert!(verify_test_small(small_bytes(), &s5).is_err());
        assert!(verify(cairo_log5_bytes(), &WideFibonacciStatement::new(10).unwrap()).is_err());

        // 4. Proofs generated under configs differing in any one field are rejected.
        let bad_configs: [(&str, &[u8]); 5] = [
            (
                "pow_bits=0",
                include_bytes!("../../../tests/fixtures/wide_fib_small_pow0.bincode"),
            ),
            (
                "n_queries=4",
                include_bytes!("../../../tests/fixtures/wide_fib_small_nqueries4.bincode"),
            ),
            (
                "log_blowup=2",
                include_bytes!("../../../tests/fixtures/wide_fib_small_blowup2.bincode"),
            ),
            (
                "log_last_layer=1",
                include_bytes!("../../../tests/fixtures/wide_fib_small_lastlayer1.bincode"),
            ),
            (
                "fold_step=2",
                include_bytes!("../../../tests/fixtures/wide_fib_small_fold2.bincode"),
            ),
        ];
        for (label, bytes) in bad_configs {
            // Even if someone also rewrites the proof's embedded `config` header to match
            // `SECURITY_TEST_SMALL` (coordinated config mutant), transcript binding rejects it!
            assert!(
                matches!(verify_test_small(bytes, &s4), Err(VerifierError::ConfigMismatch)),
                "{label}: raw proof must fail ConfigMismatch"
            );

            let mut decoded: StarkProof<Keccak256MerkleHasher> = bincode::DefaultOptions::new()
                .with_fixint_encoding()
                .deserialize(bytes)
                .unwrap();
            decoded.0.config = s4.pcs_config_test_small();
            let patched = serialize(&decoded);
            assert!(
                verify_test_small(&patched, &s4).is_err(),
                "{label}: coordinated config rewrite must still be rejected by transcript binding/shape"
            );
        }
    }

    /// Regression tests for every upstream panic location recorded in
    /// `NOTES-0.1b.md` and `REVIEW-0.1-spike.astra.md`:
    /// - `core/fields/m31.rs:82` (`Add` overflow on non-canonical M31)
    /// - `core/fields/m31.rs:98` (`Sub` overflow on non-canonical M31)
    /// - `core/vcs_lifted/verifier.rs:119` (`assert_eq!(values.len(), query_positions.len())`)
    /// - `core/poly/line.rs:146` (`LinePoly::len` shift overflow / `debug_assert_eq!`)
    /// - `core/pcs/verifier.rs:99-101` (`zip_eq` on extra decommitment tree)
    #[test]
    fn no_upstream_panic_on_known_reproducers() {
        let s4 = WideFibonacciStatement::new(4).unwrap();
        let shape = ProofShape::for_test_small(&s4).unwrap();
        let base = decode_checked::<Keccak256MerkleHasher>(small_bytes(), &shape).unwrap();

        // 1. m31.rs:82 & m31.rs:98 (non-canonical M31 >= P in sampled_values).
        let mut p_m31_add = base.clone();
        p_m31_add.0.sampled_values.0[2][0][0] = QM31(
            CM31(M31(P + 7), M31(0)),
            CM31(M31(0), M31(0)),
        );
        assert!(matches!(
            verify_test_small(&serialize(&p_m31_add), &s4),
            Err(VerifierError::NonCanonicalFieldElement)
        ));

        let mut p_m31_sub = base.clone();
        p_m31_sub.0.sampled_values.0[1][0][0] = QM31(
            CM31(M31(u32::MAX), M31(0)),
            CM31(M31(0), M31(0)),
        );
        assert!(matches!(
            verify_test_small(&serialize(&p_m31_sub), &s4),
            Err(VerifierError::NonCanonicalFieldElement)
        ));

        // 2. vcs_lifted/verifier.rs:119 (`values.len() != query_positions.len()` while still <= n_queries).
        // Shorten every non-empty column's queried_values by 1 so it passes `decode_checked`
        // (1 <= q_len <= n_queries and uniform across columns) and would panic at line 119
        // without post-sampling exact length validation.
        let mut p_short_q = base.clone();
        for tree in &mut p_short_q.0.queried_values.0[1..] {
            for col in tree {
                assert!(col.len() >= 2, "fixture must have >= 2 distinct queries");
                col.pop();
            }
        }
        assert!(matches!(
            verify_test_small(&serialize(&p_short_q), &s4),
            Err(VerifierError::QueriedValuesCountMismatch { .. })
        ));

        // 3. core/poly/line.rs:146 (`last_layer_poly.log_size >= 64`).
        let mut p_line_panic = small_bytes().to_vec();
        let off = p_line_panic.len() - 8 - 4;
        p_line_panic[off..off + 4].copy_from_slice(&64u32.to_le_bytes());
        assert!(matches!(
            verify_test_small(&p_line_panic, &s4),
            Err(VerifierError::LastLayerPolyShapeMismatch)
        ));

        // 4. core/pcs/verifier.rs `zip_eq` (extra decommitment entry appended).
        let mut p_extra_decomm = base;
        p_extra_decomm
            .0
            .decommitments
            .0
            .push(MerkleDecommitmentLifted {
                hash_witness: vec![],
            });
        assert!(matches!(
            verify_test_small(&serialize(&p_extra_decomm), &s4),
            Err(VerifierError::DecommitmentShapeMismatch)
        ));

        // Ensure BaseField import is exercised.
        assert_eq!(BaseField::from_u32_unchecked(1).0, 1);
    }

    /// Re-review E2 finding 3: public `check_exact_queried_value_counts` must return
    /// an ordinary error rather than panicking when called on an unchecked `StarkProof`
    /// (e.g. cleared `commitments.0`, wrong `queried_values` tree count, or non-empty
    /// preprocessed tree 0).
    #[test]
    fn check_exact_queried_value_counts_returns_error_on_unchecked_structure() {
        let s4 = WideFibonacciStatement::new(4).unwrap();
        let shape = ProofShape::for_test_small(&s4).unwrap();
        let base = decode_checked::<Keccak256MerkleHasher>(small_bytes(), &shape).unwrap();

        let mut empty_comm = base.clone();
        empty_comm.0.commitments.0.clear();
        assert!(matches!(
            check_exact_queried_value_counts::<Keccak256MerkleChannel>(
                &empty_comm,
                s4.id(),
                shape.pcs_config(),
                &shape
            ),
            Err(VerifierError::CommitmentCountMismatch {
                expected: 3,
                actual: 0
            })
        ));

        let mut empty_qv = base.clone();
        empty_qv.0.queried_values.0.clear();
        assert!(matches!(
            check_exact_queried_value_counts::<Keccak256MerkleChannel>(
                &empty_qv,
                s4.id(),
                shape.pcs_config(),
                &shape
            ),
            Err(VerifierError::QueriedValuesShapeMismatch)
        ));

        let mut bad_pp = base;
        bad_pp.0.queried_values.0[0].push(vec![M31(1)]);
        assert!(matches!(
            check_exact_queried_value_counts::<Keccak256MerkleChannel>(
                &bad_pp,
                s4.id(),
                shape.pcs_config(),
                &shape
            ),
            Err(VerifierError::PreprocessedNotEmpty)
        ));
    }

    /// D5 exhaustive single-bit flip coverage on the small fixture:
    /// flipping ANY single bit of ANY byte of `wide_fib_small.bincode` must be rejected
    /// with an ordinary error (0 acceptances, 0 panics).
    #[test]
    fn exhaustive_single_bit_flips_on_small_fixture_all_rejected() {
        let s4 = WideFibonacciStatement::new(4).unwrap();
        let orig = small_bytes();
        let mut buf = orig.to_vec();
        let mut total_flips = 0usize;
        for byte_idx in 0..orig.len() {
            for bit in 0..8u8 {
                buf[byte_idx] ^= 1u8 << bit;
                let res = verify_test_small(&buf, &s4);
                assert!(
                    res.is_err(),
                    "single-bit flip at byte {byte_idx} bit {bit} was unexpectedly accepted"
                );
                buf[byte_idx] ^= 1u8 << bit;
                total_flips += 1;
            }
        }
        assert_eq!(total_flips, orig.len() * 8);
    }
}

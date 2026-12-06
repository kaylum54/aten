extern crate alloc;

pub mod config;
pub mod decode;
pub mod statement;
pub mod syscall_keccak;
pub mod transcript;

pub use config::{MIN_PRODUCTION_SECURITY_BITS, SECURITY_CAIRO_DEFAULT, SecurityConfig, config_id};
#[cfg(any(test, feature = "test-params"))]
pub use config::SECURITY_TEST_SMALL;
pub use decode::decode_checked;
pub use statement::{
    FIB_SEQUENCE_LENGTH, ProofShape, Statement, WIDE_FIB_MAX_LOG_N_ROWS, WIDE_FIB_MIN_LOG_N_ROWS,
    WideFibonacciComponent, WideFibonacciEval, WideFibonacciStatement,
};
pub use transcript::{TRANSCRIPT_DOMAIN_WORDS, bind_transcript};

use bincode::Options;
use num_traits::Zero;
use stwo::core::air::Component;
use stwo::core::channel::{Keccak256Channel, MerkleChannel};
use stwo::core::fields::qm31::SecureField;
use stwo::core::fri::FriParams;
use stwo::core::pcs::{CommitmentSchemeVerifier, PcsConfig};
use stwo::core::proof::StarkProof;
use stwo::core::vcs_lifted::keccak256_merkle::{Keccak256MerkleChannel, Keccak256MerkleHasher};
use stwo::core::verifier::{VerificationError, verify};
use stwo_constraint_framework::TraceLocationAllocator;
use thiserror::Error;

/// Fixed statement and security configuration for the WideFibonacci spike proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatementConfig {
    pub log_n_instances: u32,
    pub pcs_config: PcsConfig,
}

impl StatementConfig {
    /// Smallest size used in upstream `wide_fibonacci` tests (`log_n_instances = 4`, `FriParams::test_params()`).
    pub fn small() -> Self {
        let log_n_instances = 4;
        let fri_params = FriParams::test_params();
        Self {
            log_n_instances,
            pcs_config: PcsConfig {
                fri_params,
                trace_lifting_log_size: log_n_instances + fri_params.log_blowup_factor,
                preprocessed_lifting_log_size: 0,
            },
        }
    }

    /// Upstream Cairo prover default FRI security parameters:
    /// 70 queries, 26 PoW bits, blowup factor 2 (`log_blowup_factor = 1`), 96 bits conjectured soundness.
    /// Uses `log_n_instances = 10` (extended domain 2048) so 70 queries sample distinct positions.
    pub fn cairo_defaults() -> Self {
        let log_n_instances = 10;
        let fri_params = FriParams::new(26, 0, 1, 70, 1);
        Self {
            log_n_instances,
            pcs_config: PcsConfig {
                fri_params,
                trace_lifting_log_size: log_n_instances + fri_params.log_blowup_factor,
                preprocessed_lifting_log_size: 0,
            },
        }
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
    #[error("stwo verification failed: {0}")]
    Verify(#[from] VerificationError),
}

/// Decode a `bincode` 1.x `StarkProof` strictly (rejecting trailing bytes).
pub fn decode_proof<H>(proof_bytes: &[u8]) -> Result<StarkProof<H>, VerifierError>
where
    H: serde::de::DeserializeOwned + stwo::core::vcs_lifted::merkle_hasher::MerkleHasherLifted,
    StarkProof<H>: serde::de::DeserializeOwned,
{
    let proof = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .reject_trailing_bytes()
        .deserialize(proof_bytes)?;
    Ok(proof)
}

/// Generic verification helper over any `MerkleChannel`.
pub fn verify_wide_fibonacci_with_channel<MC>(
    proof_bytes: &[u8],
    statement: StatementConfig,
) -> Result<(), VerifierError>
where
    MC: MerkleChannel,
    MC::C: Default,
    MC::H: serde::de::DeserializeOwned,
    StarkProof<MC::H>: serde::de::DeserializeOwned,
{
    let proof: StarkProof<MC::H> = decode_proof(proof_bytes)?;

    if proof.config != statement.pcs_config {
        return Err(VerifierError::ConfigMismatch);
    }
    if proof.commitments.len() != 3 {
        return Err(VerifierError::CommitmentCountMismatch {
            expected: 3,
            actual: proof.commitments.len(),
        });
    }

    let component = WideFibonacciComponent::<FIB_SEQUENCE_LENGTH>::new(
        &mut TraceLocationAllocator::default(),
        WideFibonacciEval::<FIB_SEQUENCE_LENGTH> {
            log_n_rows: statement.log_n_instances,
        },
        SecureField::zero(),
    );

    let mut channel = MC::C::default();
    let mut commitment_scheme = CommitmentSchemeVerifier::<MC>::new(statement.pcs_config);
    let sizes = component.trace_log_degree_bounds();

    commitment_scheme.commit(proof.commitments[0], &sizes[0], &mut channel);
    commitment_scheme.commit(proof.commitments[1], &sizes[1], &mut channel);

    verify(&[&component], &mut channel, &mut commitment_scheme, proof)?;
    Ok(())
}

/// Verify a WideFibonacci proof using upstream `Keccak256MerkleChannel` (software `sha3`).
pub fn verify_wide_fibonacci(
    proof_bytes: &[u8],
    statement: StatementConfig,
) -> Result<(), VerifierError> {
    // Explicit concrete type check for Keccak256Channel / Keccak256MerkleHasher.
    let _: fn() -> Keccak256Channel = Keccak256Channel::default;
    let _: fn() -> Keccak256MerkleHasher = Keccak256MerkleHasher::default;
    verify_wide_fibonacci_with_channel::<Keccak256MerkleChannel>(proof_bytes, statement)
}

/// Verify a WideFibonacci proof using `SolanaKeccak256MerkleChannel` (`sol_keccak256` syscall on SBF).
pub fn verify_wide_fibonacci_syscall(
    proof_bytes: &[u8],
    statement: StatementConfig,
) -> Result<(), VerifierError> {
    verify_wide_fibonacci_with_channel::<syscall_keccak::SolanaKeccak256MerkleChannel>(
        proof_bytes,
        statement,
    )
}

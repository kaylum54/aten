//! Phase-by-phase instrumentation for full S-two verification.
//!
//! Runs the exact verification sequence of upstream `stwo::core::verifier::verify_ex`
//! and `CommitmentSchemeVerifier::verify_values` without skipping or weakening any
//! check, invoking a callback at each phase boundary so callers can measure per-phase
//! compute units (in the Solana VM) or hash operation counts (natively).

use alloc::vec;
use alloc::vec::Vec;
use core::iter::zip;

use num_traits::Zero;
use stwo::core::air::{Component, Components};
use stwo::core::channel::{Channel, MerkleChannel};
use stwo::core::circle::CirclePoint;
use stwo::core::fields::qm31::{SECURE_EXTENSION_DEGREE, SecureField};
use stwo::core::fri::{CirclePolyDegreeBound, FriVerifier};
use stwo::core::pcs::CommitmentSchemeVerifier;
use stwo::core::pcs::quotients::{PointSample, fri_answers};
use stwo::core::pcs::utils::{TreeVec, prepare_preprocessed_query_positions};
use stwo::core::proof::StarkProof;
use stwo::core::proof_of_work::OODS_POW_BITS;
use stwo::core::verifier::{COMPOSITION_LOG_SPLIT, PREPROCESSED_TRACE_IDX, VerificationError};
use stwo_constraint_framework::TraceLocationAllocator;

use crate::{
    FIB_SEQUENCE_LENGTH, StatementConfig, VerifierError, WideFibonacciComponent, WideFibonacciEval,
    decode_proof,
};

#[derive(Clone, Copy, Debug)]
pub struct PhaseSummary {
    pub n_distinct_queries: usize,
    pub n_fri_inner_layers: usize,
    pub n_tree1_decommit_hashes: usize,
    pub n_tree2_decommit_hashes: usize,
}

fn extract_composition_oods_eval<H: stwo::core::vcs_lifted::merkle_hasher::MerkleHasherLifted>(
    proof: &StarkProof<H>,
    oods_point: CirclePoint<SecureField>,
    max_log_degree_bound: u32,
) -> Option<SecureField> {
    let [.., left_and_right_composition_mask] = &**proof.sampled_values else {
        return None;
    };
    let left_and_right_coordinate_evals: [SecureField; 2 * SECURE_EXTENSION_DEGREE] =
        left_and_right_composition_mask
            .iter()
            .map(|columns| {
                let &[eval] = &columns[..] else {
                    return None;
                };
                Some(eval)
            })
            .collect::<Option<Vec<_>>>()?
            .try_into()
            .ok()?;
    let (left_coordinate_evals, right_coordinate_evals) =
        left_and_right_coordinate_evals.split_at(SECURE_EXTENSION_DEGREE);
    let left_eval = SecureField::from_partial_evals(left_coordinate_evals.try_into().ok()?);
    let right_eval = SecureField::from_partial_evals(right_coordinate_evals.try_into().ok()?);
    Some(left_eval + oods_point.repeated_double(max_log_degree_bound - 1).x * right_eval)
}

/// Runs the complete verification protocol while invoking `on_phase(label)` before
/// and after every phase. Never skips a check and returns the same verdict as
/// `stwo::core::verifier::verify`.
pub fn verify_wide_fibonacci_instrumented<MC, F>(
    proof_bytes: &[u8],
    statement: StatementConfig,
    mut on_phase: F,
) -> Result<PhaseSummary, VerifierError>
where
    MC: MerkleChannel,
    MC::C: Default,
    MC::H: serde::de::DeserializeOwned,
    StarkProof<MC::H>: serde::de::DeserializeOwned,
    F: FnMut(&'static str),
{
    on_phase("start");
    let proof: StarkProof<MC::H> = decode_proof(proof_bytes)?;
    if proof.config != statement.pcs_config {
        return Err(VerifierError::ConfigMismatch);
    }
    if proof.commitments.len() != 3 {
        return Err(VerifierError::UnexpectedCommitmentCount(
            proof.commitments.len(),
        ));
    }
    on_phase("after_decode");

    let n_fri_inner_layers = proof.0.fri_proof.inner_layers.len();
    let n_tree1_decommit_hashes = proof.0.decommitments[1].hash_witness.len();
    let n_tree2_decommit_hashes = proof.0.decommitments[2].hash_witness.len();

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

    let n_preprocessed_columns =
        commitment_scheme.trees[PREPROCESSED_TRACE_IDX].column_log_sizes.len();
    let components = Components {
        components: vec![&component as &dyn Component],
        n_preprocessed_columns,
    };
    let split_composition_log_degree_bound =
        components.composition_log_degree_bound() - COMPOSITION_LOG_SPLIT;
    let lifting_log_size = commitment_scheme.config.trace_lifting_log_size.max(
        split_composition_log_degree_bound + commitment_scheme.config.fri_params.log_blowup_factor,
    );
    let max_log_degree_bound =
        lifting_log_size - commitment_scheme.config.fri_params.log_blowup_factor;

    let random_coeff = channel.draw_secure_felt();

    commitment_scheme.commit(
        *proof.commitments.last().unwrap(),
        &[max_log_degree_bound; 2 * SECURE_EXTENSION_DEGREE],
        &mut channel,
    );
    on_phase("after_commit_trees");

    // OODS proof of work + OODS point + DEEP-ALI check.
    if !channel.verify_pow_nonce(OODS_POW_BITS, proof.oods_proof_of_work) {
        return Err(VerificationError::OodsProofOfWork.into());
    }
    channel.mix_u64(proof.oods_proof_of_work);

    let oods_point = CirclePoint::<SecureField>::get_random_point(&mut channel);
    let mut sample_points = components.mask_points(oods_point, max_log_degree_bound, false);
    sample_points.push(vec![vec![oods_point]; 2 * SECURE_EXTENSION_DEGREE]);

    let composition_oods_eval =
        extract_composition_oods_eval(&proof, oods_point, max_log_degree_bound).ok_or_else(
            || {
                VerificationError::InvalidStructure(alloc::string::ToString::to_string(
                    &"Unexpected sampled_values structure",
                ))
            },
        )?;

    if composition_oods_eval
        != components.eval_composition_polynomial_at_point(
            oods_point,
            &proof.sampled_values,
            random_coeff,
            max_log_degree_bound,
        )
    {
        return Err(VerificationError::OodsNotMatching.into());
    }
    on_phase("after_oods_check");

    // CommitmentSchemeVerifier::verify_values broken into exact phases.
    let pcs_proof = proof.0;
    channel.mix_felts(&pcs_proof.sampled_values.clone().flatten_cols());
    let random_coeff = channel.draw_secure_felt();
    let lifting_log_size = commitment_scheme.trees.last().unwrap().height;
    let bound = CirclePolyDegreeBound::new(
        lifting_log_size - commitment_scheme.config.fri_params.log_blowup_factor,
    );

    let mut fri_verifier = FriVerifier::<MC>::commit(
        &mut channel,
        commitment_scheme.config.fri_params,
        pcs_proof.fri_proof,
        bound,
    )
    .map_err(VerificationError::from)?;

    fri_verifier
        .verify_proof_of_work(&mut channel)
        .map_err(VerificationError::from)?;
    let query_positions = fri_verifier.sample_query_positions(&mut channel);
    let n_distinct_queries = query_positions.len();
    let preprocessed_query_positions = prepare_preprocessed_query_positions(
        &query_positions,
        lifting_log_size,
        commitment_scheme.trees[0].height,
    );
    on_phase("after_fri_commit_and_pow");

    // Merkle decommitments per tree.
    let mut decomms = pcs_proof.decommitments.0.into_iter();
    let mut qvals = pcs_proof.queried_values.clone().0.into_iter();

    // Tree 0: preprocessed (empty in WideFibonacci).
    commitment_scheme.trees[0]
        .verify(
            preprocessed_query_positions.as_slice(),
            qvals.next().unwrap(),
            decomms.next().unwrap(),
        )
        .map_err(VerificationError::from)?;
    on_phase("after_merkle_tree_0");

    // Tree 1: main trace (100 columns).
    commitment_scheme.trees[1]
        .verify(
            query_positions.as_slice(),
            qvals.next().unwrap(),
            decomms.next().unwrap(),
        )
        .map_err(VerificationError::from)?;
    on_phase("after_merkle_tree_1");

    // Tree 2: composition polynomial (8 columns).
    commitment_scheme.trees[2]
        .verify(
            query_positions.as_slice(),
            qvals.next().unwrap(),
            decomms.next().unwrap(),
        )
        .map_err(VerificationError::from)?;
    on_phase("after_merkle_tree_2");

    // FRI quotient answers (DEEP quotients).
    let samples = sample_points
        .zip_cols(pcs_proof.sampled_values)
        .map_cols(|(sampled_points, sampled_values)| {
            zip(sampled_points, sampled_values)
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
        random_coeff,
        &query_positions,
        pcs_proof.queried_values,
        lifting_log_size,
    )
    .map_err(VerificationError::from)?;
    on_phase("after_fri_answers");

    // FRI decommitment (inner layers Merkle + folding + last layer poly check).
    fri_verifier
        .decommit(answers)
        .map_err(VerificationError::from)?;
    on_phase("after_fri_decommit");

    Ok(PhaseSummary {
        n_distinct_queries,
        n_fri_inner_layers,
        n_tree1_decommit_hashes,
        n_tree2_decommit_hashes,
    })
}

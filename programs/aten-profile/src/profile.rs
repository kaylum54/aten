//! Measurement-only phase instrumentation for S-two verification.
//!
//! This module is used exclusively by `programs/aten-profile` (whose SBF
//! entrypoint always returns `ERR_PROFILE_ONLY` and never returns a passing
//! verdict) and by host hash-counting benchmarks. It is not a verifier.

use alloc::vec;
use alloc::vec::Vec;
use core::iter::zip;

use aten_verifier::{
    KECCAK_HASH_BYTES, ProofShape, Statement, VerifierError, WideFibonacciStatement,
    bind_transcript, check_exact_queried_value_counts, decode_checked,
    validate_proof_bytes_zero_alloc,
};
use bincode::Options;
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
use stwo::core::vcs::keccak256_hash::Keccak256Hash;
use stwo::core::vcs_lifted::hasher::Hasher;
use stwo::core::verifier::{COMPOSITION_LOG_SPLIT, PREPROCESSED_TRACE_IDX, VerificationError};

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

/// Runs verification phases while invoking `on_phase(label)` at each phase boundary,
/// including separate `after_raw_bincode` and `after_decode_checked` markers to
/// measure the exact CU cost added by `decode_checked`. Never used as a verdict path.
pub fn profile_phases<MC, F>(
    proof_bytes: &[u8],
    statement: &WideFibonacciStatement,
    shape: &ProofShape,
    mut on_phase: F,
) -> Result<PhaseSummary, VerifierError>
where
    MC: MerkleChannel,
    MC::C: Default,
    MC::H: serde::de::DeserializeOwned + Hasher<Hash = Keccak256Hash>,
    StarkProof<MC::H>: serde::de::DeserializeOwned,
    F: FnMut(&'static str),
{
    // Run the zero-allocation validation walk FIRST so malformed or oversized inputs
    // (e.g. Astra's 12,000-column case) are rejected before raw bincode allocates any
    // heap memory (Re-review E2 finding 2).
    on_phase("start");
    let _offsets = validate_proof_bytes_zero_alloc(proof_bytes, shape, KECCAK_HASH_BYTES)?;
    on_phase("after_zero_alloc_walk");

    {
        let _raw: StarkProof<MC::H> = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .reject_trailing_bytes()
            .deserialize(proof_bytes)?;
    }
    on_phase("after_raw_bincode");

    let proof: StarkProof<MC::H> = decode_checked(proof_bytes, shape)?;
    on_phase("after_decode_checked");

    let config = shape.pcs_config();
    let statement_id = statement.id();
    // Run the exact same post-sampling queried-value count check as the production verifier
    // so shortened queried columns return `QueriedValuesCountMismatch` instead of panicking
    // at `core/vcs_lifted/verifier.rs:119` (Review E finding 3).
    check_exact_queried_value_counts::<MC>(&proof, statement_id, config, shape)?;
    on_phase("after_query_count_check");

    let n_fri_inner_layers = proof.0.fri_proof.inner_layers.len();
    let n_tree1_decommit_hashes = proof.0.decommitments[1].hash_witness.len();
    let n_tree2_decommit_hashes = proof.0.decommitments[2].hash_witness.len();

    let component = statement.profile_component();
    let sizes = statement.profile_trace_log_degree_bounds();

    let mut channel = MC::C::default();
    bind_transcript(&mut channel, statement_id, config);

    let mut commitment_scheme = CommitmentSchemeVerifier::<MC>::new(config);
    for (commitment, col_sizes) in proof.commitments.0[..sizes.len()].iter().zip(sizes.0.iter()) {
        commitment_scheme.commit(*commitment, col_sizes, &mut channel);
    }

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

    let mut decomms = pcs_proof.decommitments.0.into_iter();
    let mut qvals = pcs_proof.queried_values.clone().0.into_iter();

    commitment_scheme.trees[0]
        .verify(
            preprocessed_query_positions.as_slice(),
            qvals.next().unwrap(),
            decomms.next().unwrap(),
        )
        .map_err(VerificationError::from)?;
    on_phase("after_merkle_tree_0");

    commitment_scheme.trees[1]
        .verify(
            query_positions.as_slice(),
            qvals.next().unwrap(),
            decomms.next().unwrap(),
        )
        .map_err(VerificationError::from)?;
    on_phase("after_merkle_tree_1");

    commitment_scheme.trees[2]
        .verify(
            query_positions.as_slice(),
            qvals.next().unwrap(),
            decomms.next().unwrap(),
        )
        .map_err(VerificationError::from)?;
    on_phase("after_merkle_tree_2");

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

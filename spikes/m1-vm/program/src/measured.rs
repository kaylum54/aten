//! `cairo_air::verifier::verify_cairo_ex` and `stwo::core::verifier::verify_ex` at the pinned commit,
//! copied statement for statement with a `phase` log between parts (include_all_preprocessed_columns
//! = false, as the program calls upstream). Used only for measurement: the program reports the same
//! error code as upstream's path and never a verdict.

use alloc::format;
use alloc::vec;

use cairo_air::CairoProofForRustVerifier;
use cairo_air::cairo_components::CairoComponents;
use cairo_air::claims::logup_sum;
use cairo_air::components::memory_address_to_id::MEMORY_ADDRESS_TO_ID_SPLIT;
use cairo_air::relations::CommonLookupElements;
use cairo_air::verifier::{INTERACTION_POW_BITS, verify_claim};
use core::hint::black_box;
use num_traits::Zero;
use solana_msg::msg;
use stwo::core::air::accumulation::PointEvaluationAccumulator;
use stwo::core::air::{Component, Components};
use stwo::core::channel::{Channel, MerkleChannel};
use stwo::core::circle::CirclePoint;
use stwo::core::fields::qm31::{SECURE_EXTENSION_DEGREE, SecureField};
use stwo::core::pcs::CommitmentSchemeVerifier;
use stwo::core::proof_of_work::OODS_POW_BITS;
use stwo::core::verifier::{COMPOSITION_LOG_SPLIT, PREPROCESSED_TRACE_IDX};
use stwo_cairo_common::memory::LOG_MEMORY_ADDRESS_BOUND;

use crate::phase;

pub fn verify<MC: MerkleChannel>(proof: CairoProofForRustVerifier<MC::H>) -> Result<(), &'static str> {
    let CairoProofForRustVerifier {
        claim,
        interaction_pow,
        interaction_claim,
        stark_proof,
        channel_salt,
        preprocessed_trace_variant,
    } = proof;

    // verify_cairo_ex
    assert!(
        (1 << claim.memory_address_to_id.as_ref().unwrap().log_size) * MEMORY_ADDRESS_TO_ID_SPLIT
            <= (1 << LOG_MEMORY_ADDRESS_BOUND)
    );
    verify_claim(&claim);
    phase("verify_claim");

    let channel = &mut MC::C::default();
    channel.mix_felts(&[channel_salt.into()]);
    let pcs_config = stark_proof.config;
    pcs_config.fri_params.mix_into(channel);
    let commitment_scheme_verifier = &mut CommitmentSchemeVerifier::<MC>::new(pcs_config);
    let preprocessed_trace = preprocessed_trace_variant.to_preprocessed_trace();
    let mut log_sizes = claim.log_sizes();
    log_sizes.insert(PREPROCESSED_TRACE_IDX, preprocessed_trace.log_sizes());
    phase("salt_config_log_sizes");
    commitment_scheme_verifier.commit(stark_proof.commitments[0], &log_sizes[0], channel);
    phase("commit_preprocessed");
    claim.mix_into::<MC>(channel);
    phase("claim_mix_into");
    commitment_scheme_verifier.commit(stark_proof.commitments[1], &log_sizes[1], channel);
    phase("commit_trace");
    if !channel.verify_pow_nonce(INTERACTION_POW_BITS, interaction_pow) {
        return Err("interaction proof of work");
    }
    channel.mix_u64(interaction_pow);
    let interaction_elements = CommonLookupElements::draw(channel);
    phase("interaction_pow_and_elements");

    // The public data's part of the lookup sum on its own (logup_sum below computes it again).
    let public_data = &claim.public_data;
    black_box(public_data.logup_sum(&interaction_elements));
    phase("logup_public_data_only");
    let n_entries = public_data
        .public_memory
        .get_entries(public_data.initial_state.pc.0, public_data.initial_state.ap.0, public_data.final_state.ap.0)
        .count();
    msg!("public memory entries: {}", n_entries);
    phase("count_public_entries");
    if logup_sum(&claim, &interaction_elements, &interaction_claim) != SecureField::zero() {
        return Err("logup sum");
    }
    phase("logup_sum");
    interaction_claim.mix_into(channel);
    commitment_scheme_verifier.commit(stark_proof.commitments[2], &log_sizes[2], channel);
    phase("commit_interaction");
    let component_generator = CairoComponents::new(
        &claim,
        &interaction_elements,
        &interaction_claim,
        &preprocessed_trace.ids(),
    );
    let components = component_generator.components();
    phase("build_components");

    // verify_ex
    let n_preprocessed_columns =
        commitment_scheme_verifier.trees[PREPROCESSED_TRACE_IDX].column_log_sizes.len();
    let components = Components { components: components.to_vec(), n_preprocessed_columns };
    let split_composition_log_degree_bound =
        components.composition_log_degree_bound() - COMPOSITION_LOG_SPLIT;
    let lifting_log_size = commitment_scheme_verifier.config.trace_lifting_log_size.max(
        split_composition_log_degree_bound
            + commitment_scheme_verifier.config.fri_params.log_blowup_factor,
    );
    let max_log_degree_bound =
        lifting_log_size - commitment_scheme_verifier.config.fri_params.log_blowup_factor;
    let random_coeff = channel.draw_secure_felt();
    commitment_scheme_verifier.commit(
        *stark_proof.commitments.last().unwrap(),
        &[max_log_degree_bound; 2 * SECURE_EXTENSION_DEGREE],
        channel,
    );
    phase("commit_composition");
    if !channel.verify_pow_nonce(OODS_POW_BITS, stark_proof.oods_proof_of_work) {
        return Err("oods proof of work");
    }
    channel.mix_u64(stark_proof.oods_proof_of_work);
    let oods_point = CirclePoint::<SecureField>::get_random_point(channel);
    phase("oods_pow_and_point");
    let mut sample_points = components.mask_points(oods_point, max_log_degree_bound, false);
    sample_points.push(vec![vec![oods_point]; 2 * SECURE_EXTENSION_DEGREE]);
    phase("mask_points");
    let composition_oods_eval = stark_proof
        .extract_composition_oods_eval(oods_point, max_log_degree_bound)
        .ok_or("unexpected sampled_values structure")?;
    phase("extract_composition_oods_eval");

    // Components::eval_composition_polynomial_at_point, one component at a time.
    let mut evaluation_accumulator = PointEvaluationAccumulator::new(random_coeff);
    for (i, component) in components.components.iter().enumerate() {
        component.evaluate_constraint_quotients_at_point(
            oods_point,
            &stark_proof.sampled_values,
            &mut evaluation_accumulator,
            max_log_degree_bound,
        );
        phase(&format!("oods_component_{i}"));
    }
    let matches = composition_oods_eval == evaluation_accumulator.finalize();
    for (i, component) in components.components.iter().enumerate() {
        msg!(
            "component {} constraints={} max_constraint_log_degree_bound={}",
            i,
            component.n_constraints(),
            component.max_constraint_log_degree_bound()
        );
    }
    phase("component_listing");
    if !matches {
        return Err("composition OODS value does not match");
    }
    commitment_scheme_verifier
        .verify_values(sample_points, stark_proof.0, channel)
        .map_err(|_| "verify_values (Merkle and FRI)")?;
    phase("verify_values");
    Ok(())
}

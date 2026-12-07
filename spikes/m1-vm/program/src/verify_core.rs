//! `cairo_air::verifier::verify_cairo_ex` and `stwo::core::verifier::verify_ex` at the pinned commit
//! (include_all_preprocessed_columns = false), copied statement for statement with a `phase` log
//! between parts, except that it never builds `CairoComponents` (D5): the composition degree bound,
//! the mask offsets, the preprocessed columns read and the constraint value come from the host in a
//! `Layout`. A measuring tool for brief 1.1b step 1: with the constraint value supplied, it proves
//! nothing, and the program never reports a proof as accepted.
//!
//! Every function here fits SBPF v3's 4,096-byte frame (D12): run 47769111439 found the single
//! `verify` 4,992 bytes over, holding the whole proof and the 2,080-byte lookup elements. So the
//! proof's large fields are boxed (`ProofParts`), the elements are drawn into a box in their own
//! frame, and the two halves of the verification are separate non-inlined functions.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use cairo_air::claims::{CairoClaim, CairoInteractionClaim, logup_sum};
use cairo_air::components::memory_address_to_id::MEMORY_ADDRESS_TO_ID_SPLIT;
use cairo_air::relations::CommonLookupElements;
use cairo_air::verifier::{INTERACTION_POW_BITS, verify_claim};
use core::hint::black_box;
use num_traits::Zero;
use solana_msg::msg;
use stwo::core::channel::{Channel, MerkleChannel};
use stwo::core::circle::CirclePoint;
use stwo::core::fields::qm31::{SECURE_EXTENSION_DEGREE, SecureField};
use stwo::core::pcs::{CommitmentSchemeVerifier, TreeVec};
use stwo::core::poly::circle::CanonicCoset;
use stwo::core::proof::StarkProof;
use stwo::core::proof_of_work::OODS_POW_BITS;
use stwo::core::verifier::{COMPOSITION_LOG_SPLIT, PREPROCESSED_TRACE_IDX};
use stwo_cairo_common::memory::LOG_MEMORY_ADDRESS_BOUND;
use stwo_cairo_common::preprocessed_columns::preprocessed_trace::PreProcessedTraceVariant;

use crate::layout::Layout;
use crate::phase;

/// The fields of `CairoProofForRustVerifier`, in its order, the large ones on the heap.
pub struct ProofParts<H: stwo::core::vcs_lifted::merkle_hasher::MerkleHasherLifted> {
    pub claim: Box<CairoClaim>,
    pub interaction_pow: u64,
    pub interaction_claim: Box<CairoInteractionClaim>,
    pub stark_proof: Box<StarkProof<H>>,
    pub channel_salt: u32,
    pub preprocessed_trace_variant: PreProcessedTraceVariant,
}

pub fn verify<MC: MerkleChannel>(proof: ProofParts<MC::H>, layout: &Layout) -> Result<(), &'static str> {
    let ProofParts {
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
    commit_traces::<MC>(
        &claim,
        interaction_pow,
        &interaction_claim,
        &stark_proof,
        preprocessed_trace_variant,
        channel,
        commitment_scheme_verifier,
    )?;
    oods_and_values::<MC>(stark_proof, layout, channel, commitment_scheme_verifier)
}

/// Upstream's `CommonLookupElements::draw`, called through an opaque function pointer so it is not
/// inlined: inlined, its 2,048-byte powers array and the 2,080-byte result shared this frame, 192
/// bytes over 4,096 (run 47770291265). Apart, each frame holds one of them.
#[inline(never)]
fn draw_elements<C: Channel>(channel: &mut C) -> Box<CommonLookupElements> {
    let draw: fn(&mut C) -> CommonLookupElements = CommonLookupElements::draw;
    Box::new(black_box(draw)(channel))
}

/// verify_cairo_ex from the commitments to the interaction tree's commitment.
#[inline(never)]
fn commit_traces<MC: MerkleChannel>(
    claim: &CairoClaim,
    interaction_pow: u64,
    interaction_claim: &CairoInteractionClaim,
    stark_proof: &StarkProof<MC::H>,
    preprocessed_trace_variant: PreProcessedTraceVariant,
    channel: &mut MC::C,
    commitment_scheme_verifier: &mut CommitmentSchemeVerifier<MC>,
) -> Result<(), &'static str> {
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
    let interaction_elements = draw_elements(channel);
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
    if logup_sum(claim, &interaction_elements, interaction_claim) != SecureField::zero() {
        return Err("logup sum");
    }
    phase("logup_sum");
    interaction_claim.mix_into(channel);
    commitment_scheme_verifier.commit(stark_proof.commitments[2], &log_sizes[2], channel);
    phase("commit_interaction");
    Ok(())
}

/// verify_ex, with the components' values from the layout.
#[inline(never)]
fn oods_and_values<MC: MerkleChannel>(
    stark_proof: Box<StarkProof<MC::H>>,
    layout: &Layout,
    channel: &mut MC::C,
    commitment_scheme_verifier: &mut CommitmentSchemeVerifier<MC>,
) -> Result<(), &'static str> {
    let n_preprocessed_columns =
        commitment_scheme_verifier.trees[PREPROCESSED_TRACE_IDX].column_log_sizes.len();
    let split_composition_log_degree_bound =
        layout.composition_log_degree_bound - COMPOSITION_LOG_SPLIT;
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

    // Components::mask_points and FrameworkComponent::mask_points from the layout's offsets.
    let trace_step = CanonicCoset::new(max_log_degree_bound).step();
    let mut preprocessed: Vec<Vec<CirclePoint<SecureField>>> = vec![vec![]; n_preprocessed_columns];
    for &idx in &layout.preprocessed_columns {
        preprocessed[idx] = vec![oods_point];
    }
    let mut sample_points = TreeVec::new(vec![preprocessed]);
    for tree in &layout.mask_offsets {
        sample_points.push(
            tree.iter()
                .map(|offsets| offsets.iter().map(|&o| oods_point + trace_step.mul_signed(o).into_ef()).collect())
                .collect(),
        );
    }
    sample_points.push(vec![vec![oods_point]; 2 * SECURE_EXTENSION_DEGREE]);
    phase("mask_points");
    let composition_oods_eval = stark_proof
        .extract_composition_oods_eval(oods_point, max_log_degree_bound)
        .ok_or("unexpected sampled_values structure")?;
    phase("extract_composition_oods_eval");
    // The constraint evaluation is not done here: its value is the host's.
    if composition_oods_eval != layout.composition_eval {
        return Err("composition OODS value does not match the host's constraint value");
    }
    let StarkProof(commitment_scheme_proof) = *stark_proof;
    commitment_scheme_verifier
        .verify_values(sample_points, commitment_scheme_proof, channel)
        .map_err(|_| "verify_values (Merkle and FRI)")?;
    phase("verify_values");
    Ok(())
}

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
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use core::iter::zip;

use cairo_air::claims::{CairoClaim, CairoInteractionClaim, logup_sum};
use cairo_air::components::memory_address_to_id::MEMORY_ADDRESS_TO_ID_SPLIT;
use cairo_air::relations::CommonLookupElements;
use cairo_air::verifier::{INTERACTION_POW_BITS, verify_claim};
use core::hint::black_box;
use num_traits::Zero;
use solana_msg::msg;
use stwo::core::channel::{Channel, MerkleChannel};
use stwo::core::circle::CirclePoint;
use stwo::core::constraints::coset_vanishing;
use stwo::core::fields::FieldExpOps;
use stwo::core::fields::qm31::{SECURE_EXTENSION_DEGREE, SecureField};
use stwo::core::fri::{CirclePolyDegreeBound, FriVerifier};
use stwo::core::pcs::quotients::{
    ColumnSampleBatch, CommitmentSchemeProof, PointSample, accumulate_row_quotients,
    build_samples_with_randomness_and_periodicity, quotient_constants,
};
use stwo::core::pcs::utils::prepare_preprocessed_query_positions;
use stwo::core::pcs::{CommitmentSchemeVerifier, TreeVec};
use stwo::core::poly::circle::CanonicCoset;
use stwo::core::proof::StarkProof;
use stwo::core::proof_of_work::OODS_POW_BITS;
use stwo::core::utils::bit_reverse_index;
use stwo::core::verifier::{COMPOSITION_LOG_SPLIT, PREPROCESSED_TRACE_IDX};
use stwo_cairo_common::memory::LOG_MEMORY_ADDRESS_BOUND;
use stwo_cairo_common::preprocessed_columns::preprocessed_trace::PreProcessedTraceVariant;

use crate::in_place::{InPlace, RawHash, placeholder};
use crate::layout::Layout;
use crate::{phase, public_logup, route_a, state};

/// The fields of `CairoProofForRustVerifier`, in its order: the claims on the heap, the stark
/// proof's small fields decoded and its large ones read in place (`in_place`).
pub struct ProofParts<'a, H: stwo::core::vcs_lifted::merkle_hasher::MerkleHasherLifted> {
    pub claim: Box<CairoClaim>,
    pub interaction_pow: u64,
    pub interaction_claim: Box<CairoInteractionClaim>,
    pub stark_proof: Box<StarkProof<H>>,
    pub channel_salt: u32,
    pub preprocessed_trace_variant: PreProcessedTraceVariant,
    pub in_place: InPlace<'a>,
    /// Route A's programs (account 2), when given: the constraint value is also computed here.
    pub route_a: Option<&'a [u8]>,
}

pub fn verify<MC: MerkleChannel>(proof: ProofParts<'_, MC::H>, layout: Layout) -> Result<(), &'static str>
where
    MC::H: RawHash,
{
    let ProofParts {
        claim,
        interaction_pow,
        interaction_claim,
        stark_proof,
        channel_salt,
        preprocessed_trace_variant,
        in_place,
        route_a,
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
    let route_a_inputs = commit_traces::<MC>(
        &claim,
        interaction_pow,
        &interaction_claim,
        &stark_proof,
        preprocessed_trace_variant,
        channel,
        commitment_scheme_verifier,
    )?;
    // Not read again: the heap is for the parts that follow.
    drop(claim);
    drop(interaction_claim);
    oods_and_values::<MC>(stark_proof, in_place, layout, route_a.map(|b| (b, route_a_inputs)), channel, commitment_scheme_verifier)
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
) -> Result<Box<route_a::Inputs>, &'static str> {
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
    let public_logup = black_box(public_data.logup_sum(&interaction_elements));
    phase("logup_public_data_only");
    // Item 3 (b): the same sum by step and in chunks, each checked equal to upstream's.
    public_logup::by_step(public_data, &interaction_elements, public_logup)?;
    public_logup::chunked(public_data, &interaction_elements, public_logup)?;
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
    let route_a_inputs = route_a::inputs(interaction_claim, &interaction_elements);
    interaction_claim.mix_into(channel);
    commitment_scheme_verifier.commit(stark_proof.commitments[2], &log_sizes[2], channel);
    phase("commit_interaction");
    Ok(route_a_inputs)
}

/// verify_ex, with the components' values from the layout.
#[inline(never)]
fn oods_and_values<MC: MerkleChannel>(
    stark_proof: Box<StarkProof<MC::H>>,
    in_place: InPlace<'_>,
    layout: Layout,
    route_a: Option<(&[u8], Box<route_a::Inputs>)>,
    channel: &mut MC::C,
    commitment_scheme_verifier: &mut CommitmentSchemeVerifier<MC>,
) -> Result<(), &'static str>
where
    MC::H: RawHash,
{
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
    let composition_eval = layout.composition_eval;
    drop(layout);
    phase("mask_points");
    let composition_oods_eval = stark_proof
        .extract_composition_oods_eval(oods_point, max_log_degree_bound)
        .ok_or("unexpected sampled_values structure")?;
    phase("extract_composition_oods_eval");
    // The constraint evaluation is not done here: its value is the host's.
    if composition_oods_eval != composition_eval {
        return Err("composition OODS value does not match the host's constraint value");
    }
    if let Some((programs, inputs)) = route_a {
        let denom_inverse = coset_vanishing(CanonicCoset::new(max_log_degree_bound).coset, oods_point).inverse();
        let value = route_a::evaluate(programs, &inputs, &stark_proof.sampled_values, random_coeff, denom_inverse)?;
        if value != composition_oods_eval {
            return Err("route A constraint value does not match the proof's composition value");
        }
        route_a::bench();
    }
    let StarkProof(commitment_scheme_proof) = *stark_proof;
    verify_values(commitment_scheme_verifier, sample_points, commitment_scheme_proof, &in_place, channel)
}

/// Bytes of a `SecureField` and of a query position, for the carried-state figures.
const FELT: usize = 16;
const POSITION: usize = 8;
/// Queries answered between two phase logs.
const ANSWER_BATCH: usize = 10;

/// `CommitmentSchemeVerifier::verify_values` with `FriVerifier::decommit` and `fri_answers` inlined
/// as written upstream, with a phase log after each part the split would cut along: the
/// commitment phase, each tree's decommitment, the answers per batch of queries, the first FRI
/// layer, each inner layer and the last layer. Before each phase, `state` logs the derived values
/// (not in the proof) that later parts still need.
#[inline(never)]
fn verify_values<MC: MerkleChannel>(
    cs: &CommitmentSchemeVerifier<MC>,
    sampled_points: TreeVec<Vec<Vec<CirclePoint<SecureField>>>>,
    proof: CommitmentSchemeProof<MC::H>,
    in_place: &InPlace<'_>,
    channel: &mut MC::C,
) -> Result<(), &'static str>
where
    MC::H: RawHash,
{
    channel.mix_felts(&proof.sampled_values.clone().flatten_cols());
    let random_coeff = channel.draw_secure_felt();
    let lifting_log_size = cs.trees.last().unwrap().height;
    let bound = CirclePolyDegreeBound::new(lifting_log_size - cs.config.fri_params.log_blowup_factor);
    state(size_of_val(channel) + FELT);
    phase("values_mix");

    // FRI commitment phase on OODS quotients.
    let mut fri_verifier = FriVerifier::<MC>::commit(channel, cs.config.fri_params, proof.fri_proof, bound)
        .map_err(|_| "FRI commit")?;
    let alphas = FELT * (1 + fri_verifier.inner_layers.len());
    state(size_of_val(channel) + FELT + alphas);
    phase("fri_commit");

    // Get FRI query positions. Gated by the query proof of work.
    fri_verifier.verify_proof_of_work(channel).map_err(|_| "FRI proof of work")?;
    let query_positions = fri_verifier.sample_query_positions(channel);
    let preprocessed_query_positions =
        prepare_preprocessed_query_positions(&query_positions, lifting_log_size, cs.trees[0].height);
    let carried = FELT + alphas + POSITION * (query_positions.len() + preprocessed_query_positions.len());
    state(carried);
    phase("fri_pow_and_queries");

    // Verify decommitments, one tree at a time, each read from the proof bytes when its turn comes
    // (upstream zips with zip_eq, which panics on a length mismatch).
    let (n_decommitments, n_value_trees) = in_place.n_trees();
    assert_eq!(cs.trees.len(), n_decommitments);
    assert_eq!(cs.trees.len(), n_value_trees);
    for (i, tree) in cs.trees.iter().enumerate() {
        let positions = if i == 0 { &preprocessed_query_positions } else { &query_positions };
        let decommitment = in_place.decommitment(i).map_err(|_| "proof bytes")?;
        let values = in_place.tree_values(i);
        tree.verify(positions, values, decommitment).map_err(|_| "Merkle decommitment")?;
        state(carried);
        phase(&format!("merkle_tree{i}"));
    }

    // Answer FRI queries.
    let samples = sampled_points.zip_cols(proof.sampled_values).map_cols(|(sampled_points, sampled_values)| {
        zip(sampled_points, sampled_values).map(|(point, value)| PointSample { point, value }).collect::<Vec<_>>()
    });
    let fri_answers = answers(cs, samples, random_coeff, &query_positions, in_place, lifting_log_size, carried)?;

    // FriVerifier::decommit.
    let queries = fri_verifier.queries.take().expect("queries not sampled");
    fri_verifier.first_layer.proof = in_place.layer(None).map_err(|_| "proof bytes")?;
    let first_layer_sparse_eval = fri_verifier
        .first_layer
        .verify(&queries, fri_answers)
        .map_err(|_| "FRI first layer")?;
    fri_verifier.first_layer.proof = placeholder(fri_verifier.first_layer.proof.commitment);
    let sparse: usize = first_layer_sparse_eval.subset_evals.iter().map(Vec::len).sum();
    state(alphas + FELT * sparse + POSITION * (queries.positions.len() + first_layer_sparse_eval.subset_domain_initial_indexes.len()));
    phase("fri_first_layer");
    let mut layer_queries = queries.fold(fri_verifier.params.fold_step);
    let mut layer_query_evals = first_layer_sparse_eval.fold_circle(
        fri_verifier.first_layer.folding_alpha,
        fri_verifier.first_layer.column_commitment_domain,
        fri_verifier.params.fold_step,
    );
    let n_inner = fri_verifier.inner_layers.len();
    state(FELT * n_inner + FELT * layer_query_evals.len() + POSITION * layer_queries.positions.len());
    phase("fri_fold_first");
    for j in 0..n_inner {
        let layer = &mut fri_verifier.inner_layers[j];
        layer.proof = in_place.layer(Some(j)).map_err(|_| "proof bytes")?;
        (layer_queries, layer_query_evals) =
            layer.verify_and_fold(layer_queries, layer_query_evals).map_err(|_| "FRI inner layer")?;
        layer.proof = placeholder(layer.proof.commitment);
        state(FELT * (n_inner - j - 1) + FELT * layer_query_evals.len() + POSITION * layer_queries.positions.len());
        phase(&format!("fri_inner_{j}"));
    }
    fri_verifier.decommit_last_layer(layer_queries, layer_query_evals).map_err(|_| "FRI last layer")?;
    state(0);
    phase("fri_last_layer");
    Ok(())
}

/// `fri_answers` as upstream, with a phase log per batch of `ANSWER_BATCH` queries.
#[inline(never)]
fn answers<MC: MerkleChannel>(
    cs: &CommitmentSchemeVerifier<MC>,
    samples: TreeVec<Vec<Vec<PointSample>>>,
    random_coeff: SecureField,
    query_positions: &[usize],
    in_place: &InPlace<'_>,
    lifting_log_size: u32,
    carried: usize,
) -> Result<Vec<SecureField>, &'static str> {
    let column_log_sizes = cs.trees.as_ref().map(|tree| tree.column_log_sizes.clone());
    let columns = in_place.all_columns().collect::<Vec<_>>();
    assert!(columns.iter().all(|&&(_, queries_per_col)| queries_per_col == query_positions.len()));
    let samples_with_randomness = build_samples_with_randomness_and_periodicity(
        &samples,
        column_log_sizes.0.into_iter().map(|x| x.into_iter()).collect(),
        lifting_log_size,
        random_coeff,
    );
    let sample_batches =
        ColumnSampleBatch::new_vec(&samples_with_randomness.iter().flatten().collect::<Vec<_>>());
    let lifting_domain = CanonicCoset::new(lifting_log_size).circle_domain();
    let quotient_constants = quotient_constants(&sample_batches);
    state(carried);
    phase("fri_answers_setup");
    let mut res = Vec::with_capacity(query_positions.len());
    for (idx, position) in query_positions.iter().enumerate() {
        let queried_values_at_row = columns.iter().map(|&&(offset, _)| in_place.value(offset, idx)).collect::<Vec<_>>();
        let domain_point = lifting_domain.at(bit_reverse_index(*position, lifting_log_size));
        res.push(accumulate_row_quotients(&sample_batches, &queried_values_at_row, &quotient_constants, domain_point));
        if (idx + 1) % ANSWER_BATCH == 0 || idx + 1 == query_positions.len() {
            state(carried + FELT * res.len());
            phase(&format!("fri_answers_q{}", idx / ANSWER_BATCH * ANSWER_BATCH));
        }
    }
    Ok(res)
}

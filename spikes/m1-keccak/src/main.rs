//! Milestone 1 spike driver. Runs a Cairo program the way upstream's `stwo_run_and_prove` does,
//! proves it with the chosen Merkle channel through `prove_cairo`, writes the proof as bincode,
//! verifies those bytes with upstream's `verify_cairo`, and prints the proof's shape.
//!
//! Usage: m1-driver <blake2s|keccak> <params.json> <out prefix> <program.json> [program_input.json]
//! Exits 1 if the proof does not verify.

use std::collections::{BTreeMap, HashSet};
use std::fmt::Display;
use std::fs::File;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use cairo_air::cairo_components::CairoComponents;
use cairo_air::relations::CommonLookupElements;
use cairo_air::utils::binary_serialize_to_file;
use cairo_air::verifier::verify_cairo;
use cairo_air::{CairoProof, CairoProofForRustVerifier};
use cairo_program_runner_lib::utils::{get_cairo_run_config, get_program};
use cairo_program_runner_lib::{ProgramInput, cairo_run_program};
use cairo_vm::types::layout_name::LayoutName;
use serde::Serialize;
use serde::de::DeserializeOwned;
use stwo::core::air::{Component, Components};
use stwo::core::channel::{Blake2sChannel, MerkleChannel};
use stwo::core::circle::CirclePoint;
use stwo::core::fields::qm31::SecureField;
use stwo::core::poly::circle::CanonicCoset;
use stwo::core::vcs_lifted::blake2_merkle::Blake2sMerkleChannel;
use stwo::core::vcs_lifted::keccak256_merkle::Keccak256MerkleChannel;
use stwo::core::vcs_lifted::merkle_hasher::MerkleHasherLifted;
use stwo::prover::CommitmentTreeProver;
use stwo::prover::backend::BackendForChannel;
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::mempool::BaseColumnPool;
use stwo::prover::poly::circle::PolyOps;
use stwo_cairo_adapter::ProverInput;
use stwo_cairo_adapter::adapter::adapt;
use stwo_cairo_prover::prover::{ProverParameters, prove_cairo, warm_pedersen_pp_trace};
use stwo_cairo_prover::witness::preprocessed_trace::gen_trace;

static LABEL: OnceLock<String> = OnceLock::new();

fn figure(name: &str, value: impl Display) {
    println!("FIGURE {}.{name} {value}", LABEL.get().unwrap());
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (channel, params, out, program, program_input) = match args.as_slice() {
        [channel, params, out, program, rest @ ..] => (channel, params, out, Some(program), rest.first()),
        [mode, params, out] if mode == "root" => (mode, params, out, None, None),
        _ => panic!(
            "usage: m1-driver <blake2s|keccak> <params.json> <out prefix> <program.json> [program_input.json]\n   or: m1-driver root <params.json> <label>"
        ),
    };
    LABEL.set(Path::new(out).file_name().unwrap().to_string_lossy().into_owned()).unwrap();
    // `prove_cairo` ignores `channel_hash`; the type parameter below picks the channel.
    let params: ProverParameters =
        serde_json::from_str(&std::fs::read_to_string(params).unwrap()).unwrap();

    let Some(program) = program else {
        print_root::<Keccak256MerkleChannel>("keccak", &params);
        print_root::<Blake2sMerkleChannel>("blake2s", &params);
        return;
    };
    let input = run(program, program_input);
    let verified = match channel.as_str() {
        "blake2s" => prove_and_check::<Blake2sMerkleChannel>(input, params, out),
        "keccak" => prove_and_check::<Keccak256MerkleChannel>(input, params, out),
        other => panic!("unknown channel {other}"),
    };
    if !verified {
        std::process::exit(1);
    }
}

/// Same run configuration as `crates/stwo_run_and_prove/src/lib.rs` at the pinned commit.
fn run(program: &str, program_input: Option<&String>) -> ProverInput {
    let config =
        get_cairo_run_config(&None, LayoutName::all_cairo_stwo, true, true, true, false).unwrap();
    let program = get_program(Path::new(program)).unwrap();
    let input = program_input.map(|p| ProgramInput::Path(PathBuf::from(p)));
    let runner = cairo_run_program(&program, input, config, None).unwrap();
    adapt(&runner).unwrap()
}

fn prove_and_check<MC: MerkleChannel>(input: ProverInput, params: ProverParameters, out: &str) -> bool
where
    SimdBackend: BackendForChannel<MC>,
    MC::H: Serialize + DeserializeOwned,
{
    let start = Instant::now();
    let proof: CairoProof<MC::H> = prove_cairo::<MC>(input, params).expect("prove_cairo failed");
    figure("prove_seconds", format!("{:.2}", start.elapsed().as_secs_f64()));
    let proof: CairoProofForRustVerifier<MC::H> = proof.into();

    // Aten reads plain bincode; upstream's `binary` format is the same bincode, bzip2-compressed.
    let bytes = bincode::serialize(&proof).unwrap();
    std::fs::write(format!("{out}.bincode"), &bytes).unwrap();
    figure("proof_bincode.bytes", bytes.len());
    binary_serialize_to_file(&proof, &File::create(format!("{out}.bin")).unwrap()).unwrap();
    figure("proof_binary.bytes", std::fs::metadata(format!("{out}.bin")).unwrap().len());
    print_shape(&proof);

    // Verify the bytes as written, not the in-memory proof. The verifier panics on some claim
    // checks, so a panic counts as a rejection.
    let decoded: CairoProofForRustVerifier<MC::H> = bincode::deserialize(&bytes).expect("bincode round trip of the proof failed");
    let start = Instant::now();
    let verdict = catch_unwind(AssertUnwindSafe(|| verify_cairo::<MC>(decoded)));
    figure("verify_seconds", format!("{:.3}", start.elapsed().as_secs_f64()));
    if let Ok(Err(e)) = &verdict {
        println!("verify_cairo error: {e:?}");
    }
    let verified = matches!(verdict, Ok(Ok(())));
    figure("verified", if verified { "yes" } else { "no" });
    verified
}

/// The preprocessed commitment computed without proving, as `prove_cairo` computes it under
/// `LiftingSizePolicy::Auto` (crates/prover/src/prover.rs:134-185 at the pinned commit).
fn print_root<MC: MerkleChannel>(name: &str, params: &ProverParameters)
where
    SimdBackend: BackendForChannel<MC>,
{
    let start = Instant::now();
    let variant = params.preprocessed_trace_variant;
    let log_blowup = params.fri_params.log_blowup_factor;
    let lifting_log_size = variant.max_log_trace_size() + log_blowup;
    // prove_cairo forces the Pedersen table before building the trace (prover.rs:81-96, 120).
    warm_pedersen_pp_trace(variant);
    let twiddles = SimdBackend::precompute_twiddles(CanonicCoset::new(lifting_log_size).circle_domain().half_coset);
    let polys = SimdBackend::interpolate_columns(gen_trace(Arc::new(variant.to_preprocessed_trace())), &twiddles);
    let pool = BaseColumnPool::new();
    let tree = CommitmentTreeProver::<SimdBackend, MC>::new(polys, log_blowup, &twiddles, false, lifting_log_size, &pool);
    figure(&format!("{name}_root"), tree.commitment.root());
    figure(&format!("{name}_seconds"), format!("{:.2}", start.elapsed().as_secs_f64()));
    figure(&format!("{name}_lifting_log_size"), lifting_log_size);
}

fn bincode_bytes(value: &impl Serialize) -> u64 {
    bincode::serialized_size(value).unwrap()
}

fn print_shape<H: MerkleHasherLifted + Serialize>(p: &CairoProofForRustVerifier<H>) {
    let sp = &p.stark_proof;
    let fri = &sp.config.fri_params;
    figure("pow_bits", fri.pow_bits);
    figure("log_blowup_factor", fri.log_blowup_factor);
    figure("n_queries", fri.n_queries);
    figure("fold_step", fri.fold_step);
    figure("log_last_layer_degree_bound", fri.log_last_layer_degree_bound);
    figure("trace_lifting_log_size", sp.config.trace_lifting_log_size);
    figure("preprocessed_lifting_log_size", sp.config.preprocessed_lifting_log_size);
    figure(
        "components_enabled",
        p.claim.flatten_claim().component_enable_bits.iter().filter(|b| **b).count(),
    );

    // Column log sizes per tree, built as `verify_cairo_ex` builds them (preprocessed tree first).
    let mut log_sizes = p.claim.log_sizes();
    log_sizes.insert(0, p.preprocessed_trace_variant.to_preprocessed_trace().log_sizes());
    figure("trees", sp.commitments.len());
    for (i, sampled) in sp.sampled_values.iter().enumerate() {
        figure(&format!("tree{i}.proof_columns"), sampled.len());
        figure(&format!("tree{i}.sampled_values"), sampled.iter().map(Vec::len).sum::<usize>());
        figure(&format!("tree{i}.queried_values"), sp.queried_values[i].iter().map(Vec::len).sum::<usize>());
        figure(&format!("tree{i}.decommitment_hashes"), sp.decommitments[i].hash_witness.len());
        if let Some(sizes) = log_sizes.get(i) {
            let mut counts = BTreeMap::new();
            sizes.iter().for_each(|s| *counts.entry(*s).or_insert(0usize) += 1);
            figure(&format!("tree{i}.claimed_columns"), sizes.len());
            figure(&format!("tree{i}.log_size_counts"), format!("{counts:?}"));
        }
    }

    let f = &sp.fri_proof;
    figure("fri.first_layer.witness", f.first_layer.fri_witness.len());
    figure("fri.first_layer.decommitment_hashes", f.first_layer.decommitment.hash_witness.len());
    figure("fri.inner_layers", f.inner_layers.len());
    figure("fri.inner_layers.witness", f.inner_layers.iter().map(|l| l.fri_witness.len()).sum::<usize>());
    figure(
        "fri.inner_layers.decommitment_hashes",
        f.inner_layers.iter().map(|l| l.decommitment.hash_witness.len()).sum::<usize>(),
    );
    figure("pow.interaction", p.interaction_pow);
    figure("pow.oods", sp.oods_proof_of_work);
    figure("pow.fri", f.proof_of_work);

    figure("tree0_root", sp.commitments[0]);

    // Mask points and constraints, from the components `verify_cairo_ex` builds. Lookup elements
    // do not change mask offsets, so any draw will do.
    let pp = p.preprocessed_trace_variant.to_preprocessed_trace();
    let ids = pp.ids();
    let lookup_elements = CommonLookupElements::draw(&mut Blake2sChannel::default());
    let cairo_components = CairoComponents::new(&p.claim, &lookup_elements, &p.interaction_claim, &ids);
    let components = Components { components: cairo_components.components(), n_preprocessed_columns: ids.len() };
    let composition_bound = components.composition_log_degree_bound();
    figure("n_constraints", components.components.iter().map(|c| c.n_constraints()).sum::<usize>());
    figure("composition_log_degree_bound", composition_bound);
    // As `verify_ex` sets it (crates/stwo/src/core/verifier.rs:47-69, COMPOSITION_LOG_SPLIT = 1).
    let blowup = sp.config.fri_params.log_blowup_factor;
    let max_log_degree_bound = sp.config.trace_lifting_log_size.max(composition_bound - 1 + blowup) - blowup;
    let mask = components.mask_points(CirclePoint::<SecureField>::get_point(1_234_567), max_log_degree_bound, false);
    let mut all_points = HashSet::new();
    for (i, tree) in mask.iter().enumerate() {
        let points: HashSet<_> = tree.iter().flatten().copied().collect();
        figure(&format!("tree{i}.mask_points"), tree.iter().map(Vec::len).sum::<usize>());
        figure(&format!("tree{i}.distinct_mask_points"), points.len());
        all_points.extend(points);
    }
    figure("distinct_mask_points_all_trees", all_points.len());

    figure("bytes.claim", bincode_bytes(&p.claim));
    figure("bytes.interaction_claim", bincode_bytes(&p.interaction_claim));
    figure("bytes.commitments", bincode_bytes(&sp.commitments));
    figure("bytes.sampled_values", bincode_bytes(&sp.sampled_values));
    figure("bytes.decommitments", bincode_bytes(&sp.decommitments));
    figure("bytes.queried_values", bincode_bytes(&sp.queried_values));
    figure("bytes.fri_proof", bincode_bytes(&sp.fri_proof));
    figure("bytes.fri_last_layer_poly", bincode_bytes(&f.last_layer_poly));
}

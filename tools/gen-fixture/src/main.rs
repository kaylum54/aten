use std::env;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use aten_verifier::{
    FIB_SEQUENCE_LENGTH, Statement, WideFibonacciStatement, bind_transcript, config_id,
};
use itertools::Itertools;
use num_traits::{One, Zero};
use serde::Serialize;
use stwo::core::air::Component;
use stwo::core::channel::{Channel, Keccak256Channel, MerkleChannel};
use stwo::core::circle::CirclePoint;
use stwo::core::fields::m31::BaseField;
use stwo::core::fields::qm31::{SECURE_EXTENSION_DEGREE, SecureField};
use stwo::core::fri::{FriLayerProof, FriParams, FriProof, FriVerificationError};
use stwo::core::pcs::quotients::{CommitmentSchemeProof, PointSample};
use stwo::core::pcs::utils::prepare_preprocessed_query_positions;
use stwo::core::pcs::{CommitmentSchemeVerifier, PcsConfig, TreeVec};
use stwo::core::poly::circle::CanonicCoset;
use stwo::core::poly::line::LinePoly;
use stwo::core::proof::StarkProof;
use stwo::core::proof_of_work::{GrindOps, OODS_POW_BITS};
use stwo::core::queries::{Queries, draw_queries};
use stwo::core::vcs_lifted::keccak256_merkle::{Keccak256MerkleChannel, Keccak256MerkleHasher};
use stwo::core::verifier::{PREPROCESSED_TRACE_IDX, VerificationError, verify};
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::backend::{BackendForChannel, Col, Column};
use stwo::prover::fri::{FriOps, squared_alpha_powers};
use stwo::prover::pcs::quotient_ops::compute_fri_quotients;
use stwo::prover::poly::circle::PolyOps;
use stwo::prover::secure_column::SecureColumnByCoords;
use stwo::prover::vcs_lifted::prover::MerkleProverLifted;
use stwo::prover::{CommitmentSchemeProver, ComponentProver, ComponentProvers, prove};
use stwo_constraint_framework::TraceLocationAllocator;
use stwo_examples::wide_fibonacci::{
    FibInput, WideFibonacciComponent, WideFibonacciEval, generate_trace,
};

#[derive(Debug, Serialize)]
struct FixtureMetadata {
    name: String,
    upstream_repo: &'static str,
    upstream_rev: &'static str,
    channel: &'static str,
    statement: &'static str,
    statement_id: String,
    config_id: String,
    transcript_bound: bool,
    constraint_broken: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    last_layer_broken: bool,
    fib_sequence_length: usize,
    log_n_instances: u32,
    oods_pow_bits: u32,
    pow_bits: u32,
    log_blowup_factor: u32,
    log_last_layer_degree_bound: u32,
    n_queries: usize,
    fold_step: u32,
    trace_lifting_log_size: u32,
    preprocessed_lifting_log_size: u32,
    security_bits: u32,
    proof_file: String,
    proof_bytes: usize,
}

fn generate_test_inputs(log_n_instances: u32) -> Vec<FibInput> {
    (0..1 << log_n_instances)
        .map(|i| FibInput {
            a: BaseField::one(),
            b: BaseField::from_u32_unchecked(i as u32),
        })
        .collect_vec()
}

struct Args {
    name: String,
    out_dir: PathBuf,
    log_n_instances: u32,
    fri_params: FriParams,
    skip_binding: bool,
    statement_id_override: Option<[u8; 32]>,
    break_constraint: bool,
    break_last_layer: bool,
}

fn parse_args() -> Args {
    let mut name = String::from("wide_fib_small");
    let mut out_dir = PathBuf::from("tests/fixtures");
    let mut log_n_instances: u32 = 4;
    let mut fri_params = FriParams::test_params();
    let mut skip_binding = false;
    let mut statement_id_override = None;
    let mut break_constraint = false;
    let mut break_last_layer = false;

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--preset" => {
                let preset = args.next().expect("missing value for --preset");
                match preset.as_str() {
                    "small" => {
                        name = String::from("wide_fib_small");
                        log_n_instances = 4;
                        fri_params = FriParams::test_params();
                    }
                    "cairo-log5" => {
                        name = String::from("wide_fib_cairo_log5");
                        log_n_instances = 5;
                        fri_params = FriParams::new(26, 0, 1, 70, 1);
                    }
                    "cairo-defaults" => {
                        name = String::from("wide_fib_cairo_defaults");
                        log_n_instances = 10;
                        fri_params = FriParams::new(26, 0, 1, 70, 1);
                    }
                    "cairo-log14" => {
                        name = String::from("wide_fib_cairo_log14");
                        log_n_instances = 14;
                        fri_params = FriParams::new(26, 0, 1, 70, 1);
                    }
                    other => panic!(
                        "unknown preset: {other} (expected 'small', 'cairo-log5', 'cairo-defaults', or 'cairo-log14')"
                    ),
                }
            }
            "--name" => name = args.next().expect("missing value for --name"),
            "--out-dir" => {
                out_dir = PathBuf::from(args.next().expect("missing value for --out-dir"))
            }
            "--log-n-instances" => {
                log_n_instances = args
                    .next()
                    .expect("missing value for --log-n-instances")
                    .parse()
                    .expect("invalid u32 for --log-n-instances");
            }
            "--pow-bits" => {
                fri_params.pow_bits = args
                    .next()
                    .expect("missing value for --pow-bits")
                    .parse()
                    .expect("invalid u32 for --pow-bits");
            }
            "--n-queries" => {
                fri_params.n_queries = args
                    .next()
                    .expect("missing value for --n-queries")
                    .parse()
                    .expect("invalid usize for --n-queries");
            }
            "--log-blowup" => {
                fri_params.log_blowup_factor = args
                    .next()
                    .expect("missing value for --log-blowup")
                    .parse()
                    .expect("invalid u32 for --log-blowup");
            }
            "--log-last-layer" => {
                fri_params.log_last_layer_degree_bound = args
                    .next()
                    .expect("missing value for --log-last-layer")
                    .parse()
                    .expect("invalid u32 for --log-last-layer");
            }
            "--fold-step" => {
                fri_params.fold_step = args
                    .next()
                    .expect("missing value for --fold-step")
                    .parse()
                    .expect("invalid u32 for --fold-step");
            }
            "--skip-binding" => {
                skip_binding = true;
            }
            "--wrong-statement-id" => {
                let mut wrong = [0u8; 32];
                wrong[0] = 0xff;
                statement_id_override = Some(wrong);
            }
            "--break-constraint" => {
                break_constraint = true;
            }
            "--break-last-layer" => {
                break_last_layer = true;
            }
            other => panic!("unknown argument: {other}"),
        }
    }

    Args {
        name,
        out_dir,
        log_n_instances,
        fri_params,
        skip_binding,
        statement_id_override,
        break_constraint,
        break_last_layer,
    }
}

/// Copy of upstream `stwo::prover::prove_ex` (`vendor/stwo/src/prover/mod.rs:39-135`)
/// with ONLY the prover's OODS self-check (`mod.rs:123-132`) removed, so `--break-constraint`
/// can produce a genuine proof for a false trace without modifying `vendor/stwo`.
fn prove_without_self_check<B: BackendForChannel<MC>, MC: MerkleChannel>(
    components: &[&dyn ComponentProver<B>],
    channel: &mut MC::C,
    mut commitment_scheme: CommitmentSchemeProver<'_, B, MC>,
) -> StarkProof<MC::H> {
    let n_preprocessed_columns = commitment_scheme.trees[PREPROCESSED_TRACE_IDX].polynomials.len();
    let component_provers = ComponentProvers {
        components: components.to_vec(),
        n_preprocessed_columns,
    };
    let trace = commitment_scheme.trace();

    let random_coeff = channel.draw_secure_felt();
    let composition_poly = component_provers.compute_composition_polynomial(
        random_coeff,
        &trace,
        commitment_scheme.twiddles,
        commitment_scheme.config.fri_params.log_blowup_factor,
    );

    let mut tree_builder = commitment_scheme.tree_builder();
    let (left_comp_poly_half, right_comp_poly_half) = composition_poly.split_at_mid();
    tree_builder.extend_polys(left_comp_poly_half.into_coordinate_polys());
    tree_builder.extend_polys(right_comp_poly_half.into_coordinate_polys());
    tree_builder.commit(channel);

    let oods_proof_of_work = B::grind(channel, OODS_POW_BITS);
    channel.mix_u64(oods_proof_of_work);
    let oods_point = CirclePoint::<SecureField>::get_random_point(channel);

    let lifting_log_size =
        commitment_scheme.trees.last().unwrap().commitment.layers.len() as u32 - 1;
    let max_log_degree_bound =
        lifting_log_size - commitment_scheme.config.fri_params.log_blowup_factor;

    let mut sample_points =
        component_provers
            .components()
            .mask_points(oods_point, max_log_degree_bound, false);
    sample_points.push(vec![vec![oods_point]; 2 * SECURE_EXTENSION_DEGREE]);

    let commitment_scheme_proof =
        commitment_scheme.prove_values(sample_points, channel, oods_proof_of_work);
    StarkProof(commitment_scheme_proof.proof)
}

fn compute_decommitment_positions_and_witness_evals<B: PolyOps>(
    column: &SecureColumnByCoords<B>,
    query_positions: &[usize],
    fold_step: u32,
) -> (Vec<usize>, Vec<SecureField>) {
    let mut decommitment_positions = Vec::new();
    let mut witness_evals = Vec::new();
    for subset_queries in query_positions.chunk_by(|a, b| a >> fold_step == b >> fold_step) {
        let subset_start = (subset_queries[0] >> fold_step) << fold_step;
        let subset_decommitment_positions = subset_start..subset_start + (1 << fold_step);
        let mut subset_queries_iter = subset_queries.iter().peekable();
        for position in subset_decommitment_positions {
            decommitment_positions.push(position);
            let eval = column.at(position);
            if subset_queries_iter.next_if_eq(&&position).is_none() {
                witness_evals.push(eval);
            }
        }
    }
    (decommitment_positions, witness_evals)
}

/// Builds a proof for an honest trace whose transcript, OODS check, proof of work, trace/comp
/// Merkle trees, and every FRI first/inner Merkle decommitment and fold are 100% consistent,
/// EXCEPT `last_layer_poly` has `+1` added to its constant coefficient before it is mixed into
/// the channel and before FRI PoW grinding. Every check passes until `decommit_last_layer`,
/// which rejects with `FriVerificationError::LastLayerEvaluationsInvalid`.
fn prove_with_bad_last_layer(
    components: &[&dyn ComponentProver<SimdBackend>],
    channel: &mut Keccak256Channel,
    mut commitment_scheme: CommitmentSchemeProver<'_, SimdBackend, Keccak256MerkleChannel>,
) -> StarkProof<Keccak256MerkleHasher> {
    let config = commitment_scheme.config;
    assert_eq!(
        config.fri_params.fold_step, 1,
        "--break-last-layer currently assumes fold_step == 1 (unpacked FRI leaves)"
    );

    let n_preprocessed_columns = commitment_scheme.trees[PREPROCESSED_TRACE_IDX]
        .polynomials
        .len();
    let component_provers = ComponentProvers {
        components: components.to_vec(),
        n_preprocessed_columns,
    };
    let trace = commitment_scheme.trace();

    let random_coeff = channel.draw_secure_felt();
    let composition_poly = component_provers.compute_composition_polynomial(
        random_coeff,
        &trace,
        commitment_scheme.twiddles,
        config.fri_params.log_blowup_factor,
    );

    let mut tree_builder = commitment_scheme.tree_builder();
    let (left_comp_poly_half, right_comp_poly_half) = composition_poly.split_at_mid();
    tree_builder.extend_polys(left_comp_poly_half.into_coordinate_polys());
    tree_builder.extend_polys(right_comp_poly_half.into_coordinate_polys());
    tree_builder.commit(channel);

    let oods_proof_of_work = SimdBackend::grind(channel, OODS_POW_BITS);
    channel.mix_u64(oods_proof_of_work);
    let oods_point = CirclePoint::<SecureField>::get_random_point(channel);

    let lifting_log_size =
        commitment_scheme.trees.last().unwrap().commitment.layers.len() as u32 - 1;
    let max_log_degree_bound = lifting_log_size - config.fri_params.log_blowup_factor;

    let mut sample_points =
        component_provers
            .components()
            .mask_points(oods_point, max_log_degree_bound, false);
    sample_points.push(vec![vec![oods_point]; 2 * SECURE_EXTENSION_DEGREE]);

    // Evaluate committed columns at OODS sample points.
    let weights_hash_map =
        commitment_scheme.build_weights_hash_map(&sample_points, lifting_log_size);
    let samples = commitment_scheme
        .polynomials()
        .zip_cols(&sample_points)
        .map_cols(|(poly, points)| {
            points
                .iter()
                .map(|&point| PointSample {
                    point,
                    value: poly.eval_at_point(
                        point.repeated_double(lifting_log_size - poly.evals.domain.log_size()),
                        Some(&weights_hash_map),
                    ),
                })
                .collect_vec()
        });
    let sampled_values = samples
        .as_cols_ref()
        .map_cols(|x| x.iter().map(|o| o.value).collect());
    channel.mix_felts(&sampled_values.clone().flatten_cols());

    let columns = commitment_scheme.evaluations();
    let quotients = compute_fri_quotients(
        &columns,
        &samples,
        channel.draw_secure_felt(),
        lifting_log_size,
        commitment_scheme.twiddles,
        config.fri_params.log_blowup_factor,
    );

    // FRI commit: first layer (honest).
    let first_log_size = quotients.values.len().ilog2();
    let first_merkle = MerkleProverLifted::<SimdBackend, Keccak256MerkleHasher>::commit(
        quotients.values.columns.iter().collect_vec(),
        first_log_size,
        0,
    );
    Keccak256MerkleChannel::mix_hash(channel, first_merkle.root());

    // FRI commit: inner layers (honest).
    let first_alpha = channel.draw_secure_felt();
    let mut layer_eval =
        SimdBackend::fold_circle_into_line(&quotients, first_alpha, commitment_scheme.twiddles);
    let mut line_log_size = layer_eval.domain().log_size();
    let last_layer_log_domain_size = config.fri_params.last_layer_domain_size().ilog2();
    assert!(line_log_size >= last_layer_log_domain_size);

    let mut inner_layers = Vec::new();
    while line_log_size > last_layer_log_domain_size {
        let fold_step = (line_log_size - last_layer_log_domain_size).min(config.fri_params.fold_step);
        let merkle = MerkleProverLifted::<SimdBackend, Keccak256MerkleHasher>::commit(
            layer_eval.values.columns.iter().collect_vec(),
            line_log_size,
            0,
        );
        Keccak256MerkleChannel::mix_hash(channel, merkle.root());
        let alpha = channel.draw_secure_felt();
        let alphas = squared_alpha_powers(alpha, fold_step);
        let next_eval = SimdBackend::fold_line(&layer_eval, &alphas, commitment_scheme.twiddles);
        inner_layers.push((layer_eval, merkle, fold_step));
        layer_eval = next_eval;
        line_log_size -= fold_step;
    }

    // FRI commit: perturb `last_layer_poly` by +1 BEFORE mixing into channel and grinding PoW.
    assert_eq!(layer_eval.len(), config.fri_params.last_layer_domain_size());
    let mut coeffs = layer_eval
        .to_cpu()
        .interpolate()
        .into_ordered_coefficients();
    let deg_bound = 1usize << config.fri_params.log_last_layer_degree_bound;
    let zeros = coeffs.split_off(deg_bound);
    assert!(zeros.iter().all(SecureField::is_zero));
    coeffs[0] += SecureField::one();
    let bad_last_layer_poly = LinePoly::from_ordered_coefficients(coeffs);
    channel.mix_felts(&bad_last_layer_poly);

    // Grind FRI PoW and sample queries against the perturbed transcript.
    let fri_pow = SimdBackend::grind(channel, config.fri_params.pow_bits);
    channel.mix_u64(fri_pow);
    let unsorted = draw_queries(channel, first_log_size, config.fri_params.n_queries);
    let queries = Queries::new(&unsorted, first_log_size);

    // Decommit FRI first layer & inner layers honestly on those queries.
    let (first_pos, first_wit) = compute_decommitment_positions_and_witness_evals(
        &quotients.values,
        &queries.positions,
        config.fri_params.fold_step,
    );
    let (_, first_decomm) =
        first_merkle.decommit(&first_pos, Vec::<&Col<SimdBackend, BaseField>>::new());
    let first_layer_proof = FriLayerProof {
        fri_witness: first_wit,
        decommitment: first_decomm.decommitment,
        commitment: first_merkle.root(),
    };

    let mut inner_proofs = Vec::with_capacity(inner_layers.len());
    let mut layer_queries = queries.fold(config.fri_params.fold_step);
    for (eval, merkle, fold_step) in inner_layers {
        let (pos, wit) = compute_decommitment_positions_and_witness_evals(
            &eval.values,
            &layer_queries.positions,
            fold_step,
        );
        let (_, decomm) = merkle.decommit(&pos, Vec::<&Col<SimdBackend, BaseField>>::new());
        inner_proofs.push(FriLayerProof {
            fri_witness: wit,
            decommitment: decomm.decommitment,
            commitment: merkle.root(),
        });
        layer_queries = layer_queries.fold(fold_step);
    }

    // Decommit trace & composition Merkle trees honestly on `queries.positions`.
    let pp_qpos = prepare_preprocessed_query_positions(
        &queries.positions,
        lifting_log_size,
        commitment_scheme.trees[0].commitment.layers.len() as u32 - 1,
    );
    let commitments = commitment_scheme.roots();
    let mut queried_values = Vec::with_capacity(commitment_scheme.trees.0.len());
    let mut decommitments = Vec::with_capacity(commitment_scheme.trees.0.len());
    for (i, tree) in commitment_scheme.trees.0.iter().enumerate() {
        let qpos = if i == 0 {
            pp_qpos.as_slice()
        } else {
            queries.positions.as_slice()
        };
        let eval_vec = tree.polynomials.iter().map(|p| &p.evals.values).collect_vec();
        let (vals, decomm) = tree.commitment.decommit(qpos, eval_vec);
        queried_values.push(vals);
        decommitments.push(decomm.decommitment);
    }

    StarkProof(CommitmentSchemeProof {
        commitments,
        sampled_values,
        decommitments: TreeVec(decommitments),
        queried_values: TreeVec(queried_values),
        fri_proof: FriProof {
            first_layer: first_layer_proof,
            inner_layers: inner_proofs,
            last_layer_poly: bad_last_layer_poly,
            proof_of_work: fri_pow,
        },
        config,
        oods_proof_of_work,
    })
}

fn main() {
    let args = parse_args();
    let statement = WideFibonacciStatement::new(args.log_n_instances)
        .expect("invalid log_n_instances for WideFibonacciStatement");
    let statement_id = args.statement_id_override.unwrap_or_else(|| statement.id());
    let config = PcsConfig {
        fri_params: args.fri_params,
        trace_lifting_log_size: args.log_n_instances + args.fri_params.log_blowup_factor,
        preprocessed_lifting_log_size: 0,
    };

    let t0 = Instant::now();
    let twiddles = SimdBackend::precompute_twiddles(
        CanonicCoset::new(args.log_n_instances + 1 + config.fri_params.log_blowup_factor)
            .circle_domain()
            .half_coset,
    );

    let prover_channel = &mut Keccak256Channel::default();
    if !args.skip_binding {
        bind_transcript(prover_channel, statement_id, config);
    }
    let mut commitment_scheme =
        CommitmentSchemeProver::<SimdBackend, Keccak256MerkleChannel>::new(config, &twiddles);

    let mut tree_builder = commitment_scheme.tree_builder();
    tree_builder.extend_evals(vec![]);
    tree_builder.commit(prover_channel);

    let mut trace = generate_trace::<FIB_SEQUENCE_LENGTH, SimdBackend>(&generate_test_inputs(
        args.log_n_instances,
    ));
    if args.break_constraint {
        // Break exactly one constraint in one row: alter the final column (`col[99]`) at
        // row 0 by +1 so only the final recurrence `col[99] == col[97]^2 + col[98]^2` fails
        // in row 0, while every other constraint and row remains satisfied.
        let last_col = FIB_SEQUENCE_LENGTH - 1;
        let orig = trace[last_col].values.at(0);
        trace[last_col].values.set(0, orig + BaseField::one());
    }
    let mut tree_builder = commitment_scheme.tree_builder();
    tree_builder.extend_evals(trace);
    tree_builder.commit(prover_channel);

    let component = WideFibonacciComponent::new(
        &mut TraceLocationAllocator::default(),
        WideFibonacciEval::<FIB_SEQUENCE_LENGTH> {
            log_n_rows: args.log_n_instances,
        },
        SecureField::zero(),
    );

    let proof = if args.break_last_layer {
        prove_with_bad_last_layer(&[&component], prover_channel, commitment_scheme)
    } else if args.break_constraint {
        prove_without_self_check::<SimdBackend, Keccak256MerkleChannel>(
            &[&component],
            prover_channel,
            commitment_scheme,
        )
    } else {
        prove::<SimdBackend, Keccak256MerkleChannel>(
            &[&component],
            prover_channel,
            commitment_scheme,
        )
        .expect("proving wide_fibonacci with Keccak256MerkleChannel failed")
    };
    let prove_elapsed = t0.elapsed();

    let proof_bytes = bincode::serialize(&proof).expect("bincode serialization failed");

    // Verify natively under the same binding before writing.
    let t_ver = Instant::now();
    let decoded_proof = bincode::deserialize(&proof_bytes).expect("bincode deserialization failed");
    let verifier_channel = &mut Keccak256Channel::default();
    if !args.skip_binding {
        bind_transcript(verifier_channel, statement_id, config);
    }
    let verifier_scheme = &mut CommitmentSchemeVerifier::<Keccak256MerkleChannel>::new(config);
    let sizes = component.trace_log_degree_bounds();
    verifier_scheme.commit(proof.commitments[0], &sizes[0], verifier_channel);
    verifier_scheme.commit(proof.commitments[1], &sizes[1], verifier_channel);
    let verify_res = verify(&[&component], verifier_channel, verifier_scheme, decoded_proof);
    if args.break_last_layer {
        println!(
            "Raw upstream verify on bad-last-layer proof returned: {:?}",
            verify_res
        );
        assert!(
            matches!(
                verify_res,
                Err(VerificationError::Fri(
                    FriVerificationError::LastLayerEvaluationsInvalid
                ))
            ),
            "bad-last-layer proof must fail specifically at LastLayerEvaluationsInvalid, got {:?}",
            verify_res
        );
    } else if args.break_constraint {
        println!(
            "Raw upstream verify on broken-constraint proof returned: {:?}",
            verify_res
        );
        assert!(
            verify_res.is_err(),
            "broken-constraint proof was unexpectedly accepted by raw upstream verify!"
        );
    } else {
        verify_res.expect("native verification failed on freshly generated proof");
    }
    let verify_elapsed = t_ver.elapsed();

    fs::create_dir_all(&args.out_dir).expect("failed to create output directory");
    let proof_file_name = format!("{}.bincode", args.name);
    let meta_file_name = format!("{}.json", args.name);
    let proof_path = args.out_dir.join(&proof_file_name);
    let meta_path = args.out_dir.join(&meta_file_name);

    fs::write(&proof_path, &proof_bytes).expect("failed to write proof file");

    let metadata = FixtureMetadata {
        name: args.name.clone(),
        upstream_repo: "https://github.com/starkware-libs/proving",
        upstream_rev: "303c0167b2cfaab57d1e4eb9e22bb76b605a6e28",
        channel: "Keccak256MerkleChannel",
        statement: "WideFibonacci<100>",
        statement_id: hex::encode(statement_id),
        config_id: hex::encode(config_id(config)),
        transcript_bound: !args.skip_binding,
        constraint_broken: args.break_constraint,
        last_layer_broken: args.break_last_layer,
        fib_sequence_length: FIB_SEQUENCE_LENGTH,
        log_n_instances: args.log_n_instances,
        oods_pow_bits: OODS_POW_BITS,
        pow_bits: args.fri_params.pow_bits,
        log_blowup_factor: args.fri_params.log_blowup_factor,
        log_last_layer_degree_bound: args.fri_params.log_last_layer_degree_bound,
        n_queries: args.fri_params.n_queries,
        fold_step: args.fri_params.fold_step,
        trace_lifting_log_size: config.trace_lifting_log_size,
        preprocessed_lifting_log_size: config.preprocessed_lifting_log_size,
        security_bits: args.fri_params.security_bits(),
        proof_file: proof_file_name,
        proof_bytes: proof_bytes.len(),
    };
    let meta_json = serde_json::to_string_pretty(&metadata).expect("json serialization failed");
    fs::write(&meta_path, format!("{meta_json}\n")).expect("failed to write metadata file");

    println!(
        "Generated {} ({} bytes, bound={}, security_bits={}) in {:.2?} (native verify: {:.2?})",
        proof_path.display(),
        proof_bytes.len(),
        !args.skip_binding,
        metadata.security_bits,
        prove_elapsed,
        verify_elapsed,
    );
}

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
use stwo::core::fri::FriParams;
use stwo::core::pcs::{CommitmentSchemeVerifier, PcsConfig};
use stwo::core::poly::circle::CanonicCoset;
use stwo::core::proof::StarkProof;
use stwo::core::proof_of_work::OODS_POW_BITS;
use stwo::core::vcs_lifted::keccak256_merkle::Keccak256MerkleChannel;
use stwo::core::verifier::{PREPROCESSED_TRACE_IDX, verify};
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::backend::{BackendForChannel, Column};
use stwo::prover::poly::circle::PolyOps;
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
}

fn parse_args() -> Args {
    let mut name = String::from("wide_fib_small");
    let mut out_dir = PathBuf::from("tests/fixtures");
    let mut log_n_instances: u32 = 4;
    let mut fri_params = FriParams::test_params();
    let mut skip_binding = false;
    let mut statement_id_override = None;
    let mut break_constraint = false;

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

    let proof = if args.break_constraint {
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
    if args.break_constraint {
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

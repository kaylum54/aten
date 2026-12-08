//! Runs the m1-vm program (brief 1.1b step 1, verification without the constraint evaluation) in
//! LiteSVM on Keccak Cairo proofs, with the compute limit and heap raised. The host computes each
//! proof's `Layout` with upstream's own components. Before any figure it shows: natively, upstream
//! accepts the valid proof and rejects a copy with one sampled value changed; in the VM, the valid
//! proof runs to the end, and the tampered proof and the valid proof with a wrong constraint value
//! are both rejected. Exits 1 if any check fails.
//!
//! With route A's programs for a proof (`<label>=<proof>,<programs>`, brief 1.1b step 2), the program also
//! computes the constraint value itself, and a copy of the programs with one op changed must be rejected.
//!
//! Usage: m1-vm-harness <program.so> <build config> <label>=<proof.bincode>[,<programs.bincode>]...
//! Every figure line ends with the build config in brackets (steps.sh passes the cairo-air opt-level).

extern crate alloc;

#[path = "../../program/src/layout.rs"]
mod layout;
#[path = "../../program/src/interp.rs"]
mod interp;

use std::alloc::{GlobalAlloc, Layout as AllocLayout, System};
use std::fmt::Display;
use std::panic::catch_unwind;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use cairo_air::CairoProofForRustVerifier;
use cairo_air::cairo_components::CairoComponents;
use cairo_air::relations::CommonLookupElements;
use cairo_air::verifier::verify_cairo;
use layout::Layout;
use litesvm::LiteSVM;
use solana_account::Account;
use solana_address::Address;
use solana_compute_budget::compute_budget::ComputeBudget;
use solana_instruction::{AccountMeta, Instruction};
use solana_instruction_error::InstructionError;
use solana_keypair::Keypair;
use solana_message::Message;
use solana_native_token::LAMPORTS_PER_SOL;
use solana_signer::Signer;
use solana_transaction::Transaction;
use solana_transaction_error::TransactionError;
use stwo::core::air::Components;
use stwo::core::channel::{Channel, MerkleChannel};
use stwo::core::circle::CirclePoint;
use stwo::core::fields::m31::M31;
use stwo::core::fields::qm31::{SECURE_EXTENSION_DEGREE, SecureField};
use stwo::core::pcs::CommitmentSchemeVerifier;
use stwo::core::poly::circle::CanonicCoset;
use stwo::core::vcs_lifted::keccak256_merkle::{Keccak256MerkleChannel, Keccak256MerkleHasher};
use stwo::core::verifier::{COMPOSITION_LOG_SPLIT, PREPROCESSED_TRACE_IDX};

/// The program's codes (program/src/lib.rs): verification ran to the end and passed, or rejected.
const PASSED: &str = "custom_99";
const REJECTED: &str = "custom_1";
const CU_LIMIT: u64 = 100_000_000_000;
const HEAP_BYTES: u32 = 1 << 30;

// Counts the native run's heap, for when the VM cannot give the heap a proof needs.
struct Counting;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static COUNT: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: AllocLayout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            COUNT.fetch_add(1, Relaxed);
            let live = LIVE.fetch_add(layout.size(), Relaxed) + layout.size();
            PEAK.fetch_max(live, Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: AllocLayout) {
        unsafe { System.dealloc(ptr, layout) };
        LIVE.fetch_sub(layout.size(), Relaxed);
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

type MC = Keccak256MerkleChannel;
type Proof = CairoProofForRustVerifier<Keccak256MerkleHasher>;

/// Decodes and verifies with upstream's verifier and channel; returns (accepted, peak heap above
/// the starting level, allocations). A panic counts as a rejection.
fn native(bytes: &[u8]) -> (bool, usize, usize) {
    let base = LIVE.load(Relaxed);
    PEAK.store(base, Relaxed);
    let count = COUNT.load(Relaxed);
    let accepted = catch_unwind(|| {
        let proof: Proof = bincode::deserialize(bytes).expect("decode");
        verify_cairo::<MC>(proof).is_ok()
    })
    .unwrap_or(false);
    (accepted, PEAK.load(Relaxed) - base, COUNT.load(Relaxed) - count)
}

/// Route A's programs with the first component's first addition made a subtraction.
fn wrong_op(programs: &[u8]) -> Vec<u8> {
    let mut programs: Vec<(String, interp::Program)> = bincode::deserialize(programs).expect("decode programs");
    let op = programs[0].1.ops.iter_mut().find(|op| matches!(op, interp::Op::Add(..))).expect("an addition");
    if let interp::Op::Add(d, a, b) = *op {
        *op = interp::Op::Sub(d, a, b);
    }
    bincode::serialize(&programs).expect("encode programs")
}

/// The proof with its first sampled value of the base trace tree changed by one.
fn tamper(bytes: &[u8]) -> Vec<u8> {
    let mut proof: Proof = bincode::deserialize(bytes).expect("decode");
    let value = &mut proof.stark_proof.sampled_values[1][0][0];
    let mut limbs = value.to_m31_array();
    limbs[0] += M31::from_u32_unchecked(1);
    *value = SecureField::from_m31_array(limbs);
    bincode::serialize(&proof).expect("encode")
}

/// The proof's layout from upstream's components: the same channel steps as `verify_cairo_ex` up to
/// the OODS point (proof-of-work nonces mixed, not checked), then `Components`' own degree bound,
/// mask points and constraint value. Also returns whether the proof's composition value matches.
fn layout(bytes: &[u8]) -> (Layout, bool) {
    let proof: Proof = bincode::deserialize(bytes).expect("decode");
    let channel = &mut <MC as MerkleChannel>::C::default();
    channel.mix_felts(&[proof.channel_salt.into()]);
    let pcs_config = proof.stark_proof.config;
    pcs_config.fri_params.mix_into(channel);
    let cs = &mut CommitmentSchemeVerifier::<MC>::new(pcs_config);
    let preprocessed_trace = proof.preprocessed_trace_variant.to_preprocessed_trace();
    let mut log_sizes = proof.claim.log_sizes();
    log_sizes.insert(PREPROCESSED_TRACE_IDX, preprocessed_trace.log_sizes());
    cs.commit(proof.stark_proof.commitments[0], &log_sizes[0], channel);
    proof.claim.mix_into::<MC>(channel);
    cs.commit(proof.stark_proof.commitments[1], &log_sizes[1], channel);
    channel.mix_u64(proof.interaction_pow);
    let elements = CommonLookupElements::draw(channel);
    proof.interaction_claim.mix_into(channel);
    cs.commit(proof.stark_proof.commitments[2], &log_sizes[2], channel);
    let generator =
        CairoComponents::new(&proof.claim, &elements, &proof.interaction_claim, &preprocessed_trace.ids());
    let components = Components {
        components: generator.components(),
        n_preprocessed_columns: cs.trees[PREPROCESSED_TRACE_IDX].column_log_sizes.len(),
    };
    let bound = components.composition_log_degree_bound();
    let blowup = cs.config.fri_params.log_blowup_factor;
    let max_log_degree_bound =
        cs.config.trace_lifting_log_size.max(bound - COMPOSITION_LOG_SPLIT + blowup) - blowup;
    let random_coeff = channel.draw_secure_felt();
    cs.commit(
        *proof.stark_proof.commitments.last().unwrap(),
        &[max_log_degree_bound; 2 * SECURE_EXTENSION_DEGREE],
        channel,
    );
    channel.mix_u64(proof.stark_proof.oods_proof_of_work);
    let oods_point = CirclePoint::<SecureField>::get_random_point(channel);
    let mask = components.mask_points(oods_point, max_log_degree_bound, false);
    assert_eq!(mask.len(), 3, "trees in the components' mask");
    let step = CanonicCoset::new(max_log_degree_bound).step();
    // shortcut: offsets searched in -16..=16 (the AIR's are -1..=1); a larger one stops the run.
    let offset = |p: &CirclePoint<SecureField>| {
        (-16isize..=16).find(|&k| oods_point + step.mul_signed(k).into_ef() == *p).expect("mask offset")
    };
    let composition_eval = components.eval_composition_polynomial_at_point(
        oods_point,
        &proof.stark_proof.sampled_values,
        random_coeff,
        max_log_degree_bound,
    );
    let matches = proof.stark_proof.extract_composition_oods_eval(oods_point, max_log_degree_bound)
        == Some(composition_eval);
    let layout = Layout {
        composition_log_degree_bound: bound,
        mask_offsets: mask[1..]
            .iter()
            .map(|tree| tree.iter().map(|col| col.iter().map(offset).collect()).collect())
            .collect(),
        preprocessed_columns: mask[PREPROCESSED_TRACE_IDX]
            .iter()
            .enumerate()
            .filter(|(_, col)| !col.is_empty())
            .map(|(i, _)| i)
            .collect(),
        composition_eval,
    };
    (layout, matches)
}

struct Outcome {
    code: String,
    compute_units: u64,
    logs: Vec<String>,
}

fn run(program: &[u8], proof: &[u8], layout: &Layout, programs: Option<&[u8]>) -> Outcome {
    let mut budget = ComputeBudget::new_with_defaults(false);
    budget.compute_unit_limit = CU_LIMIT;
    budget.heap_size = HEAP_BYTES;
    let mut svm = LiteSVM::new().with_compute_budget(budget).with_log_bytes_limit(None);
    let payer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 10 * LAMPORTS_PER_SOL).unwrap();
    let program_id = Address::new_unique();
    svm.add_program(program_id, program).expect("add_program");
    let mut metas = vec![];
    let mut data = vec![proof.to_vec(), bincode::serialize(layout).expect("encode layout")];
    data.extend(programs.map(<[u8]>::to_vec));
    for data in data {
        let addr = Address::new_unique();
        svm.set_account(addr, Account { lamports: LAMPORTS_PER_SOL, data, owner: program_id, executable: false, rent_epoch: 0 })
            .expect("set_account");
        metas.push(AccountMeta::new_readonly(addr, false));
    }
    let ix = Instruction { program_id, accounts: metas, data: vec![] };
    let tx = Transaction::new(&[&payer], Message::new(&[ix], Some(&payer.pubkey())), svm.latest_blockhash());
    match svm.send_transaction(tx) {
        Ok(meta) => Outcome { code: "succeeded".into(), compute_units: meta.compute_units_consumed, logs: meta.logs },
        Err(failed) => Outcome {
            code: match failed.err {
                TransactionError::InstructionError(_, InstructionError::Custom(c)) => format!("custom_{c}"),
                other => format!("{other:?}").replace(' ', "_"),
            },
            compute_units: failed.meta.compute_units_consumed,
            logs: failed.meta.logs,
        },
    }
}

/// `Program log: phase: <name> live=<bytes> peak=<bytes>` then `Program consumption: <N> units
/// remaining`, as tests/vm-tests parses them, with an optional `Program log: state: <bytes>` before
/// the phase line. Returns each phase's name and its figure line: the units spent since the
/// previous phase, the heap's live bytes at its end, the peak of live bytes during it, and the
/// derived state it hands on.
fn phase_parts(logs: &[String]) -> Vec<(String, String)> {
    let mut points: Vec<(String, String, u64)> = Vec::new();
    let (mut pending, mut state) = (None, None);
    for line in logs {
        if let Some(rest) = line.strip_prefix("Program log: state: ") {
            state = Some(rest.to_string());
        } else if let Some(rest) = line.strip_prefix("Program log: phase: ") {
            pending = Some(rest.to_string());
        } else if let Some(rest) = line.strip_prefix("Program consumption: ") {
            if let (Some(phase), Some(Ok(left))) = (pending.take(), rest.split_whitespace().next().map(str::parse::<u64>)) {
                let (name, heap) = phase.split_once(' ').unwrap_or((&phase, ""));
                let detail = match state.take() {
                    Some(bytes) => format!("{heap} state={bytes}"),
                    None => heap.to_string(),
                };
                points.push((name.to_string(), detail, left));
            }
        }
    }
    points.windows(2).map(|w| (w[1].0.clone(), format!("cu={} {}", w[0].2.saturating_sub(w[1].2), w[1].1))).collect()
}

fn serialized<T: serde::Serialize>(value: &T) -> u64 {
    bincode::serialized_size(value).expect("size")
}

/// The bytes of proof (bincode) each part of `verify_values` reads, named as the program's phases.
fn part_proof_bytes(bytes: &[u8]) -> Vec<(String, u64)> {
    let proof: Proof = bincode::deserialize(bytes).expect("decode");
    let p = &proof.stark_proof;
    let fri = &p.fri_proof;
    let mut parts = vec![
        ("values_mix".to_string(), serialized(&p.sampled_values)),
        (
            "fri_commit".to_string(),
            serialized(&fri.first_layer.commitment)
                + fri.inner_layers.iter().map(|layer| serialized(&layer.commitment)).sum::<u64>()
                + serialized(&fri.last_layer_poly),
        ),
        ("fri_pow_and_queries".to_string(), serialized(&fri.proof_of_work)),
    ];
    for i in 0..p.decommitments.len() {
        parts.push((format!("merkle_tree{i}"), serialized(&p.decommitments[i]) + serialized(&p.queried_values[i])));
    }
    parts.push(("fri_answers".to_string(), serialized(&p.sampled_values) + serialized(&p.queried_values)));
    parts.push((
        "fri_first_layer".to_string(),
        serialized(&fri.first_layer.fri_witness) + serialized(&fri.first_layer.decommitment),
    ));
    for (j, layer) in fri.inner_layers.iter().enumerate() {
        parts.push((format!("fri_inner_{j}"), serialized(&layer.fri_witness) + serialized(&layer.decommitment)));
    }
    parts.push(("fri_last_layer".to_string(), serialized(&fri.last_layer_poly)));
    parts
}

fn print_logs(label: &str, outcome: &Outcome) {
    for line in outcome.logs.iter().filter(|l| l.contains("heap:") || l.contains("rejected:") || l.contains("public memory")) {
        println!("{label}: {line}");
    }
}

fn print_tail(label: &str, outcome: &Outcome) {
    for line in outcome.logs.iter().rev().take(30).rev() {
        println!("{label} log: {line}");
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let program = std::fs::read(&args[1]).expect("read program");
    let config = &args[2];
    let figure = |name: String, value: &dyn Display| println!("FIGURE {name} {value} [{config}]");
    let verdict = |accepted: bool| if accepted { "accepted" } else { "rejected" };
    figure("vm_program.bytes".into(), &program.len());
    let mut failed = false;
    for spec in &args[3..] {
        let (label, paths) = spec.split_once('=').expect("label=path");
        let (path, programs_path) = paths.split_once(',').map_or((paths, None), |(a, b)| (a, Some(b)));
        let bytes = std::fs::read(path).expect("read proof");
        let programs = programs_path.map(|p| std::fs::read(p).expect("read programs"));
        let programs = programs.as_deref();
        figure(format!("{label}.proof_bytes"), &bytes.len());
        let tampered = tamper(&bytes);

        let (native_valid, peak, allocations) = native(&bytes);
        let (native_tampered, _, _) = native(&tampered);
        figure(format!("{label}.native.valid"), &verdict(native_valid));
        figure(format!("{label}.native.tampered"), &verdict(native_tampered));
        figure(format!("{label}.native.heap_peak_bytes"), &peak);
        figure(format!("{label}.native.allocations"), &allocations);

        let (good_layout, good_matches) = layout(&bytes);
        let (bad_layout, _) = layout(&tampered);
        let layout_bytes = bincode::serialize(&good_layout).expect("encode layout").len();
        figure(format!("{label}.layout.composition_matches"), &good_matches);
        figure(format!("{label}.layout.bytes"), &layout_bytes);
        figure(format!("{label}.layout.composition_log_degree_bound"), &good_layout.composition_log_degree_bound);
        for (i, tree) in good_layout.mask_offsets.iter().enumerate() {
            figure(format!("{label}.layout.tree{}_columns", i + 1), &tree.len());
            figure(format!("{label}.layout.tree{}_mask_points", i + 1), &tree.iter().map(Vec::len).sum::<usize>());
        }
        figure(format!("{label}.layout.preprocessed_columns_read"), &good_layout.preprocessed_columns.len());
        let mut wrong_value = good_layout.clone();
        wrong_value.composition_eval += SecureField::from_m31_array([1, 0, 0, 0].map(M31::from_u32_unchecked));

        let valid = run(&program, &bytes, &good_layout, programs);
        let bad = run(&program, &tampered, &bad_layout, programs);
        let wrong = run(&program, &bytes, &wrong_value, programs);
        let wrong_program = programs.map(|p| run(&program, &bytes, &good_layout, Some(&wrong_op(p))));
        figure(format!("{label}.vm.valid"), &format!("{} cu={}", valid.code, valid.compute_units));
        figure(format!("{label}.vm.tampered"), &format!("{} cu={}", bad.code, bad.compute_units));
        figure(format!("{label}.vm.wrong_constraint_value"), &format!("{} cu={}", wrong.code, wrong.compute_units));
        print_logs(&format!("{label}.vm.tampered"), &bad);
        print_logs(&format!("{label}.vm.wrong_constraint_value"), &wrong);
        if let Some(w) = &wrong_program {
            figure(format!("{label}.vm.wrong_route_a_program"), &format!("{} cu={}", w.code, w.compute_units));
            print_logs(&format!("{label}.vm.wrong_route_a_program"), w);
        }
        // Rejections must be the verifier's own, not a crash or a resource limit.
        let ok = native_valid
            && !native_tampered
            && good_matches
            && valid.code == PASSED
            && bad.code == REJECTED
            && wrong.code == REJECTED
            && wrong_program.as_ref().is_none_or(|w| w.code == REJECTED);
        figure(format!("{label}.selftest"), &if ok { "ok" } else { "failed" });
        if !ok {
            failed = true;
            print_tail(&format!("{label}.vm.valid"), &valid);
            print_tail(&format!("{label}.vm.tampered"), &bad);
            print_tail(&format!("{label}.vm.wrong_constraint_value"), &wrong);
            continue;
        }
        print_logs(&format!("{label}.vm.valid"), &valid);
        for (phase, detail) in phase_parts(&valid.logs) {
            figure(format!("{label}.part.{phase}"), &detail);
        }
        for (part, bytes) in part_proof_bytes(&bytes) {
            figure(format!("{label}.proof_bytes.{part}"), &bytes);
        }
    }
    std::process::exit(i32::from(failed));
}

//! Runs the m1-vm program in LiteSVM on Keccak Cairo proofs (brief 1.1 step 2), with the compute
//! limit and heap raised. For each proof it first shows the verifier works in the VM: the valid
//! proof passes and a copy with one sampled value changed is rejected, natively and in the VM. Only
//! then does it print the per-part compute units. Exits 1 if any self-check fails.
//!
//! Usage: m1-vm-harness <program.so> <build config> <label>=<proof.bincode>...
//! Every figure line ends with the build config in brackets (steps.sh passes the cairo-air opt-level).

use std::alloc::{GlobalAlloc, Layout, System};
use std::fmt::Display;
use std::panic::catch_unwind;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use cairo_air::CairoProofForRustVerifier;
use cairo_air::verifier::verify_cairo;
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
use stwo::core::fields::m31::M31;
use stwo::core::fields::qm31::SecureField;
use stwo::core::vcs_lifted::keccak256_merkle::{Keccak256MerkleChannel, Keccak256MerkleHasher};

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
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            COUNT.fetch_add(1, Relaxed);
            let live = LIVE.fetch_add(layout.size(), Relaxed) + layout.size();
            PEAK.fetch_max(live, Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        LIVE.fetch_sub(layout.size(), Relaxed);
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

type Proof = CairoProofForRustVerifier<Keccak256MerkleHasher>;

/// Decodes and verifies with upstream's verifier and channel; returns (accepted, peak heap above
/// the starting level, allocations). A panic counts as a rejection.
fn native(bytes: &[u8]) -> (bool, usize, usize) {
    let base = LIVE.load(Relaxed);
    PEAK.store(base, Relaxed);
    let count = COUNT.load(Relaxed);
    let accepted = catch_unwind(|| {
        let proof: Proof = bincode::deserialize(bytes).expect("decode");
        verify_cairo::<Keccak256MerkleChannel>(proof).is_ok()
    })
    .unwrap_or(false);
    (accepted, PEAK.load(Relaxed) - base, COUNT.load(Relaxed) - count)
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

struct Outcome {
    code: String,
    compute_units: u64,
    logs: Vec<String>,
}

fn run(program: &[u8], proof: &[u8], tag: u8) -> Outcome {
    let mut budget = ComputeBudget::new_with_defaults(false);
    budget.compute_unit_limit = CU_LIMIT;
    budget.heap_size = HEAP_BYTES;
    let mut svm = LiteSVM::new().with_compute_budget(budget).with_log_bytes_limit(None);
    let payer = Keypair::new();
    svm.airdrop(&payer.pubkey(), 10 * LAMPORTS_PER_SOL).unwrap();
    let program_id = Address::new_unique();
    svm.add_program(program_id, program).expect("add_program");
    let proof_addr = Address::new_unique();
    svm.set_account(
        proof_addr,
        Account { lamports: LAMPORTS_PER_SOL, data: proof.to_vec(), owner: program_id, executable: false, rent_epoch: 0 },
    )
    .expect("set_account");
    let ix = Instruction {
        program_id,
        accounts: vec![AccountMeta::new_readonly(proof_addr, false)],
        data: vec![tag],
    };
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

/// `Program log: phase: <name>` then `Program consumption: <N> units remaining`, as
/// tests/vm-tests parses them; returns each phase with the units spent since the previous one.
fn phase_cus(logs: &[String]) -> Vec<(String, u64)> {
    let mut points: Vec<(String, u64)> = Vec::new();
    let mut pending = None;
    for line in logs {
        if let Some(rest) = line.strip_prefix("Program log: phase: ") {
            pending = Some(rest.to_string());
        } else if let Some(rest) = line.strip_prefix("Program consumption: ") {
            if let (Some(label), Some(Ok(left))) = (pending.take(), rest.split_whitespace().next().map(str::parse::<u64>)) {
                points.push((label, left));
            }
        }
    }
    points.windows(2).map(|w| (w[1].0.clone(), w[0].1.saturating_sub(w[1].1))).collect()
}

fn print_logs(label: &str, outcome: &Outcome) {
    for line in outcome.logs.iter().filter(|l| l.contains("heap:") || l.contains("rejected:") || l.contains("public memory") || l.contains("component ")) {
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
        let (label, path) = spec.split_once('=').expect("label=path");
        let bytes = std::fs::read(path).expect("read proof");
        figure(format!("{label}.proof_bytes"), &bytes.len());
        let tampered = tamper(&bytes);

        let (native_valid, peak, allocations) = native(&bytes);
        let (native_tampered, _, _) = native(&tampered);
        figure(format!("{label}.native.valid"), &verdict(native_valid));
        figure(format!("{label}.native.tampered"), &verdict(native_tampered));
        figure(format!("{label}.native.heap_peak_bytes"), &peak);
        figure(format!("{label}.native.allocations"), &allocations);

        let valid = run(&program, &bytes, 0);
        let bad = run(&program, &tampered, 0);
        figure(format!("{label}.vm.valid"), &format!("{} cu={}", valid.code, valid.compute_units));
        figure(format!("{label}.vm.tampered"), &format!("{} cu={}", bad.code, bad.compute_units));
        print_logs(&format!("{label}.vm.valid"), &valid);
        print_logs(&format!("{label}.vm.tampered"), &bad);
        // The tampered proof must reach upstream's own rejection, not a crash or a resource limit.
        let ok = native_valid && !native_tampered && valid.code == PASSED && bad.code == REJECTED;
        figure(format!("{label}.selftest"), &if ok { "ok" } else { "failed" });
        if !ok {
            failed = true;
            print_tail(&format!("{label}.vm.valid"), &valid);
            print_tail(&format!("{label}.vm.tampered"), &bad);
            continue;
        }

        let measured = run(&program, &bytes, 1);
        figure(format!("{label}.vm.measured"), &format!("{} cu={}", measured.code, measured.compute_units));
        print_logs(&format!("{label}.vm.measured"), &measured);
        if measured.code != PASSED {
            failed = true;
            print_tail(&format!("{label}.vm.measured"), &measured);
        }
        for (phase, cu) in phase_cus(&measured.logs) {
            figure(format!("{label}.cu.{phase}"), &cu);
        }
    }
    std::process::exit(i32::from(failed));
}

//! Milestone 1 spike (brief 1.1b step 1): upstream's Cairo verification without the constraint
//! evaluation, on SBF, with a copy of `aten-verifier`'s `sol_keccak256`-backed Keccak channel.
//! Measuring tool only: the constraint value comes from the host (`Layout`), so a pass proves
//! nothing, and every path returns an error, so it can never report a proof as accepted.
//!
//! Account 0 holds the proof as bincode, account 1 the host's `Layout` as bincode, and an optional
//! account 2 route A's programs (brief 1.1b step 2, `route_a.rs`).
//! `cairo-air` is built at the opt-level steps.sh reports.

extern crate alloc;

mod heap;
mod in_place;
pub mod interp;
mod public_logup;
mod route_a;
pub mod layout;
mod syscall_keccak;
mod verify_core;

use in_place::next;
use layout::Layout;
use solana_account_info::{AccountInfo, next_account_info};
use solana_msg::msg;
use solana_program_error::{ProgramError, ProgramResult};
use solana_pubkey::Pubkey;
use syscall_keccak::{SolanaKeccak256Hasher, SolanaKeccak256MerkleChannel};
use verify_core::ProofParts;

/// Returned once verification has run to the end and passed; never a verdict.
pub const ERR_MEASURE_ONLY: u32 = 99;
/// Returned when verification returns an error.
pub const ERR_REJECTED: u32 = 1;

#[cfg(not(feature = "no-entrypoint"))]
solana_program_entrypoint::entrypoint!(process_instruction);

/// Logs a phase label, the heap's live bytes and the peak since the last phase, and the compute
/// units left, so the harness can take differences.
pub fn phase(label: &str) {
    let (live, peak) = heap::mark();
    msg!("phase: {} live={} peak={}", label, live, peak);
    #[cfg(target_os = "solana")]
    unsafe {
        solana_define_syscall::definitions::sol_log_compute_units_();
    }
}

/// Logs the bytes of derived state (values not in the proof) the next part needs; the harness
/// attaches it to the phase logged next.
pub fn state(bytes: usize) {
    msg!("state: {}", bytes);
}

pub fn process_instruction(
    _program_id: &Pubkey,
    accounts: &[AccountInfo],
    _instruction_data: &[u8],
) -> ProgramResult {
    let accounts = &mut accounts.iter();
    let proof_bytes = next_account_info(accounts)?.try_borrow_data()?;
    let layout_bytes = next_account_info(accounts)?.try_borrow_data()?;
    let route_a_bytes = next_account_info(accounts).ok().map(|a| a.try_borrow_data()).transpose()?;
    phase("start");
    // `CairoProofForRustVerifier` field by field, as bincode::deserialize reads a struct: its
    // fields in order, fixint encoding, trailing bytes allowed. The stark proof's large fields stay
    // in the account and are read in place by the part that needs them (in_place.rs).
    let bytes: &[u8] = &proof_bytes;
    let r = &mut &bytes[..];
    let claim = next(r)?;
    let interaction_pow = *next::<u64>(r)?;
    let interaction_claim = next(r)?;
    let (stark_proof, in_place) = in_place::walk::<SolanaKeccak256Hasher>(bytes, r)?;
    let proof = ProofParts {
        claim,
        interaction_pow,
        interaction_claim,
        stark_proof,
        channel_salt: *next::<u32>(r)?,
        preprocessed_trace_variant: *next(r)?,
        in_place,
        route_a: route_a_bytes.as_ref().map(|b| &***b),
    };
    phase("decode");
    let layout: Layout = *next(&mut &layout_bytes[..])?;
    phase("decode_layout");
    let verified = verify_core::verify::<SolanaKeccak256MerkleChannel>(proof, layout)
        .map_err(|e| msg!("rejected: {}", e))
        .is_ok();
    phase("end");
    heap::log_stats();
    Err(ProgramError::Custom(if verified { ERR_MEASURE_ONLY } else { ERR_REJECTED }))
}

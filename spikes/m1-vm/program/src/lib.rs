//! Milestone 1 spike (brief 1.1b step 1): upstream's Cairo verification without the constraint
//! evaluation, on SBF, with a copy of `aten-verifier`'s `sol_keccak256`-backed Keccak channel.
//! Measuring tool only: the constraint value comes from the host (`Layout`), so a pass proves
//! nothing, and every path returns an error, so it can never report a proof as accepted.
//!
//! Account 0 holds the proof as bincode, account 1 the host's `Layout` as bincode.
//! `cairo-air` is built at the opt-level steps.sh reports.

extern crate alloc;

mod heap;
pub mod layout;
mod syscall_keccak;
mod verify_core;

use alloc::boxed::Box;

use bincode::Options;
use layout::Layout;
use serde::{Deserialize, Deserializer};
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

/// The next value from the proof bytes, on the heap; not inlined, so each type decodes in its own frame.
#[inline(never)]
fn next<'de, T: Deserialize<'de>, D: Deserializer<'de>>(de: D) -> Result<Box<T>, ProgramError> {
    T::deserialize(de).map(Box::new).map_err(|_| ProgramError::InvalidInstructionData)
}

pub fn process_instruction(
    _program_id: &Pubkey,
    accounts: &[AccountInfo],
    _instruction_data: &[u8],
) -> ProgramResult {
    let accounts = &mut accounts.iter();
    let proof_bytes = next_account_info(accounts)?.try_borrow_data()?;
    let layout_bytes = next_account_info(accounts)?.try_borrow_data()?;
    phase("start");
    // `CairoProofForRustVerifier` field by field, as bincode::deserialize reads a struct: its
    // fields in order, fixint encoding, trailing bytes allowed. Whole, it overran the frame.
    let de = &mut bincode::Deserializer::from_slice(
        &proof_bytes,
        bincode::DefaultOptions::new().with_fixint_encoding().allow_trailing_bytes(),
    );
    let proof = ProofParts::<SolanaKeccak256Hasher> {
        claim: next(&mut *de)?,
        interaction_pow: *next::<u64, _>(&mut *de)?,
        interaction_claim: next(&mut *de)?,
        stark_proof: next(&mut *de)?,
        channel_salt: *next::<u32, _>(&mut *de)?,
        preprocessed_trace_variant: *next(&mut *de)?,
    };
    phase("decode");
    let layout: Layout = bincode::deserialize(&layout_bytes).map_err(|_| ProgramError::InvalidInstructionData)?;
    phase("decode_layout");
    let verified = verify_core::verify::<SolanaKeccak256MerkleChannel>(proof, &layout)
        .map_err(|e| msg!("rejected: {}", e))
        .is_ok();
    phase("end");
    heap::log_stats();
    Err(ProgramError::Custom(if verified { ERR_MEASURE_ONLY } else { ERR_REJECTED }))
}

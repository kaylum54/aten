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

use cairo_air::CairoProofForRustVerifier;
use layout::Layout;
use solana_account_info::{AccountInfo, next_account_info};
use solana_msg::msg;
use solana_program_error::{ProgramError, ProgramResult};
use solana_pubkey::Pubkey;
use syscall_keccak::{SolanaKeccak256Hasher, SolanaKeccak256MerkleChannel};

/// Returned once verification has run to the end and passed; never a verdict.
pub const ERR_MEASURE_ONLY: u32 = 99;
/// Returned when verification returns an error.
pub const ERR_REJECTED: u32 = 1;

#[cfg(not(feature = "no-entrypoint"))]
solana_program_entrypoint::entrypoint!(process_instruction);

/// Logs a phase label and the compute units left, so the harness can take differences.
pub fn phase(label: &str) {
    msg!("phase: {}", label);
    #[cfg(target_os = "solana")]
    unsafe {
        solana_define_syscall::definitions::sol_log_compute_units_();
    }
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
    let proof: CairoProofForRustVerifier<SolanaKeccak256Hasher> =
        bincode::deserialize(&proof_bytes).map_err(|_| ProgramError::InvalidInstructionData)?;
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

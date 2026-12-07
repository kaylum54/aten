//! Milestone 1 spike (brief 1.1): upstream's Cairo verifier linked into an SBF program, with a copy
//! of `aten-verifier`'s `sol_keccak256`-backed Keccak channel. Measurement only: every path returns
//! an error, so it can never report a proof as accepted.
//!
//! Instruction data `[0]`: upstream's `verify_cairo_ex`, the accept/reject check.
//! Instruction data `[1]`: the same verification, copied with a compute-unit log between parts.
//! Account 0 holds the proof as bincode. `cairo-air` is built at `opt-level = "s"` (see steps.sh).

extern crate alloc;

mod heap;
mod measured;
mod syscall_keccak;

use cairo_air::CairoProofForRustVerifier;
use cairo_air::verifier::verify_cairo_ex;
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
    instruction_data: &[u8],
) -> ProgramResult {
    let proof_account = next_account_info(&mut accounts.iter())?;
    let proof_bytes = proof_account.try_borrow_data()?;
    phase("start");
    let proof: CairoProofForRustVerifier<SolanaKeccak256Hasher> =
        bincode::deserialize(&proof_bytes).map_err(|_| ProgramError::InvalidInstructionData)?;
    phase("decode");
    let verified = match instruction_data.first() {
        Some(1) => measured::verify::<SolanaKeccak256MerkleChannel>(proof).map_err(|e| msg!("rejected: {}", e)).is_ok(),
        _ => verify_cairo_ex::<SolanaKeccak256MerkleChannel>(proof, false).map_err(|e| msg!("rejected: {}", e)).is_ok(),
    };
    phase("end");
    heap::log_stats();
    Err(ProgramError::Custom(if verified { ERR_MEASURE_ONLY } else { ERR_REJECTED }))
}

//! Measurement-only Solana program for per-phase compute-unit profiling.
//!
//! Every instruction logs phase compute units and ALWAYS returns an error:
//! `ProgramError::Custom(ERR_PROFILE_ONLY)` once all phases complete, or a
//! verification error code if a phase fails. This program can never return
//! `Ok(())` and can never produce a proof verdict.

extern crate alloc;

mod heap;
pub mod profile;

use aten_verifier::StatementConfig;
use aten_verifier::syscall_keccak::SolanaKeccak256MerkleChannel;
use profile::profile_wide_fibonacci_phases;
use solana_account_info::{AccountInfo, next_account_info};
use solana_msg::msg;
use solana_program_error::{ProgramError, ProgramResult};
use solana_pubkey::Pubkey;
use stwo::core::vcs_lifted::keccak256_merkle::Keccak256MerkleChannel;

/// Always returned after profiling finishes; signals "profile only, no verdict".
pub const ERR_PROFILE_ONLY: u32 = 99;

#[cfg(not(feature = "no-entrypoint"))]
solana_program_entrypoint::entrypoint!(process_instruction);

#[inline]
fn log_phase_cu(label: &str) {
    msg!("phase: {}", label);
    #[cfg(target_os = "solana")]
    unsafe {
        solana_define_syscall::definitions::sol_log_compute_units_();
    }
}

/// Profiling instruction tag (always returns `Err`; never returns a passing verdict):
/// - `[0]`: profile `small` with upstream software Keccak.
/// - `[1]`: profile `cairo_defaults` with upstream software Keccak.
/// - `[2]`: profile `small` with `sol_keccak256` syscall Keccak.
/// - `[3]`: profile `cairo_defaults` with `sol_keccak256` syscall Keccak.
pub fn process_instruction(
    _program_id: &Pubkey,
    accounts: &[AccountInfo],
    instruction_data: &[u8],
) -> ProgramResult {
    let account_iter = &mut accounts.iter();
    let proof_account = next_account_info(account_iter)?;
    let proof_bytes = proof_account.try_borrow_data()?;

    let tag = instruction_data.first().copied().unwrap_or(0);
    let result = match tag {
        0 => profile_wide_fibonacci_phases::<Keccak256MerkleChannel, _>(
            &proof_bytes,
            StatementConfig::small(),
            log_phase_cu,
        ),
        1 => profile_wide_fibonacci_phases::<Keccak256MerkleChannel, _>(
            &proof_bytes,
            StatementConfig::cairo_defaults(),
            log_phase_cu,
        ),
        2 => profile_wide_fibonacci_phases::<SolanaKeccak256MerkleChannel, _>(
            &proof_bytes,
            StatementConfig::small(),
            log_phase_cu,
        ),
        3 => profile_wide_fibonacci_phases::<SolanaKeccak256MerkleChannel, _>(
            &proof_bytes,
            StatementConfig::cairo_defaults(),
            log_phase_cu,
        ),
        _ => return Err(ProgramError::InvalidInstructionData),
    };

    match result {
        Ok(_) => Err(ProgramError::Custom(ERR_PROFILE_ONLY)),
        Err(err) => {
            msg!("aten-profile error: {}", err);
            Err(ProgramError::Custom(4))
        }
    }
}

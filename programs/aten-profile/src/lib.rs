//! Measurement-only Solana program for per-phase compute-unit profiling.
//!
//! Every instruction logs phase compute units and ALWAYS returns an error:
//! `ProgramError::Custom(ERR_PROFILE_ONLY)` once all phases complete, or the
//! error's custom code if a phase fails. This program can never return `Ok(())`
//! and can never produce a proof verdict.

extern crate alloc;

mod heap;
pub mod profile;

use aten_verifier::syscall_keccak::SolanaKeccak256MerkleChannel;
use aten_verifier::{ProofShape, WideFibonacciStatement};
use profile::profile_phases;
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

/// Profiling instruction data: `[tag]` or `[tag, log_n_rows]` (always returns `Err`; never returns a verdict):
/// - `tag 0`: profile `SECURITY_TEST_SMALL` (`log_n_rows` default 4) with software Keccak.
/// - `tag 1`: profile `SECURITY_CAIRO_DEFAULT` (`log_n_rows` default 10) with software Keccak.
/// - `tag 2`: profile `SECURITY_TEST_SMALL` (`log_n_rows` default 4) with `sol_keccak256` syscall.
/// - `tag 3`: profile `SECURITY_CAIRO_DEFAULT` (`log_n_rows` default 10) with `sol_keccak256` syscall.
pub fn process_instruction(
    _program_id: &Pubkey,
    accounts: &[AccountInfo],
    instruction_data: &[u8],
) -> ProgramResult {
    let account_iter = &mut accounts.iter();
    let proof_account = next_account_info(account_iter)?;
    let proof_bytes = proof_account.try_borrow_data()?;

    let tag = instruction_data.first().copied().unwrap_or(0);
    let default_log_n = if tag == 0 || tag == 2 { 4u32 } else { 10u32 };
    let log_n_rows = instruction_data
        .get(1)
        .map(|&b| u32::from(b))
        .unwrap_or(default_log_n);

    let statement = WideFibonacciStatement::new(log_n_rows)
        .map_err(|err| ProgramError::Custom(err.error_code()))?;

    let result = match tag {
        0 => {
            let shape = ProofShape::for_test_small(&statement)
                .map_err(|e| ProgramError::Custom(e.error_code()))?;
            profile_phases::<Keccak256MerkleChannel, _, _>(
                &proof_bytes,
                &statement,
                &shape,
                log_phase_cu,
            )
        }
        1 => {
            let shape = ProofShape::for_default(&statement)
                .map_err(|e| ProgramError::Custom(e.error_code()))?;
            profile_phases::<Keccak256MerkleChannel, _, _>(
                &proof_bytes,
                &statement,
                &shape,
                log_phase_cu,
            )
        }
        2 => {
            let shape = ProofShape::for_test_small(&statement)
                .map_err(|e| ProgramError::Custom(e.error_code()))?;
            profile_phases::<SolanaKeccak256MerkleChannel, _, _>(
                &proof_bytes,
                &statement,
                &shape,
                log_phase_cu,
            )
        }
        3 => {
            let shape = ProofShape::for_default(&statement)
                .map_err(|e| ProgramError::Custom(e.error_code()))?;
            profile_phases::<SolanaKeccak256MerkleChannel, _, _>(
                &proof_bytes,
                &statement,
                &shape,
                log_phase_cu,
            )
        }
        _ => return Err(ProgramError::InvalidInstructionData),
    };

    #[cfg(target_os = "solana")]
    {
        let s = heap::stats();
        msg!(
            "aten-profile heap: peak_bump={} peak_live={} total_alloc={} count={}",
            s.peak_bump_bytes,
            s.peak_live_bytes,
            s.total_alloc_bytes,
            s.alloc_count
        );
    }

    match result {
        Ok(_) => Err(ProgramError::Custom(ERR_PROFILE_ONLY)),
        Err(err) => {
            msg!("aten-profile error ({}): {}", err.error_code(), err);
            Err(ProgramError::Custom(err.error_code()))
        }
    }
}

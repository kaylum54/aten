mod heap;

use aten_verifier::{
    StatementConfig, VerifierError, verify_wide_fibonacci, verify_wide_fibonacci_syscall,
};
use solana_account_info::{AccountInfo, next_account_info};
use solana_msg::msg;
use solana_program_entrypoint::entrypoint;
use solana_program_error::{ProgramError, ProgramResult};
use solana_pubkey::Pubkey;

/// Custom error codes returned by `aten-spike`.
pub const ERR_DECODE: u32 = 1;
pub const ERR_CONFIG_MISMATCH: u32 = 2;
pub const ERR_COMMITMENT_COUNT: u32 = 3;
pub const ERR_VERIFY: u32 = 4;

entrypoint!(process_instruction);

/// Instruction tag (every path runs full upstream `stwo::core::verifier::verify`):
/// - `[]` or `[0]`: verify `small` with upstream software Keccak.
/// - `[1]`: verify `cairo_defaults` with upstream software Keccak.
/// - `[2]`: verify `small` with `sol_keccak256` syscall Keccak.
/// - `[3]`: verify `cairo_defaults` with `sol_keccak256` syscall Keccak.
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
        0 => verify_wide_fibonacci(&proof_bytes, StatementConfig::small()),
        1 => verify_wide_fibonacci(&proof_bytes, StatementConfig::cairo_defaults()),
        2 => verify_wide_fibonacci_syscall(&proof_bytes, StatementConfig::small()),
        3 => verify_wide_fibonacci_syscall(&proof_bytes, StatementConfig::cairo_defaults()),
        _ => return Err(ProgramError::InvalidInstructionData),
    };

    #[cfg(target_os = "solana")]
    {
        let s = heap::stats();
        msg!(
            "aten-spike heap: peak_bump={} peak_live={} total_alloc={} count={}",
            s.peak_bump_bytes,
            s.peak_live_bytes,
            s.total_alloc_bytes,
            s.alloc_count
        );
    }

    result.map_err(|err| {
        msg!("aten-spike verification error: {}", err);
        map_error(&err)
    })
}

fn map_error(err: &VerifierError) -> ProgramError {
    match err {
        VerifierError::Decode(_) => ProgramError::Custom(ERR_DECODE),
        VerifierError::ConfigMismatch => ProgramError::Custom(ERR_CONFIG_MISMATCH),
        VerifierError::UnexpectedCommitmentCount(_) => ProgramError::Custom(ERR_COMMITMENT_COUNT),
        VerifierError::Verify(_) => ProgramError::Custom(ERR_VERIFY),
    }
}

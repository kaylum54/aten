mod heap;

use aten_verifier::profile::verify_wide_fibonacci_instrumented;
use aten_verifier::syscall_keccak::SolanaKeccak256MerkleChannel;
use aten_verifier::{
    StatementConfig, VerifierError, verify_wide_fibonacci, verify_wide_fibonacci_syscall,
};
use solana_account_info::{AccountInfo, next_account_info};
use solana_msg::msg;
use solana_program_entrypoint::entrypoint;
use solana_program_error::{ProgramError, ProgramResult};
use solana_pubkey::Pubkey;
use stwo::core::vcs_lifted::keccak256_merkle::Keccak256MerkleChannel;

entrypoint!(process_instruction);

#[inline]
fn log_phase_cu(label: &str) {
    msg!("phase: {}", label);
    #[cfg(target_os = "solana")]
    unsafe {
        solana_define_syscall::definitions::sol_log_compute_units_();
    }
}

/// Instruction tag (every path runs full verification and rejects invalid proofs):
/// - `[]` or `[0]`: verify `small` with upstream software Keccak.
/// - `[1]`: verify `cairo_defaults` with upstream software Keccak.
/// - `[2]`: verify `small` with `sol_keccak256` syscall Keccak.
/// - `[3]`: verify `cairo_defaults` with `sol_keccak256` syscall Keccak.
/// - `[4]`: verify `small` with upstream software Keccak + per-phase CU logging.
/// - `[5]`: verify `cairo_defaults` with upstream software Keccak + per-phase CU logging.
/// - `[6]`: verify `small` with `sol_keccak256` syscall Keccak + per-phase CU logging.
/// - `[7]`: verify `cairo_defaults` with `sol_keccak256` syscall Keccak + per-phase CU logging.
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
        4 => verify_wide_fibonacci_instrumented::<Keccak256MerkleChannel, _>(
            &proof_bytes,
            StatementConfig::small(),
            log_phase_cu,
        )
        .map(|_| ()),
        5 => verify_wide_fibonacci_instrumented::<Keccak256MerkleChannel, _>(
            &proof_bytes,
            StatementConfig::cairo_defaults(),
            log_phase_cu,
        )
        .map(|_| ()),
        6 => verify_wide_fibonacci_instrumented::<SolanaKeccak256MerkleChannel, _>(
            &proof_bytes,
            StatementConfig::small(),
            log_phase_cu,
        )
        .map(|_| ()),
        7 => verify_wide_fibonacci_instrumented::<SolanaKeccak256MerkleChannel, _>(
            &proof_bytes,
            StatementConfig::cairo_defaults(),
            log_phase_cu,
        )
        .map(|_| ()),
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
        VerifierError::Decode(_) => ProgramError::Custom(1),
        VerifierError::ConfigMismatch => ProgramError::Custom(2),
        VerifierError::UnexpectedCommitmentCount(_) => ProgramError::Custom(3),
        VerifierError::Verify(_) => ProgramError::Custom(4),
    }
}

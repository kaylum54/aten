mod heap;

use aten_verifier::{WideFibonacciStatement, verify_syscall};
use solana_account_info::{AccountInfo, next_account_info};
use solana_msg::msg;
use solana_program_entrypoint::entrypoint;
use solana_program_error::{ProgramError, ProgramResult};
use solana_pubkey::Pubkey;

// Compile-time prohibition against `test-params` feature unification (Review E finding 4).
const _: () = assert!(
    !aten_verifier::TEST_PARAMS_ENABLED,
    "programs/aten must never be built with aten-verifier/test-params enabled"
);

entrypoint!(process_instruction);

fn format_hex32<'a>(bytes: &[u8; 32], out: &'a mut [u8; 64]) -> &'a str {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (i, &b) in bytes.iter().enumerate() {
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0x0f) as usize];
    }
    // SAFETY: `HEX` contains only ASCII bytes.
    unsafe { core::str::from_utf8_unchecked(out) }
}

/// Single verification instruction using the `sol_keccak256` syscall hasher and
/// pinned `SECURITY_CAIRO_DEFAULT` (>= 96-bit security; `test-params` is never enabled).
///
/// Accounts:
///   0. `[]` Proof account holding raw proof bytes.
///
/// Instruction data:
///   - `[]` or `[log_n_rows]` (1 byte): selects `WideFibonacciStatement::new(log_n_rows)`
///     (default `10` when empty).
pub fn process_instruction(
    _program_id: &Pubkey,
    accounts: &[AccountInfo],
    instruction_data: &[u8],
) -> ProgramResult {
    let account_iter = &mut accounts.iter();
    let proof_account = next_account_info(account_iter)?;
    let proof_bytes = proof_account.try_borrow_data()?;

    let log_n_rows = match instruction_data {
        [] => 10u32,
        [b] => u32::from(*b),
        _ => return Err(ProgramError::InvalidInstructionData),
    };

    let statement = WideFibonacciStatement::new(log_n_rows)
        .map_err(|err| ProgramError::Custom(err.error_code()))?;

    let result = verify_syscall(&proof_bytes, &statement);

    #[cfg(target_os = "solana")]
    {
        let s = heap::stats();
        msg!(
            "aten heap: peak_bump={} peak_live={} total_alloc={} count={}",
            s.peak_bump_bytes,
            s.peak_live_bytes,
            s.total_alloc_bytes,
            s.alloc_count
        );
    }

    match result {
        Ok(verdict) => {
            let mut h_buf = [0u8; 64];
            let mut s_buf = [0u8; 64];
            let mut c_buf = [0u8; 64];
            msg!(
                "aten verdict: proof_hash={} statement_id={} config_id={}",
                format_hex32(verdict.proof_hash(), &mut h_buf),
                format_hex32(verdict.statement_id(), &mut s_buf),
                format_hex32(verdict.config_id(), &mut c_buf),
            );
            Ok(())
        }
        Err(err) => {
            msg!("aten verification error ({}): {}", err.error_code(), err);
            Err(ProgramError::Custom(err.error_code()))
        }
    }
}

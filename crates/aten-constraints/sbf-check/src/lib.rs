//! A small SBF program that links `aten-constraints` with every pinned program, so CI can run
//! `scripts/check-stack-frames.sh` on the interpreter as the program will build it. Not deployed.

use aten_constraints::{evaluate, Component, QM31};
use solana_account_info::AccountInfo;
use solana_program_error::{ProgramError, ProgramResult};
use solana_pubkey::Pubkey;

solana_program_entrypoint::entrypoint!(process_instruction);

pub fn process_instruction(_program_id: &Pubkey, _accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    // Every input from the instruction data, so nothing folds away at build time.
    let value = QM31::from_m31(u32::from(data.first().copied().unwrap_or(1))).ok_or(ProgramError::InvalidArgument)?;
    let mut acc = QM31::ZERO;
    for &component in Component::ALL {
        acc = evaluate(component, &mut |_| Some(value), value, value, acc).map_err(|_| ProgramError::InvalidArgument)?;
    }
    if acc == QM31::ZERO {
        return Err(ProgramError::Custom(0));
    }
    Ok(())
}

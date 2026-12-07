//! Milestone 1 spike (brief 1.1): upstream's Cairo verifier linked into an SBF program, with a copy
//! of `aten-verifier`'s `sol_keccak256`-backed Keccak channel. Measurement only: every path returns
//! an error, so it can never report a proof as accepted.

extern crate alloc;

mod syscall_keccak;

use cairo_air::CairoProofForRustVerifier;
use cairo_air::verifier::verify_cairo_ex;
use solana_account_info::{AccountInfo, next_account_info};
use solana_program_error::{ProgramError, ProgramResult};
use solana_pubkey::Pubkey;
use syscall_keccak::{SolanaKeccak256Hasher, SolanaKeccak256MerkleChannel};

/// Returned once verification has run to the end; never a verdict.
pub const ERR_MEASURE_ONLY: u32 = 99;

#[cfg(not(feature = "no-entrypoint"))]
solana_program_entrypoint::entrypoint!(process_instruction);

pub fn process_instruction(
    _program_id: &Pubkey,
    accounts: &[AccountInfo],
    _instruction_data: &[u8],
) -> ProgramResult {
    let proof_account = next_account_info(&mut accounts.iter())?;
    let proof_bytes = proof_account.try_borrow_data()?;
    let proof: CairoProofForRustVerifier<SolanaKeccak256Hasher> =
        bincode::deserialize(&proof_bytes).map_err(|_| ProgramError::InvalidInstructionData)?;
    verify_cairo_ex::<SolanaKeccak256MerkleChannel>(proof, false)
        .map_err(|_| ProgramError::Custom(1))?;
    Err(ProgramError::Custom(ERR_MEASURE_ONLY))
}

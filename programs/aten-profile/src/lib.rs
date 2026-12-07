//! Measurement-only Solana program for per-phase compute-unit profiling.
//!
//! Every instruction logs phase compute units and ALWAYS returns an error:
//! `ProgramError::Custom(ERR_PROFILE_ONLY)` once all phases complete, or the
//! error's custom code if a phase fails. This program can never return `Ok(())`
//! and can never produce a proof verdict.

extern crate alloc;

mod heap;
pub mod profile;
pub mod split_profile;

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

/// Profiling instruction data (always returns `Err`; never returns a verdict):
/// - `tag 0..=3`: whole-proof phase profiling (`[tag]` or `[tag, log_n_rows]`).
/// - `tag 10`: one-tx zero-allocation walk alone (`[10, log_n_rows]`, 1 account: proof).
/// - `tag 11`: transcript phase alone (`[11, log_n_rows]`, 2 accounts: proof, ctx).
/// - `tag 12`: out-of-domain check alone (`[12, log_n_rows]`, 2 accounts: proof, ctx).
/// - `tag 13`: single Merkle tree alone (`[13, log_n_rows, tree_idx]`, 2 accounts: proof, ctx).
/// - `tag 14`: `fri_answers` batch (`[14, log_n_rows, start_row, n_rows]`, 2 accounts: proof, ctx).
/// - `tag 15`: replay of `FriVerifier::commit` alone (`[15, log_n_rows]`, 2 accounts: proof, ctx).
/// - `tag 16`: first FRI layer alone (`[16, log_n_rows]`, 2 accounts: proof, ctx).
/// - `tag 17`: single inner FRI layer alone (`[17, log_n_rows, inner_idx]`, 2 accounts: proof, ctx).
/// - `tag 18`: last-layer check alone (`[18, log_n_rows]`, 2 accounts: proof, ctx).
/// - `tag 19`: split-path zero-alloc walk without one-tx decode budget (`[19, log_n_rows]`, 1 account: proof).
/// - `tag 20`: real `split::step_syscall` (`[20, log_n_rows, step_idx_lo, step_idx_hi]`, 2 accounts: proof, writable payload).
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
            profile_phases::<Keccak256MerkleChannel, _>(
                &proof_bytes,
                &statement,
                &shape,
                log_phase_cu,
            )
            .map(|_| ())
        }
        1 => {
            let shape = ProofShape::for_default(&statement)
                .map_err(|e| ProgramError::Custom(e.error_code()))?;
            profile_phases::<Keccak256MerkleChannel, _>(
                &proof_bytes,
                &statement,
                &shape,
                log_phase_cu,
            )
            .map(|_| ())
        }
        2 => {
            let shape = ProofShape::for_test_small(&statement)
                .map_err(|e| ProgramError::Custom(e.error_code()))?;
            profile_phases::<SolanaKeccak256MerkleChannel, _>(
                &proof_bytes,
                &statement,
                &shape,
                log_phase_cu,
            )
            .map(|_| ())
        }
        3 => {
            let shape = ProofShape::for_default(&statement)
                .map_err(|e| ProgramError::Custom(e.error_code()))?;
            profile_phases::<SolanaKeccak256MerkleChannel, _>(
                &proof_bytes,
                &statement,
                &shape,
                log_phase_cu,
            )
            .map(|_| ())
        }
        10 => {
            let shape = ProofShape::for_default(&statement)
                .map_err(|e| ProgramError::Custom(e.error_code()))?;
            split_profile::step_walk_one_tx(&proof_bytes, &shape, log_phase_cu)
        }
        11 => {
            let ctx_account = next_account_info(account_iter)?;
            let ctx_bytes = ctx_account.try_borrow_data()?;
            let shape = ProofShape::for_default(&statement)
                .map_err(|e| ProgramError::Custom(e.error_code()))?;
            split_profile::step_transcript(
                &proof_bytes,
                &ctx_bytes,
                &statement,
                &shape,
                log_phase_cu,
            )
        }
        12 => {
            let ctx_account = next_account_info(account_iter)?;
            let ctx_bytes = ctx_account.try_borrow_data()?;
            let shape = ProofShape::for_default(&statement)
                .map_err(|e| ProgramError::Custom(e.error_code()))?;
            split_profile::step_oods_check(
                &proof_bytes,
                &ctx_bytes,
                &statement,
                &shape,
                log_phase_cu,
            )
        }
        13 => {
            let ctx_account = next_account_info(account_iter)?;
            let ctx_bytes = ctx_account.try_borrow_data()?;
            let tree_idx = usize::from(*instruction_data.get(2).ok_or(ProgramError::InvalidInstructionData)?);
            let shape = ProofShape::for_default(&statement)
                .map_err(|e| ProgramError::Custom(e.error_code()))?;
            split_profile::step_merkle_tree(
                &proof_bytes,
                &ctx_bytes,
                &statement,
                &shape,
                tree_idx,
                log_phase_cu,
            )
        }
        14 => {
            let ctx_account = next_account_info(account_iter)?;
            let ctx_bytes = ctx_account.try_borrow_data()?;
            let start_row = usize::from(*instruction_data.get(2).ok_or(ProgramError::InvalidInstructionData)?);
            let n_rows = usize::from(*instruction_data.get(3).ok_or(ProgramError::InvalidInstructionData)?);
            let shape = ProofShape::for_default(&statement)
                .map_err(|e| ProgramError::Custom(e.error_code()))?;
            split_profile::step_fri_answers_batch(
                &proof_bytes,
                &ctx_bytes,
                &statement,
                &shape,
                start_row,
                n_rows,
                log_phase_cu,
            )
        }
        15 => {
            let ctx_account = next_account_info(account_iter)?;
            let ctx_bytes = ctx_account.try_borrow_data()?;
            let shape = ProofShape::for_default(&statement)
                .map_err(|e| ProgramError::Custom(e.error_code()))?;
            split_profile::step_fri_commit_replay(&proof_bytes, &ctx_bytes, &shape, log_phase_cu)
        }
        16 => {
            let ctx_account = next_account_info(account_iter)?;
            let ctx_bytes = ctx_account.try_borrow_data()?;
            let shape = ProofShape::for_default(&statement)
                .map_err(|e| ProgramError::Custom(e.error_code()))?;
            split_profile::step_fri_first_layer(&proof_bytes, &ctx_bytes, &shape, log_phase_cu)
        }
        17 => {
            let ctx_account = next_account_info(account_iter)?;
            let ctx_bytes = ctx_account.try_borrow_data()?;
            let inner_idx = usize::from(*instruction_data.get(2).ok_or(ProgramError::InvalidInstructionData)?);
            let shape = ProofShape::for_default(&statement)
                .map_err(|e| ProgramError::Custom(e.error_code()))?;
            split_profile::step_fri_inner_layer(
                &proof_bytes,
                &ctx_bytes,
                &shape,
                inner_idx,
                log_phase_cu,
            )
        }
        18 => {
            let ctx_account = next_account_info(account_iter)?;
            let ctx_bytes = ctx_account.try_borrow_data()?;
            let shape = ProofShape::for_default(&statement)
                .map_err(|e| ProgramError::Custom(e.error_code()))?;
            split_profile::step_fri_last_layer(&proof_bytes, &ctx_bytes, &shape, log_phase_cu)
        }
        19 => {
            let shape = ProofShape::for_default(&statement)
                .map_err(|e| ProgramError::Custom(e.error_code()))?;
            split_profile::step_walk_split_no_budget(&proof_bytes, &shape, log_phase_cu)
        }
        20 => {
            let payload_account = next_account_info(account_iter)?;
            let mut payload_bytes = payload_account.try_borrow_mut_data()?;
            let idx_lo = *instruction_data
                .get(2)
                .ok_or(ProgramError::InvalidInstructionData)?;
            let idx_hi = *instruction_data
                .get(3)
                .ok_or(ProgramError::InvalidInstructionData)?;
            let step_index = u16::from_le_bytes([idx_lo, idx_hi]);
            let plan = aten_verifier::split::plan(&statement)
                .map_err(|e| ProgramError::Custom(e.error_code()))?;
            aten_verifier::split::step_syscall(&plan, step_index, &proof_bytes, &mut payload_bytes)
                .map(|_| ())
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

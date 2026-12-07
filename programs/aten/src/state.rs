//! Split verification: a sealed proof verified step by step into a state account (D6, D9).

use aten_verifier::WideFibonacciStatement;
use aten_verifier::split::{self, Plan};
use aten_vstate::{Binding, StateError};
use solana_account_info::AccountInfo;
use solana_msg::msg;
use solana_program_error::{ProgramError, ProgramResult};
use solana_pubkey::Pubkey;

use crate::{
    ERR_BAD_INSTRUCTION_DATA, ERR_BAD_RECIPIENT, buf_err, custom, exact, format_hex32,
    require_owned, require_signer,
};

pub const BEGIN_VERIFY: u8 = 6;
pub const VERIFY_STEP: u8 = 7;
pub const CLOSE_STATE: u8 = 8;

/// The last step's verdict differs from the state's binding.
pub const ERR_VERDICT_MISMATCH: u32 = 220;
/// A step returned a verdict before the last step, or none on the last.
pub const ERR_STEP_RESULT: u32 = 221;

pub fn state_error_code(err: StateError) -> u32 {
    match err {
        StateError::NotZeroed => 300,
        StateError::BadLength => 301,
        StateError::BadTag => 302,
        StateError::BadVersion => 303,
        StateError::BadStatus => 304,
        StateError::BadStepCount => 305,
        StateError::WrongStepCount => 306,
        StateError::BadNextStep => 307,
        StateError::NotInProgress => 308,
        StateError::NotAccepted => 309,
        StateError::WrongStep => 310,
        StateError::WrongBinding => 311,
        StateError::WrongSigner => 312,
    }
}

fn state_err(err: StateError) -> ProgramError {
    custom(state_error_code(err))
}

/// `aten_vstate::step`'s error type: a state error or the step's own.
struct Fail(ProgramError);

impl From<StateError> for Fail {
    fn from(err: StateError) -> Self {
        Fail(state_err(err))
    }
}

/// The plan for `log_n_rows` and the exact length of a state account for it. Both come
/// from program constants and the statement, never from instruction data.
fn schedule(log_n_rows: u8) -> Result<(Plan<WideFibonacciStatement>, usize), ProgramError> {
    let statement = WideFibonacciStatement::new(u32::from(log_n_rows))
        .map_err(|err| custom(err.error_code()))?;
    let plan = split::plan(&statement).map_err(|err| custom(err.error_code()))?;
    let expected_len = aten_vstate::HEADER_LEN + plan.payload_len();
    Ok((plan, expected_len))
}

/// The binding as the accounts stand now: the buffer's address and sealed hash, and the plan's ids.
fn binding(buffer: &AccountInfo, sealed_hash: &[u8; 32], plan: &Plan<WideFibonacciStatement>) -> Binding {
    Binding {
        buffer: *buffer.key.as_array(),
        proof_hash: *sealed_hash,
        statement_id: plan.statement_id(),
        config_id: plan.config_id(),
    }
}

pub fn begin_verify(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let [state, buffer, creator] = exact::<3>(accounts)?;
    let log_n_rows = match data {
        [b] => *b,
        _ => return Err(custom(ERR_BAD_INSTRUCTION_DATA)),
    };
    require_owned(program_id, state)?;
    // The state's own signature: nobody else may begin an account its creator has not.
    require_signer(state)?;
    require_signer(creator)?;
    require_owned(program_id, buffer)?;
    let (plan, expected_len) = schedule(log_n_rows)?;
    let buffer_bytes = buffer.try_borrow_data()?;
    let (_, sealed_hash) = aten_buffer::sealed_proof(&buffer_bytes).map_err(buf_err)?;
    let binding = binding(buffer, sealed_hash, &plan);
    let mut bytes = state.try_borrow_mut_data()?;
    aten_vstate::begin(&mut bytes, expected_len, plan.n_steps(), creator.key.as_array(), &binding)
        .map_err(state_err)
}

/// Anyone may submit a step (D6). Only `aten_vstate::step` writes the counter and the status.
pub fn verify_step(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let [state, buffer] = exact::<2>(accounts)?;
    let (log_n_rows, index) = match data {
        [n, lo, hi] => (*n, u16::from_le_bytes([*lo, *hi])),
        _ => return Err(custom(ERR_BAD_INSTRUCTION_DATA)),
    };
    require_owned(program_id, state)?;
    require_owned(program_id, buffer)?;
    let (plan, expected_len) = schedule(log_n_rows)?;
    let n_steps = plan.n_steps();
    let buffer_bytes = buffer.try_borrow_data()?;
    let (proof, sealed_hash) = aten_buffer::sealed_proof(&buffer_bytes).map_err(buf_err)?;
    let binding = binding(buffer, sealed_hash, &plan);
    msg!("aten step {}/{}", index, n_steps);

    let mut bytes = state.try_borrow_mut_data()?;
    let mut verdict = None;
    let result = aten_vstate::step(&mut bytes, expected_len, n_steps, index, &binding, |body| {
        let out = split::step_syscall(&plan, index, proof, body).map_err(|err| {
            msg!("aten verification error ({}): {}", err.error_code(), err);
            Fail(custom(err.error_code()))
        })?;
        // `step` runs this only when index == next_step < n_steps, so `index + 1` cannot overflow.
        match (out, index + 1 == n_steps) {
            (Some(v), true) => {
                if v.proof_hash() != &binding.proof_hash
                    || v.statement_id() != &binding.statement_id
                    || v.config_id() != &binding.config_id
                {
                    return Err(Fail(custom(ERR_VERDICT_MISMATCH)));
                }
                verdict = Some(v);
                Ok(())
            }
            (None, false) => Ok(()),
            _ => Err(Fail(custom(ERR_STEP_RESULT))),
        }
    });

    #[cfg(target_os = "solana")]
    {
        let s = crate::heap::stats();
        msg!(
            "aten heap: peak_bump={} peak_live={} total_alloc={} count={}",
            s.peak_bump_bytes,
            s.peak_live_bytes,
            s.total_alloc_bytes,
            s.alloc_count
        );
    }

    // A failed step's body writes are reverted with the transaction (NOTES-0.4b rule 7).
    result.map_err(|Fail(err)| err)?;
    if let Some(v) = verdict {
        let mut st_buf = [0u8; 64];
        let mut b_buf = [0u8; 64];
        let mut h_buf = [0u8; 64];
        let mut s_buf = [0u8; 64];
        let mut c_buf = [0u8; 64];
        msg!(
            "aten accepted: state={} buffer={} proof_hash={} statement_id={} config_id={}",
            format_hex32(state.key.as_array(), &mut st_buf),
            format_hex32(buffer.key.as_array(), &mut b_buf),
            format_hex32(v.proof_hash(), &mut h_buf),
            format_hex32(v.statement_id(), &mut s_buf),
            format_hex32(v.config_id(), &mut c_buf),
        );
    }
    Ok(())
}

pub fn close_state(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let [state, creator, recipient] = exact::<3>(accounts)?;
    if !data.is_empty() {
        return Err(custom(ERR_BAD_INSTRUCTION_DATA));
    }
    require_owned(program_id, state)?;
    require_signer(creator)?;
    if recipient.key == state.key {
        return Err(custom(ERR_BAD_RECIPIENT));
    }
    let mut bytes = state.try_borrow_mut_data()?;
    aten_vstate::can_close(&bytes, creator.key.as_array()).map_err(state_err)?;
    bytes.fill(0);
    let amount = state.lamports();
    let credited = recipient
        .lamports()
        .checked_add(amount)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    **state.try_borrow_mut_lamports()? = 0;
    **recipient.try_borrow_mut_lamports()? = credited;
    Ok(())
}

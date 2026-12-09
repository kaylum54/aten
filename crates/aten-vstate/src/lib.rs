//! Rules for the account that holds a split verification's progress.
//!
//! The account data is a fixed header followed by a body that only the steps' `work`
//! reads and writes. The program passes two constants: `expected_len`, the whole
//! account's length, and `n_steps`, at least 1, which `begin` stores and every later
//! call must match. `step` and `accepted` validate the whole header first; `can_close`
//! checks only length, tag and creator. Every function changes nothing on error,
//! except that a failing `work` may have written the body (see `step`).
//!
//! The library sees bytes only. It cannot tell a structurally valid forged header
//! from a real one; only the program's ownership check can.
#![no_std]

/// Marks an account as a verification state.
pub const TAG: [u8; 8] = *b"ATENVST\0";
pub const VERSION: u8 = 1;

// Header layout. TAG_AT and CREATOR_AT are frozen across versions so that
// `can_close` works on accounts of any version.
pub const TAG_AT: usize = 0;
pub const VERSION_AT: usize = 8;
pub const STATUS_AT: usize = 9;
pub const NEXT_STEP_AT: usize = 10;
pub const N_STEPS_AT: usize = 12;
pub const CREATOR_AT: usize = 14;
pub const BUFFER_AT: usize = 46;
pub const PROOF_HASH_AT: usize = 78;
pub const STATEMENT_AT: usize = 110;
pub const CONFIG_AT: usize = 142;
pub const HEADER_LEN: usize = 174;

// Status bytes. A tagged account holds one of these two and nothing else.
const IN_PROGRESS: u8 = 1;
const ACCEPTED: u8 = 2;

/// What a state is bound to by `begin`. Every step must present equal values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Binding {
    /// Address of the proof buffer.
    pub buffer: [u8; 32],
    /// The buffer's sealed proof hash.
    pub proof_hash: [u8; 32],
    pub statement_id: [u8; 32],
    pub config_id: [u8; 32],
}

/// What an Accepted state records: the native verifier accepts the proof with this
/// hash for this statement and config. Only `accepted` makes one:
///
/// ```compile_fail
/// let v = aten_vstate::Verdict { proof_hash: [0; 32], statement_id: [0; 32], config_id: [0; 32] };
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verdict {
    proof_hash: [u8; 32],
    statement_id: [u8; 32],
    config_id: [u8; 32],
}

impl Verdict {
    pub fn proof_hash(&self) -> [u8; 32] {
        self.proof_hash
    }
    pub fn statement_id(&self) -> [u8; 32] {
        self.statement_id
    }
    pub fn config_id(&self) -> [u8; 32] {
        self.config_id
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateError {
    /// `begin` on an account that is not all zero.
    NotZeroed,
    /// The account is not `expected_len` bytes long, or has no body.
    BadLength,
    BadTag,
    BadVersion,
    /// The status byte is not InProgress or Accepted.
    BadStatus,
    /// `n_steps` is zero.
    BadStepCount,
    /// The stored `n_steps` differs from the one passed.
    WrongStepCount,
    /// `next_step` disagrees with the status and `n_steps`.
    BadNextStep,
    NotInProgress,
    NotAccepted,
    /// The step index is not `next_step`.
    WrongStep,
    /// A binding field differs from the stored one.
    WrongBinding,
    WrongSigner,
}

use StateError::*;

/// Validates length, tag, version, status, the stored `n_steps` and `next_step`.
/// Returns the status byte and `next_step`.
fn header(data: &[u8], expected_len: usize, n_steps: u16) -> Result<(u8, u16), StateError> {
    if data.len() != expected_len {
        return Err(BadLength);
    }
    if data.len() <= HEADER_LEN {
        return Err(BadLength);
    }
    if data[TAG_AT..VERSION_AT] != TAG {
        return Err(BadTag);
    }
    if data[VERSION_AT] != VERSION {
        return Err(BadVersion);
    }
    let status = data[STATUS_AT];
    if status != IN_PROGRESS && status != ACCEPTED {
        return Err(BadStatus);
    }
    if n_steps == 0 {
        return Err(BadStepCount);
    }
    let stored = u16::from_le_bytes([data[N_STEPS_AT], data[N_STEPS_AT + 1]]);
    if stored != n_steps {
        return Err(WrongStepCount);
    }
    let next = u16::from_le_bytes([data[NEXT_STEP_AT], data[NEXT_STEP_AT + 1]]);
    if status == IN_PROGRESS && next >= n_steps {
        return Err(BadNextStep);
    }
    if status == ACCEPTED && next != n_steps {
        return Err(BadNextStep);
    }
    Ok((status, next))
}

fn field(data: &[u8], at: usize) -> [u8; 32] {
    let mut f = [0; 32];
    f.copy_from_slice(&data[at..at + 32]);
    f
}

/// Writes a fresh header: InProgress, `next_step` 0, `n_steps`, the creator and the
/// binding. The account must be all zero, exactly `expected_len` bytes, and longer
/// than the header; `n_steps` must be at least 1.
pub fn begin(
    data: &mut [u8],
    expected_len: usize,
    n_steps: u16,
    creator: &[u8; 32],
    binding: &Binding,
) -> Result<(), StateError> {
    if data.iter().any(|&b| b != 0) {
        return Err(NotZeroed);
    }
    if data.len() != expected_len {
        return Err(BadLength);
    }
    if expected_len <= HEADER_LEN {
        return Err(BadLength);
    }
    if n_steps == 0 {
        return Err(BadStepCount);
    }
    data[TAG_AT..VERSION_AT].copy_from_slice(&TAG);
    data[VERSION_AT] = VERSION;
    data[STATUS_AT] = IN_PROGRESS;
    // next_step stays 0: the account was all zero.
    data[N_STEPS_AT..CREATOR_AT].copy_from_slice(&n_steps.to_le_bytes());
    data[CREATOR_AT..BUFFER_AT].copy_from_slice(creator);
    data[BUFFER_AT..PROOF_HASH_AT].copy_from_slice(&binding.buffer);
    data[PROOF_HASH_AT..STATEMENT_AT].copy_from_slice(&binding.proof_hash);
    data[STATEMENT_AT..CONFIG_AT].copy_from_slice(&binding.statement_id);
    data[CONFIG_AT..HEADER_LEN].copy_from_slice(&binding.config_id);
    Ok(())
}

/// Runs step `index`. Requires a valid header begun with this `n_steps`, InProgress,
/// `index == next_step` and `binding` equal to the stored binding in every field, then
/// calls `work` on the body. On `Ok` it sets `next_step` to `index + 1`, and the status
/// to Accepted when that equals `n_steps`. This is the only writer of `next_step` and
/// of Accepted.
///
/// `index < n_steps` follows from `index == next_step` and the header rule
/// `next_step < n_steps` while InProgress.
///
/// If `work` fails, `step` returns its error and leaves the header as it was, but
/// `work` may already have written to the body. The program must return that error
/// so the transaction reverts the body as well.
pub fn step<E: From<StateError>>(
    data: &mut [u8],
    expected_len: usize,
    n_steps: u16,
    index: u16,
    binding: &Binding,
    work: impl FnOnce(&mut [u8]) -> Result<(), E>,
) -> Result<(), E> {
    let (status, next) = header(data, expected_len, n_steps)?;
    if status != IN_PROGRESS {
        return Err(NotInProgress.into());
    }
    if index != next {
        return Err(WrongStep.into());
    }
    if data[BUFFER_AT..PROOF_HASH_AT] != binding.buffer {
        return Err(WrongBinding.into());
    }
    if data[PROOF_HASH_AT..STATEMENT_AT] != binding.proof_hash {
        return Err(WrongBinding.into());
    }
    if data[STATEMENT_AT..CONFIG_AT] != binding.statement_id {
        return Err(WrongBinding.into());
    }
    if data[CONFIG_AT..HEADER_LEN] != binding.config_id {
        return Err(WrongBinding.into());
    }
    work(&mut data[HEADER_LEN..])?;
    // Cannot overflow: index == next_step < n_steps <= u16::MAX.
    let next = index + 1;
    data[NEXT_STEP_AT..N_STEPS_AT].copy_from_slice(&next.to_le_bytes());
    if next == n_steps {
        data[STATUS_AT] = ACCEPTED;
    }
    Ok(())
}

/// The verdict of an Accepted state: the proof hash, statement id and config id it was bound to.
pub fn accepted(data: &[u8], expected_len: usize, n_steps: u16) -> Result<Verdict, StateError> {
    let (status, _) = header(data, expected_len, n_steps)?;
    if status != ACCEPTED {
        return Err(NotAccepted);
    }
    Ok(Verdict {
        proof_hash: field(data, PROOF_HASH_AT),
        statement_id: field(data, STATEMENT_AT),
        config_id: field(data, CONFIG_AT),
    })
}

/// The creator may close the state in any status, version or progress, so rent is
/// recoverable after an upgrade. Checks only length, tag and creator. The program
/// zeroes the account and returns the rent.
pub fn can_close(data: &[u8], signer: &[u8; 32]) -> Result<(), StateError> {
    if data.len() < HEADER_LEN {
        return Err(BadLength);
    }
    if data[TAG_AT..VERSION_AT] != TAG {
        return Err(BadTag);
    }
    if data[CREATOR_AT..BUFFER_AT] != signer[..] {
        return Err(WrongSigner);
    }
    Ok(())
}

mod cairo;
pub use cairo::*;

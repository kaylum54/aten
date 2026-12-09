//! Version 2 (Cairo) verification result account layout, writer, and consumer reader (D3).
//!
//! Version 2 keeps every version 1 header field at its exact offset (`0..174`),
//! including the frozen `TAG_AT` (`0`) and `CREATOR_AT` (`14`) offsets so `can_close`
//! works unchanged across versions, and appends `program_hash` (`174..206`) and
//! `output_hash` (`206..238`) for a fixed total length of `HEADER_LEN_V2 = 238` bytes.
//!
//! `read_accepted_cairo` depends on no Solana crates (only 32-byte keys and byte slices),
//! so any consumer program can depend on `aten-vstate` or copy the function directly.

use crate::{
    ACCEPTED, BUFFER_AT, CONFIG_AT, CREATOR_AT, HEADER_LEN, IN_PROGRESS, NEXT_STEP_AT, N_STEPS_AT,
    PROOF_HASH_AT, STATEMENT_AT, STATUS_AT, StateError, TAG, TAG_AT, VERSION_AT, Verdict, field,
};

/// Version byte for a Cairo verdict account (layout length `HEADER_LEN_V2 = 238`).
pub const VERSION_CAIRO: u8 = 2;

/// Offset of the 32-byte Cairo `program_hash` in a version 2 account.
pub const PROGRAM_HASH_AT: usize = HEADER_LEN;
/// Offset of the 32-byte Cairo `output_hash` in a version 2 account.
pub const OUTPUT_HASH_AT: usize = PROGRAM_HASH_AT + 32;
/// Exact total byte length of a version 2 (Cairo) verdict account.
pub const HEADER_LEN_V2: usize = OUTPUT_HASH_AT + 32;

/// What an accepted version 2 (Cairo) verdict account records.
///
/// Only [`read_accepted_cairo`] constructs a `CairoRecord`:
///
/// ```compile_fail
/// let r = aten_vstate::CairoRecord {
///     proof_hash: [0; 32],
///     config_id: [0; 32],
///     statement_id: [0; 32],
///     program_hash: [0; 32],
///     output_hash: [0; 32],
/// };
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CairoRecord {
    proof_hash: [u8; 32],
    config_id: [u8; 32],
    statement_id: [u8; 32],
    program_hash: [u8; 32],
    output_hash: [u8; 32],
}

impl CairoRecord {
    pub fn proof_hash(&self) -> [u8; 32] {
        self.proof_hash
    }

    pub fn config_id(&self) -> [u8; 32] {
        self.config_id
    }

    pub fn statement_id(&self) -> [u8; 32] {
        self.statement_id
    }

    pub fn program_hash(&self) -> [u8; 32] {
        self.program_hash
    }

    pub fn output_hash(&self) -> [u8; 32] {
        self.output_hash
    }
}

/// Refusal reasons returned by [`read_accepted_cairo`].
///
/// Kept separate from [`StateError`] so existing program match arms over
/// `StateError` remain exhaustive and unchanged until the program wires in v2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadError {
    /// The account owner does not equal the trusted Aten program id.
    WrongOwner,
    /// The account's tag bytes (`0..8`) are not `TAG` (`ATENVST\0`).
    BadTag,
    /// The account's version byte (`8`) is not `VERSION_CAIRO` (`2`).
    BadVersion,
    /// The account's byte length is not `HEADER_LEN_V2` (`238`), or is too short to inspect tag/version.
    BadLength,
    /// The account's status byte (`9`) is `InProgress`, not `Accepted`.
    NotAccepted,
    /// The account's status byte (`9`) is neither `InProgress` nor `Accepted`.
    BadStatus,
    /// The stored `n_steps` (`12..14`) is zero.
    BadStepCount,
    /// The stored `next_step` (`10..12`) does not equal `n_steps` on an Accepted account.
    BadNextStep,
}

/// Records an accepted Cairo verdict onto a fresh version 2 account in one step.
///
/// Preconditions (every violation returns a `StateError` and leaves `data` unchanged):
/// - `data` must be all zero (so a result account can never be written twice),
/// - `data.len()` must equal `HEADER_LEN_V2` (`238`),
/// - `n_steps` must be at least 1.
///
/// Writes `TAG`, `VERSION_CAIRO` (`2`), `ACCEPTED`, `next_step = n_steps`, `n_steps`,
/// `creator`, `buffer`, `verdict`'s `proof_hash`, `statement_id`, and `config_id`,
/// `program_hash`, and `output_hash`.
pub fn write_accepted_cairo(
    data: &mut [u8],
    n_steps: u16,
    creator: &[u8; 32],
    verdict: &Verdict,
    buffer: &[u8; 32],
    program_hash: &[u8; 32],
    output_hash: &[u8; 32],
) -> Result<(), StateError> {
    if data.iter().any(|&b| b != 0) {
        return Err(StateError::NotZeroed);
    }
    if data.len() != HEADER_LEN_V2 {
        return Err(StateError::BadLength);
    }
    if n_steps == 0 {
        return Err(StateError::BadStepCount);
    }
    data[TAG_AT..VERSION_AT].copy_from_slice(&TAG);
    data[VERSION_AT] = VERSION_CAIRO;
    data[STATUS_AT] = ACCEPTED;
    data[NEXT_STEP_AT..N_STEPS_AT].copy_from_slice(&n_steps.to_le_bytes());
    data[N_STEPS_AT..CREATOR_AT].copy_from_slice(&n_steps.to_le_bytes());
    data[CREATOR_AT..BUFFER_AT].copy_from_slice(creator);
    data[BUFFER_AT..PROOF_HASH_AT].copy_from_slice(buffer);
    data[PROOF_HASH_AT..STATEMENT_AT].copy_from_slice(&verdict.proof_hash());
    data[STATEMENT_AT..CONFIG_AT].copy_from_slice(&verdict.statement_id());
    data[CONFIG_AT..PROGRAM_HASH_AT].copy_from_slice(&verdict.config_id());
    data[PROGRAM_HASH_AT..OUTPUT_HASH_AT].copy_from_slice(program_hash);
    data[OUTPUT_HASH_AT..HEADER_LEN_V2].copy_from_slice(output_hash);
    Ok(())
}

/// Reads an accepted version 2 (Cairo) verdict from an account's owner and data.
///
/// Checks in order, returning a distinct [`ReadError`] for each failure and never panicking:
/// 1. `account_owner == aten_program_id` (`WrongOwner`),
/// 2. tag bytes `0..8` equal `TAG` (`BadTag`, or `BadLength` if fewer than 8 bytes),
/// 3. version byte `8` equals `VERSION_CAIRO` (`BadVersion`, or `BadLength` if fewer than 9 bytes);
///    the version byte decides the layout rather than guessing from the account length,
/// 4. exact length `account_data.len() == HEADER_LEN_V2` (`BadLength`),
/// 5. status byte `9` equals `ACCEPTED` (`NotAccepted` if `InProgress`, `BadStatus` otherwise),
/// 6. stored `n_steps >= 1` (`BadStepCount`) and `next_step == n_steps` (`BadNextStep`).
pub fn read_accepted_cairo(
    account_owner: &[u8; 32],
    account_data: &[u8],
    aten_program_id: &[u8; 32],
) -> Result<CairoRecord, ReadError> {
    if account_owner != aten_program_id {
        return Err(ReadError::WrongOwner);
    }
    let Some(tag) = account_data.get(TAG_AT..VERSION_AT) else {
        return Err(ReadError::BadLength);
    };
    if tag != TAG {
        return Err(ReadError::BadTag);
    }
    let Some(&version) = account_data.get(VERSION_AT) else {
        return Err(ReadError::BadLength);
    };
    if version != VERSION_CAIRO {
        return Err(ReadError::BadVersion);
    }
    if account_data.len() != HEADER_LEN_V2 {
        return Err(ReadError::BadLength);
    }
    let status = account_data[STATUS_AT];
    if status == IN_PROGRESS {
        return Err(ReadError::NotAccepted);
    }
    if status != ACCEPTED {
        return Err(ReadError::BadStatus);
    }
    let n_steps = u16::from_le_bytes([account_data[N_STEPS_AT], account_data[N_STEPS_AT + 1]]);
    if n_steps == 0 {
        return Err(ReadError::BadStepCount);
    }
    let next_step =
        u16::from_le_bytes([account_data[NEXT_STEP_AT], account_data[NEXT_STEP_AT + 1]]);
    if next_step != n_steps {
        return Err(ReadError::BadNextStep);
    }
    Ok(CairoRecord {
        proof_hash: field(account_data, PROOF_HASH_AT),
        config_id: field(account_data, CONFIG_AT),
        statement_id: field(account_data, STATEMENT_AT),
        program_hash: field(account_data, PROGRAM_HASH_AT),
        output_hash: field(account_data, OUTPUT_HASH_AT),
    })
}

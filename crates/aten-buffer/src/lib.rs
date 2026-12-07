//! Rules for the account a proof is uploaded into before it is verified.
//!
//! The account data is a fixed header followed by `total_len` proof bytes.
//! Every function validates the header first and changes nothing on error.
#![no_std]

/// Marks an account as a proof buffer.
pub const TAG: [u8; 8] = *b"ATENBUF\0";
pub const VERSION: u8 = 1;
/// Largest proof the buffer accepts: 2 MiB, where InitBuffer's word scan and Seal's hash each still fit one transaction (`upload_measurements` in tests/vm-tests/tests/upload_vm.rs).
pub const MAX_PROOF_LEN: u32 = 2_097_152;

// Header layout.
pub const TAG_AT: usize = 0;
pub const VERSION_AT: usize = 8;
pub const STATE_AT: usize = 9;
pub const AUTHORITY_AT: usize = 10;
pub const TOTAL_LEN_AT: usize = 42;
pub const HASH_AT: usize = 46;
pub const HEADER_LEN: usize = 78;

/// The state byte. A tagged account is always `Open` or `Sealed`;
/// `Uninitialized` names the all-zero account before `init`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Uninitialized = 0,
    Open = 1,
    Sealed = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BufferError {
    /// `init` on an account that is not all zero.
    NotZeroed,
    /// `total_len` is zero or above `MAX_PROOF_LEN`.
    BadTotalLen,
    /// The account length does not match the header.
    BadLength,
    BadTag,
    BadVersion,
    /// The state byte is not `Open` or `Sealed`.
    BadState,
    NotOpen,
    NotSealed,
    WrongSigner,
    EmptyChunk,
    /// The chunk does not fit inside `total_len`.
    OutOfBounds,
}

use BufferError::*;

/// Validates tag, version, state byte, `total_len` and length. Returns the state and `total_len`.
fn header(data: &[u8]) -> Result<(State, u32), BufferError> {
    if data.len() < HEADER_LEN {
        return Err(BadLength);
    }
    if data[TAG_AT..VERSION_AT] != TAG {
        return Err(BadTag);
    }
    if data[VERSION_AT] != VERSION {
        return Err(BadVersion);
    }
    let state = match data[STATE_AT] {
        1 => State::Open,
        2 => State::Sealed,
        _ => return Err(BadState),
    };
    let t = &data[TOTAL_LEN_AT..HASH_AT];
    let total_len = u32::from_le_bytes([t[0], t[1], t[2], t[3]]);
    // A header init could not have written: a forged or resized account.
    if total_len == 0 {
        return Err(BadTotalLen);
    }
    if total_len > MAX_PROOF_LEN {
        return Err(BadTotalLen);
    }
    if data.len() - HEADER_LEN != total_len as usize {
        return Err(BadLength);
    }
    Ok((state, total_len))
}

fn is_authority(data: &[u8], signer: &[u8; 32]) -> bool {
    data[AUTHORITY_AT..TOTAL_LEN_AT] == signer[..]
}

/// Writes a fresh header: state `Open`, hash zero. The account must be all zero
/// and exactly `HEADER_LEN + total_len` bytes long. `total_len` is checked before the scan.
pub fn init(data: &mut [u8], authority: &[u8; 32], total_len: u32) -> Result<(), BufferError> {
    if total_len == 0 {
        return Err(BadTotalLen);
    }
    if total_len > MAX_PROOF_LEN {
        return Err(BadTotalLen);
    }
    if !all_zero(data) {
        return Err(NotZeroed);
    }
    if data.len() != HEADER_LEN + total_len as usize {
        return Err(BadLength);
    }
    data[TAG_AT..VERSION_AT].copy_from_slice(&TAG);
    data[VERSION_AT] = VERSION;
    data[STATE_AT] = State::Open as u8;
    data[AUTHORITY_AT..TOTAL_LEN_AT].copy_from_slice(authority);
    data[TOTAL_LEN_AT..HASH_AT].copy_from_slice(&total_len.to_le_bytes());
    Ok(())
}

/// Copies `chunk` to proof bytes `offset..offset + chunk.len()`. Any order;
/// rewriting a range is allowed while `Open`.
pub fn write(data: &mut [u8], signer: &[u8; 32], offset: u32, chunk: &[u8]) -> Result<(), BufferError> {
    let (state, total_len) = header(data)?;
    if state != State::Open {
        return Err(NotOpen);
    }
    if !is_authority(data, signer) {
        return Err(WrongSigner);
    }
    if chunk.is_empty() {
        return Err(EmptyChunk);
    }
    let len = u32::try_from(chunk.len()).map_err(|_| OutOfBounds)?;
    let end = offset.checked_add(len).ok_or(OutOfBounds)?;
    if end > total_len {
        return Err(OutOfBounds);
    }
    data[HEADER_LEN + offset as usize..HEADER_LEN + end as usize].copy_from_slice(chunk);
    Ok(())
}

/// Hashes exactly the `total_len` proof bytes with `hash`, stores the hash and
/// sets `Sealed`. The sealed hash is the proof's identity.
pub fn seal(data: &mut [u8], signer: &[u8; 32], hash: impl FnOnce(&[u8]) -> [u8; 32]) -> Result<(), BufferError> {
    let (state, _) = header(data)?;
    if state != State::Open {
        return Err(NotOpen);
    }
    if !is_authority(data, signer) {
        return Err(WrongSigner);
    }
    let digest = hash(&data[HEADER_LEN..]);
    data[HASH_AT..HEADER_LEN].copy_from_slice(&digest);
    data[STATE_AT] = State::Sealed as u8;
    Ok(())
}

/// The only way to read proof bytes for verification: the proof and its sealed hash.
pub fn sealed_proof(data: &[u8]) -> Result<(&[u8], &[u8; 32]), BufferError> {
    let (state, _) = header(data)?;
    if state != State::Sealed {
        return Err(NotSealed);
    }
    let hash = <&[u8; 32]>::try_from(&data[HASH_AT..HEADER_LEN]).map_err(|_| BadLength)?;
    Ok((&data[HEADER_LEN..], hash))
}

/// The authority may close the account in any state. The program returns the rent.
pub fn can_close(data: &[u8], signer: &[u8; 32]) -> Result<(), BufferError> {
    header(data)?;
    if !is_authority(data, signer) {
        return Err(WrongSigner);
    }
    Ok(())
}

/// Whether every byte is zero: blocks of four 8-byte words, then the bytes after the last
/// whole block. On SBF a byte loop cost 5 CU a byte and one word per turn 0.75.
fn all_zero(data: &[u8]) -> bool {
    let blocks = data.chunks_exact(32);
    let rest = blocks.remainder();
    blocks.fold(0, |acc, b| acc | word(b, 0) | word(b, 8) | word(b, 16) | word(b, 24)) == 0
        && rest.iter().all(|&b| b == 0)
}

/// The 8 bytes of `b` from `at`, as a word.
fn word(b: &[u8], at: usize) -> u64 {
    u64::from_ne_bytes([b[at], b[at + 1], b[at + 2], b[at + 3], b[at + 4], b[at + 5], b[at + 6], b[at + 7]])
}

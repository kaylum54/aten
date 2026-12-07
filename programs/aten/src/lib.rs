mod heap;

use aten_buffer::BufferError;
use aten_verifier::{Verdict, WideFibonacciStatement, verify_syscall};
use solana_account_info::AccountInfo;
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

// Instruction tags: the first byte of the instruction data.
pub const VERIFY_RAW: u8 = 0;
pub const INIT_BUFFER: u8 = 1;
pub const WRITE: u8 = 2;
pub const SEAL: u8 = 3;
pub const CLOSE_BUFFER: u8 = 4;
pub const VERIFY_SEALED: u8 = 5;

// Program-level errors. Verifier errors keep their own codes; `BufferError`s map to 100 up.
pub const ERR_NOT_OWNED: u32 = 200;
pub const ERR_MISSING_SIGNER: u32 = 201;
pub const ERR_BAD_RECIPIENT: u32 = 202;
pub const ERR_HASH_MISMATCH: u32 = 203;
pub const ERR_BAD_INSTRUCTION_DATA: u32 = 204;
pub const ERR_BAD_ACCOUNT_COUNT: u32 = 205;

fn custom(code: u32) -> ProgramError {
    ProgramError::Custom(code)
}

pub fn buffer_error_code(err: BufferError) -> u32 {
    match err {
        BufferError::NotZeroed => 100,
        BufferError::BadTotalLen => 101,
        BufferError::BadLength => 102,
        BufferError::BadTag => 103,
        BufferError::BadVersion => 104,
        BufferError::BadState => 105,
        BufferError::NotOpen => 106,
        BufferError::NotSealed => 107,
        BufferError::WrongSigner => 108,
        BufferError::EmptyChunk => 109,
        BufferError::OutOfBounds => 110,
    }
}

fn buf_err(err: BufferError) -> ProgramError {
    custom(buffer_error_code(err))
}

/// Exactly `N` accounts, no more and no fewer.
fn exact<'a, 'b, const N: usize>(
    accounts: &'a [AccountInfo<'b>],
) -> Result<&'a [AccountInfo<'b>; N], ProgramError> {
    accounts.try_into().map_err(|_| custom(ERR_BAD_ACCOUNT_COUNT))
}

/// The tag says nothing about who wrote the bytes; only the owner does (NOTES-0.3a rule 1).
fn require_owned(program_id: &Pubkey, account: &AccountInfo) -> ProgramResult {
    if account.owner != program_id {
        return Err(custom(ERR_NOT_OWNED));
    }
    Ok(())
}

fn require_signer(account: &AccountInfo) -> ProgramResult {
    if !account.is_signer {
        return Err(custom(ERR_MISSING_SIGNER));
    }
    Ok(())
}

fn format_hex32<'a>(bytes: &[u8; 32], out: &'a mut [u8; 64]) -> &'a str {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (i, &b) in bytes.iter().enumerate() {
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0x0f) as usize];
    }
    // SAFETY: `HEX` contains only ASCII bytes.
    unsafe { core::str::from_utf8_unchecked(out) }
}

/// Instructions (first data byte is the tag):
///
/// | Tag | Name | Data after the tag | Accounts |
/// |---|---|---|---|
/// | 0 | VerifyRaw | optional `log_n_rows` (1 byte) | proof account (read) |
/// | 1 | InitBuffer | `total_len` u32 LE | buffer (writable, signer), authority (signer) |
/// | 2 | Write | `offset` u32 LE, then the chunk | buffer (writable), authority (signer) |
/// | 3 | Seal | none | buffer (writable), authority (signer) |
/// | 4 | CloseBuffer | none | buffer (writable), authority (signer), recipient (writable) |
/// | 5 | VerifySealed | `log_n_rows` (1 byte) | buffer (read) |
///
/// Empty data is VerifyRaw with `log_n_rows = 10`. Verification uses the `sol_keccak256`
/// syscall hasher and pinned `SECURITY_CAIRO_DEFAULT` (`test-params` is never enabled).
pub fn process_instruction(
    program_id: &Pubkey,
    accounts: &[AccountInfo],
    instruction_data: &[u8],
) -> ProgramResult {
    let Some((&tag, data)) = instruction_data.split_first() else {
        return verify_raw(accounts, &[]);
    };
    match tag {
        VERIFY_RAW => verify_raw(accounts, data),
        INIT_BUFFER => init_buffer(program_id, accounts, data),
        WRITE => write(program_id, accounts, data),
        SEAL => seal(program_id, accounts, data),
        CLOSE_BUFFER => close_buffer(program_id, accounts, data),
        VERIFY_SEALED => verify_sealed(program_id, accounts, data), state::BEGIN_VERIFY => state::begin_verify(program_id, accounts, data), state::VERIFY_STEP => state::verify_step(program_id, accounts, data), state::CLOSE_STATE => state::close_state(program_id, accounts, data),
        _ => Err(custom(ERR_BAD_INSTRUCTION_DATA)),
    }
}

/// Logs a verdict for whatever bytes the account holds. No owner check: it records nothing.
fn verify_raw(accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let [proof_account] = exact::<1>(accounts)?;
    let log_n_rows = match data {
        [] => 10u8,
        [b] => *b,
        _ => return Err(custom(ERR_BAD_INSTRUCTION_DATA)),
    };
    let proof_bytes = proof_account.try_borrow_data()?;
    let verdict = verify(&proof_bytes, log_n_rows)?;
    let mut h_buf = [0u8; 64];
    let mut s_buf = [0u8; 64];
    let mut c_buf = [0u8; 64];
    msg!(
        "aten raw verdict: proof_hash={} statement_id={} config_id={}",
        format_hex32(verdict.proof_hash(), &mut h_buf),
        format_hex32(verdict.statement_id(), &mut s_buf),
        format_hex32(verdict.config_id(), &mut c_buf),
    );
    Ok(())
}

fn init_buffer(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let [buffer, authority] = exact::<2>(accounts)?;
    let total_len = match data {
        [a, b, c, d] => u32::from_le_bytes([*a, *b, *c, *d]),
        _ => return Err(custom(ERR_BAD_INSTRUCTION_DATA)),
    };
    require_owned(program_id, buffer)?;
    // The buffer's own signature: nobody else may initialise an account its creator has not.
    require_signer(buffer)?;
    require_signer(authority)?;
    let mut bytes = buffer.try_borrow_mut_data()?;
    aten_buffer::init(&mut bytes, authority.key.as_array(), total_len).map_err(buf_err)
}

fn write(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let [buffer, authority] = exact::<2>(accounts)?;
    let (offset, chunk) = match data {
        [a, b, c, d, chunk @ ..] => (u32::from_le_bytes([*a, *b, *c, *d]), chunk),
        _ => return Err(custom(ERR_BAD_INSTRUCTION_DATA)),
    };
    require_owned(program_id, buffer)?;
    require_signer(authority)?;
    let mut bytes = buffer.try_borrow_mut_data()?;
    aten_buffer::write(&mut bytes, authority.key.as_array(), offset, chunk).map_err(buf_err)
}

fn seal(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let [buffer, authority] = exact::<2>(accounts)?;
    if !data.is_empty() {
        return Err(custom(ERR_BAD_INSTRUCTION_DATA));
    }
    require_owned(program_id, buffer)?;
    require_signer(authority)?;
    let mut bytes = buffer.try_borrow_mut_data()?;
    // The same function behind `Verdict::proof_hash`: the `sol_keccak256` syscall on chain.
    aten_buffer::seal(&mut bytes, authority.key.as_array(), aten_verifier::proof_hash).map_err(buf_err)
}

fn close_buffer(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let [buffer, authority, recipient] = exact::<3>(accounts)?;
    if !data.is_empty() {
        return Err(custom(ERR_BAD_INSTRUCTION_DATA));
    }
    require_owned(program_id, buffer)?;
    require_signer(authority)?;
    if recipient.key == buffer.key {
        return Err(custom(ERR_BAD_RECIPIENT));
    }
    let mut bytes = buffer.try_borrow_mut_data()?;
    aten_buffer::can_close(&bytes, authority.key.as_array()).map_err(buf_err)?;
    bytes.fill(0);
    let amount = buffer.lamports();
    let credited = recipient
        .lamports()
        .checked_add(amount)
        .ok_or(ProgramError::ArithmeticOverflow)?;
    **buffer.try_borrow_mut_lamports()? = 0;
    **recipient.try_borrow_mut_lamports()? = credited;
    Ok(())
}

fn verify_sealed(program_id: &Pubkey, accounts: &[AccountInfo], data: &[u8]) -> ProgramResult {
    let [buffer] = exact::<1>(accounts)?;
    let log_n_rows = match data {
        [b] => *b,
        _ => return Err(custom(ERR_BAD_INSTRUCTION_DATA)),
    };
    // Only the owner check makes the stored hash trustworthy (NOTES-0.3a rule 4).
    require_owned(program_id, buffer)?;
    let bytes = buffer.try_borrow_data()?;
    let (proof, sealed_hash) = aten_buffer::sealed_proof(&bytes).map_err(buf_err)?;
    let verdict = verify(proof, log_n_rows)?;
    if verdict.proof_hash() != sealed_hash {
        msg!("aten: verdict proof hash differs from the sealed hash");
        return Err(custom(ERR_HASH_MISMATCH));
    }
    let mut b_buf = [0u8; 64];
    let mut h_buf = [0u8; 64];
    let mut s_buf = [0u8; 64];
    let mut c_buf = [0u8; 64];
    msg!(
        "aten sealed verdict: buffer={} proof_hash={} statement_id={} config_id={}",
        format_hex32(buffer.key.as_array(), &mut b_buf),
        format_hex32(verdict.proof_hash(), &mut h_buf),
        format_hex32(verdict.statement_id(), &mut s_buf),
        format_hex32(verdict.config_id(), &mut c_buf),
    );
    Ok(())
}

fn verify(proof_bytes: &[u8], log_n_rows: u8) -> Result<Verdict, ProgramError> {
    let statement = WideFibonacciStatement::new(u32::from(log_n_rows))
        .map_err(|err| custom(err.error_code()))?;

    let result = verify_syscall(proof_bytes, &statement);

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

    result.map_err(|err| {
        msg!("aten verification error ({}): {}", err.error_code(), err);
        custom(err.error_code())
    })
}

// Split verification (step 0.4d). Kept in its own file so the lines above keep their numbers for scripts/bite-upload.sh.
mod state;

# Reading a Cairo Verdict on Solana

When Aten finishes verifying a Cairo proof on Solana, it leaves an `Accepted` version 2 account (`238` bytes) owned by the Aten program. Another Solana program can read that account directly in its own instruction with no cross-program invocation (CPI).

## Account Layout (Version 2)

Every offset is exported as a `pub const` from `aten-vstate` (`#![no_std]`, zero dependencies):

| Bytes | Length | Constant | Meaning |
|---|---:|---|---|
| `0..8` | 8 | `TAG_AT` | Tag `ATENVST\0` (frozen across versions) |
| `8..9` | 1 | `VERSION_AT` | `VERSION_CAIRO = 2` |
| `9..10` | 1 | `STATUS_AT` | `2` (`Accepted`; `1` is `InProgress`) |
| `10..12` | 2 | `NEXT_STEP_AT` | `next_step` (`u16` LE; equals `n_steps` when `Accepted`) |
| `12..14` | 2 | `N_STEPS_AT` | `n_steps` (`u16` LE; at least `1`) |
| `14..46` | 32 | `CREATOR_AT` | Account creator key (frozen across versions for rent close) |
| `46..78` | 32 | `BUFFER_AT` | Proof buffer address |
| `78..110` | 32 | `PROOF_HASH_AT` | Keccak-256 of the raw proof bytes |
| `110..142` | 32 | `STATEMENT_AT` | `statement_id` binding config, program, output, states, and segments |
| `142..174` | 32 | `CONFIG_AT` | `config_id` identifying the pinned verifier parameters |
| `174..206` | 32 | `PROGRAM_HASH_AT` | Keccak-256 of the Cairo program felts |
| `206..238` | 32 | `OUTPUT_HASH_AT` | Keccak-256 of the Cairo output felts |

Total length: `HEADER_LEN_V2 = 238` bytes. Version 1 (`174`-byte header plus body) is the Milestone 0 wide Fibonacci test statement and is refused by the Cairo reader with `ReadError::BadVersion`.

## Checks in Order

A consumer program must check the account in this exact order before acting on it:

1. **Owner:** `account.owner == TRUSTED_ATEN_PROGRAM_ID` (`ReadError::WrongOwner`).
2. **Tag:** bytes `0..8 == b"ATENVST\0"` (`ReadError::BadTag`).
3. **Version:** byte `8 == 2` (`ReadError::BadVersion`). The version byte decides the layout; never guess the version from the account length.
4. **Exact length:** `account.data.len() == 238` (`ReadError::BadLength`).
5. **Status and counters:** byte `9 == 2` (`ReadError::NotAccepted` if `1`, `ReadError::BadStatus` otherwise), `n_steps >= 1` (`ReadError::BadStepCount`), and `next_step == n_steps` (`ReadError::BadNextStep`).
6. **Configuration and claim:** compare `record.config_id()` against your expected `config_id`, and compare `record.statement_id()` (or both `record.program_hash()` and `record.output_hash()`) against what your instruction expects.

Steps 1 through 5 are implemented by `aten_vstate::read_accepted_cairo`. Step 6 belongs to your program.

## Rust Example

`aten-vstate` has no Solana dependencies and uses only `[u8; 32]` keys and `&[u8]` slices, so you can depend on it or copy `read_accepted_cairo` into your program:

```rust
use aten_vstate::{CairoRecord, ReadError, read_accepted_cairo};
use solana_account_info::AccountInfo;
use solana_program_error::ProgramError;

/// Pin the deployed Aten program ID and the verifier configuration ID you trust.
const TRUSTED_ATEN_PROGRAM_ID: [u8; 32] = [/* deployed Aten program pubkey bytes */ 0; 32];
const EXPECTED_CONFIG_ID: [u8; 32] = [/* pinned Aten Cairo config_id bytes */ 0; 32];
const EXPECTED_PROGRAM_HASH: [u8; 32] = [/* expected Cairo program_hash bytes */ 0; 32];

pub fn verify_and_read_output(
    verdict_account: &AccountInfo<'_>,
    expected_output_hash: &[u8; 32],
) -> Result<CairoRecord, ProgramError> {
    let data = verdict_account.try_borrow_data()?;

    // Checks owner, tag, version == 2, exact length == 238, status == Accepted, and counters.
    let record = read_accepted_cairo(
        verdict_account.owner.as_array(),
        &data,
        &TRUSTED_ATEN_PROGRAM_ID,
    )
    .map_err(|err| match err {
        ReadError::WrongOwner => ProgramError::IllegalOwner,
        _ => ProgramError::InvalidAccountData,
    })?;

    // Pin the verifier configuration and the Cairo program you trust.
    if record.config_id() != EXPECTED_CONFIG_ID {
        return Err(ProgramError::InvalidAccountData);
    }
    if record.program_hash() != EXPECTED_PROGRAM_HASH {
        return Err(ProgramError::InvalidAccountData);
    }
    if record.output_hash() != *expected_output_hash {
        return Err(ProgramError::InvalidAccountData);
    }

    Ok(record)
}
```

If your instruction also depends on initial or final CASM state or builtin segment ranges, compare `record.statement_id()` against the full expected `statement_id` directly.

## Security Rules for Consumers

- **Skipping the owner check lets anyone forge a record.** Any Solana program can write 238 bytes starting with `ATENVST\0\x02\x02` into an account it owns. Passing `account.owner` and your pinned `TRUSTED_ATEN_PROGRAM_ID` to `read_accepted_cairo` is mandatory.
- **Pin `config_id` and the Aten program ID.** Never accept whatever `config_id` happens to be stored in the account. Fix the expected `config_id` (and the Aten program ID you trust) as constants in your program so an upgrade or weaker parameter set cannot pass silently.
- **A verdict says what was proven, not who submitted it.** Step submission in Aten is permissionless: anyone can advance verification steps on an open state account, and the account's creator can close the account to reclaim rent. If your protocol needs replay protection or user attribution, bind the user's pubkey or nonce inside the Cairo program's output (which is hashed into `output_hash` and `statement_id`) and track consumed `proof_hash` or `statement_id` values in your own state.
- **Unaudited software.** Aten has not had an independent security audit. Treat it as experimental software.

# Reading a Cairo Verdict on Solana

This document describes the version 2 Cairo result account layout (`238` bytes) that step 1.5 of the Aten program will write when a Cairo proof is verified on Solana. The on-chain program does not write version 2 accounts yet; today it only writes version 1 accounts for the Milestone 0 test statement.

Once step 1.5 writes an `Accepted` version 2 account owned by the Aten program, another Solana program can read that account directly in its own instruction with no cross-program invocation (CPI).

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
- **Pin `config_id` and the Aten program ID, and check upgrade policy.** Never accept whatever `config_id` happens to be stored in the account; fix the expected `config_id` and Aten program ID as constants so a weaker parameter set cannot pass under a different `config_id`. Pinning the program ID and `config_id` does not stop a program upgrade from changing what verification or that `config_id` means while keeping both identifiers unchanged. A consumer trusts whoever holds Aten's upgrade authority, or relies on an immutable deployment. Aten's devnet program is upgradeable today.
- **A verdict says what was proven, not who submitted it.** Step submission in Aten is permissionless: anyone can advance verification steps on an open state account, and the account's creator can close the account to reclaim rent. If your protocol needs user attribution, bind the user's pubkey inside the Cairo program's output.
- **Do not use `proof_hash` for replay protection.** Two valid proofs of the same statement have different proof hashes (for example, from different proof-of-work nonces), so tracking `proof_hash` lets the same action execute more than once. Put a unique action id or nonce in the Cairo program's output, and consume that id (or `statement_id`, if it uniquely names the action) in your own state, in the same instruction that acts on it.
- **Unaudited software.** Aten has not had an independent security audit. Treat it as experimental software.

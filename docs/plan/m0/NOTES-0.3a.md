# Notes 0.3a: the proof buffer as pure logic

Builder: Opus, branch `t3/proof-upload-buffer`. Written 6 December 2026. Nothing here was compiled or run by the builder: the brief forbids local runs.

CI on `19c9c7d`: 26 rule tests passed; the model ran 200,000 sequences and 4,099,993 operations. `scripts/bite-buffer.sh` (advisor, `e3a8e89`) killed all 30 mutants. The fix round after Astra's review (`docs/plan/m0/REVIEW-0.3a-buffer.astra.md` on `main`) is UNVERIFIED until the next CI run.

## Files

- `crates/aten-buffer/src/lib.rs`: the library. `#![no_std]`, no `alloc`, no dependencies.
- `crates/aten-buffer/tests/rules.rs`: one test per rule and the explicit cases.
- `crates/aten-buffer/tests/model.rs`: 200,000 random sequences against a reference model.
- `crates/aten-buffer/tests/common/mod.rs`: the authority A, signers B, C and D that differ from it only in the last, the first and an interior byte, and a test hash (four FNV-1a lanes; the library takes any hasher).
- `scripts/bite-buffer.sh`: one single-line mutant per guarded line. Fails on any mutant that survives, does not compile or does not apply.
- `scripts/ci-buffer.sh`: `cargo test --release -- --nocapture` with `RUSTFLAGS=-C overflow-checks=on`. The crate's `[profile.release]` and `[profile.bench]` also set `overflow-checks = true`.

## Layout

| Bytes | Field |
|---|---|
| 0..8 | tag `ATENBUF\0` |
| 8 | version, 1 |
| 9 | state: 0 Uninitialized, 1 Open, 2 Sealed |
| 10..42 | authority |
| 42..46 | `total_len`, u32 little endian |
| 46..78 | proof hash, zero until sealed |
| 78.. | `total_len` proof bytes |

A tagged account is always Open or Sealed, with `total_len` in 1..=`MAX_PROOF_LEN`. State 0 names the all-zero account; a tagged account holding it is rejected with `BadState`. A header whose `total_len` is outside that range is rejected with `BadTotalLen` even when the account length agrees with it.

Error precedence, which the model copies: header checks in the order length below header, tag, version, state byte, `total_len` zero, `total_len` above the maximum, length against `total_len`; then state, signer, empty chunk, bounds. `init` checks all-zero, then `total_len`, then length.

## Rule to test to guarded line

Line numbers are in `src/lib.rs` at this commit and match `scripts/bite-buffer.sh`. "Remove" means delete the line, or for a `return Err(..)` inside an `if`, delete the `return` so the `if` body is empty.

| Rule | Test (`tests/rules.rs`) | Line whose removal it detects | How it fails |
|---|---|---|---|
| init only on an all-zero account | `init_rejects_nonzero_account` | 93 `return Err(NotZeroed)`; 92 weakened to the first and last byte | re-init, and accounts whose only non-zero byte is the last byte, the middle of the header or the middle of the proof region, return `Ok` |
| init: `total_len` above zero | `init_rejects_zero_total_len` | 96 `return Err(BadTotalLen)` | `Ok` on a header-only account |
| init: `total_len` at most `MAX_PROOF_LEN` (192 KiB since 0.3b) | `init_rejects_total_len_above_max` | 99 `return Err(BadTotalLen)` | `Ok` on a `MAX_PROOF_LEN` + 1 account. The same test checks that exactly `MAX_PROOF_LEN` is accepted. |
| init: length equals header plus `total_len` | `init_rejects_wrong_account_length` | 102 `return Err(BadLength)` | one-short and one-long accounts return `Ok`; the below-header one panics on the slice |
| init writes tag, version, Open, authority, `total_len` | `init_writes_the_header` | 104, 105, 106, 107, 108 | byte-for-byte compare with the layout above |
| write: state Open | `write_requires_open` | 117 `return Err(NotOpen)` | a sealed proof is overwritten and `Ok` returned |
| write: signer is the authority | `write_requires_authority` | 120 `return Err(WrongSigner)`; 86 weakened to drop the last byte, or to the first and last byte | `Ok` for signer B, C or D |
| write: empty chunk is an error | `write_rejects_empty_chunk` | 123 `return Err(EmptyChunk)` | `Ok` with nothing written |
| write: end at most `total_len` | `write_rejects_chunk_past_total_len` | 128 `return Err(OutOfBounds)` | slice index panic. `write_chunk_ending_at_total_len` catches `>` turned into `>=` (127). |
| write: checked `offset + len` | `write_rejects_overflowing_offset` | 126 `checked_add` replaced by `+` or `wrapping_add` | `+` panics (overflow checks); `wrapping_add` gives a small `end` and the slice panics |
| seal: state Open | `seal_requires_open` | 139 `return Err(NotOpen)` | second seal returns `Ok` and overwrites the hash |
| seal: signer is the authority | `seal_requires_authority` | 142 `return Err(WrongSigner)` | `Ok` for B, C or D |
| seal hashes exactly the `total_len` proof bytes, stores the hash, sets Sealed | `seal_hashes_exactly_the_proof_and_stores_it` | 144 (slice changed), 145, 146 | the hasher sees other bytes; stored hash or state byte wrong |
| sealed_proof: only when Sealed | `sealed_proof_requires_sealed` | 154 `return Err(NotSealed)` | an open buffer's bytes are returned |
| sealed_proof returns the proof bytes and the stored hash | `sealed_proof_returns_the_proof_and_its_hash` | 157 | wrong slice or hash |
| can_close: authority only, any state | `can_close_requires_authority_in_any_state` | 164 `return Err(WrongSigner)` | `Ok` for B, C or D |
| every op: account at least a header long | `every_op_rejects_inconsistent_length` (truncated case) | 57 `return Err(BadLength)` | `data.len() - HEADER_LEN` underflows and panics |
| every op: tag | `every_op_rejects_wrong_tag` | 60 `return Err(BadTag)`; 59 weakened to the first and last byte | ops succeed on a tag with byte 0, 3 or 7 flipped |
| every op: version | `every_op_rejects_wrong_version` | 63 `return Err(BadVersion)` | ops succeed |
| every op: unknown state byte (0, 3, 255) | `every_op_rejects_unknown_state` | 68 `_ => return Err(BadState)` | deleting the arm does not compile; mapping it to `Open` lets ops succeed |
| every op: header `total_len` is not zero | `every_op_rejects_forged_total_len` | 74 `return Err(BadTotalLen)` | a forged Open or Sealed account with `total_len = 0` and a header-only length is written, sealed or read |
| every op: header `total_len` at most `MAX_PROOF_LEN` | `every_op_rejects_forged_total_len` | 77 `return Err(BadTotalLen)` | the same with `MAX_PROOF_LEN + 1` and an account that long |
| every op: length equals header plus `total_len` | `every_op_rejects_inconsistent_length` (one short, one long) | 80 `return Err(BadLength)` | `sealed_proof` returns `Ok` on a resized account |
| can_close validates the header | `every_op_rejects_wrong_tag` | 162 `header(data)?;` | `Ok` on a bad-tag account whose authority bytes still match |
| nothing changes on error | the `rejects` helper in every test above | each error line | the helper compares every byte before and after |
| after Sealed nothing changes the proof or hash | `sealed_account_is_frozen`, and the model | 117, 139, 93 | write, seal and init all fail and leave the bytes unchanged |

The model test (`library_matches_model`) cross-checks all of the above on random sequences with signers A to D and compares every byte of the account after every operation. It asserts that each of init, write, seal, read and can_close reached both an accepted and a rejected outcome. Its `corrupt` operation changes one part of an initialised header in place (a tag byte, the version, the state byte to 0 or 3..=255, or `total_len` to any other value), requires init, write, seal, read and can_close to fail and leave every byte unchanged, then restores the account. The log prints its count with the others.

Explicit cases from the brief: `out_of_order_chunks`, `repeated_chunks`, `truncated_upload_sealed_has_another_identity` (the missing bytes are non-zero in the full proof), `write_rejects_overflowing_offset` (`offset = u32::MAX`), `write_chunk_ending_at_total_len`, `write_rejects_chunk_past_total_len` (one byte past), `init_rejects_wrong_account_length` and `every_op_rejects_inconsistent_length` (one byte short and long), `every_op_rejects_unknown_state` (right tag, unknown state).

`overflow_checks_are_on` fails if the build lost overflow checks. Its `catch_unwind` prints one "attempt to add with overflow" panic message in the log; that line is expected.

## Not covered

- Line 125 `u32::try_from(chunk.len())`: only a chunk over 4 GiB reaches it, which a test cannot allocate. Replacing it with `as u32` survives the tests. On chain a chunk is under 1,232 bytes.

## A missing chunk does not always change the identity

The brief says a missing or wrong chunk gives a different identity. That holds only when the missing bytes differ from what the buffer already holds. The buffer starts zeroed, so if the full proof has zeros where a chunk was skipped, the sealed buffer equals the full proof and has the same hash. That is harmless: the hash identifies exactly the bytes that will be verified. Rewrites while Open also mean the last write before `seal` wins, so the sealed hash records what was sealed, not what the uploader meant. Full verification of the sealed bytes stays mandatory.

## What the program must enforce

The library sees bytes only. The program that wires it in must:

1. Check that the buffer account is owned by the program before calling any function. The tag does not prove ownership.
2. Pass as `signer` to `write`, `seal` and `can_close`, and as `authority` to `init`, only a key that actually signed the transaction.
3. Pass Keccak-256 to `seal` and nothing else.
4. Remember that `sealed_proof` trusts the stored hash and does not recompute it: a Sealed header with any hash passes it. Only the owner check in 1 makes that hash trustworthy.
5. Bind each split verification step to the sealed hash, and reject a step whose buffer no longer holds it.
6. Zero the data on close, as well as returning the rent.
7. Create the account and `init` it in one instruction.

Astra also notes that a reused address can receive delayed writes meant for an earlier upload. A fresh address per upload, or rule 5, keeps them from mattering.

## Holes found in the design

1. `init`'s all-zero scan reads every byte. At `MAX_PROOF_LEN` = 1 MiB a byte loop on SBF may not fit one transaction's compute budget. UNVERIFIED; measure when wiring. A 70 KB proof is much smaller. If it is too costly, scan in 8-byte words or lower the maximum. Measured in 0.3b: about 5 CU a byte, so InitBuffer stops fitting 1.4M CU above 279,527 bytes; `MAX_PROOF_LEN` is now 196,608 (192 KiB). See `NOTES-0.3b.md`.
2. `can_close` rejects an all-zero, never-initialised account (`BadTag`), so the rent of an account created but not initialised is stuck. Rule 7 above avoids it.
3. Fixed in this round: `header` accepted a forged or resized header with `total_len` of 0 or above `MAX_PROOF_LEN` when the account length agreed. It now returns `BadTotalLen`.

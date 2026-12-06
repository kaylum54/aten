# Notes 0.3a: the proof buffer as pure logic

Builder: Opus, branch `t3/proof-upload-buffer`. Written 6 December 2026. Nothing here was compiled or run: the brief forbids local runs. Every "detected" below is a reading of the code, UNVERIFIED until the advisor's CI log and scripted mutation run.

## Files

- `crates/aten-buffer/src/lib.rs`: the library. `#![no_std]`, no `alloc`, no dependencies.
- `crates/aten-buffer/tests/rules.rs`: one test per rule and the explicit cases.
- `crates/aten-buffer/tests/model.rs`: 200,000 random sequences against a reference model.
- `crates/aten-buffer/tests/common/mod.rs`: the three signers and a test hash (four FNV-1a lanes; the library takes any hasher).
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

A tagged account is always Open or Sealed. State 0 names the all-zero account; a tagged account holding it is rejected with `BadState`.

Error precedence, which the model copies: header checks in the order length below header, tag, version, state byte, length against `total_len`; then state, signer, empty chunk, bounds. `init` checks all-zero, then `total_len`, then length.

## Rule to test to guarded line

Line numbers are in `src/lib.rs` at this commit. "Remove" means delete the line, or for a `return Err(..)` inside an `if`, delete the `return` so the `if` body is empty.

| Rule | Test (`tests/rules.rs`) | Line whose removal it detects | How it fails |
|---|---|---|---|
| init only on an all-zero account | `init_rejects_nonzero_account` | 86 `return Err(NotZeroed)` | re-init and the one-stray-byte account return `Ok` |
| init: `total_len` above zero | `init_rejects_zero_total_len` | 89 `return Err(BadTotalLen)` | `Ok` on a header-only account |
| init: `total_len` at most `MAX_PROOF_LEN` (1 MiB) | `init_rejects_total_len_above_max` | 92 `return Err(BadTotalLen)` | `Ok` on a 1 MiB + 1 account. The same test checks that exactly 1 MiB is accepted. |
| init: length equals header plus `total_len` | `init_rejects_wrong_account_length` | 95 `return Err(BadLength)` | one-short and one-long accounts return `Ok`; the below-header one panics on the slice |
| init writes tag, version, Open, authority, `total_len` | `init_writes_the_header` | 97, 98, 99, 100, 101 | byte-for-byte compare with the layout above |
| write: state Open | `write_requires_open` | 110 `return Err(NotOpen)` | a sealed proof is overwritten and `Ok` returned |
| write: signer is the authority | `write_requires_authority` | 113 `return Err(WrongSigner)` | `Ok`. Signers B and C differ from A in the last and the first byte, so a partial compare in `is_authority` (line 79) is also caught. |
| write: empty chunk is an error | `write_rejects_empty_chunk` | 116 `return Err(EmptyChunk)` | `Ok` with nothing written |
| write: end at most `total_len` | `write_rejects_chunk_past_total_len` | 121 `return Err(OutOfBounds)` | slice index panic. `write_chunk_ending_at_total_len` catches `>` turned into `>=`. |
| write: checked `offset + len` | `write_rejects_overflowing_offset` | 119 `checked_add` replaced by `+` or `wrapping_add` | `+` panics (overflow checks); `wrapping_add` gives a small `end` and the slice panics |
| seal: state Open | `seal_requires_open` | 132 `return Err(NotOpen)` | second seal returns `Ok` and overwrites the hash |
| seal: signer is the authority | `seal_requires_authority` | 135 `return Err(WrongSigner)` | `Ok` |
| seal hashes exactly the `total_len` proof bytes, stores the hash, sets Sealed | `seal_hashes_exactly_the_proof_and_stores_it` | 137 (slice changed), 138, 139 | the hasher sees other bytes; stored hash or state byte wrong |
| sealed_proof: only when Sealed | `sealed_proof_requires_sealed` | 147 `return Err(NotSealed)` | an open buffer's bytes are returned |
| sealed_proof returns the proof bytes and the stored hash | `sealed_proof_returns_the_proof_and_its_hash` | 150 | wrong slice or hash |
| can_close: authority only, any state | `can_close_requires_authority_in_any_state` | 157 `return Err(WrongSigner)` | `Ok` for signers B and C |
| every op: account at least a header long | `every_op_rejects_inconsistent_length` (truncated case) | 57 `return Err(BadLength)` | `data.len() - HEADER_LEN` underflows and panics |
| every op: tag | `every_op_rejects_wrong_tag` | 60 `return Err(BadTag)` | ops succeed on a tag with byte 0 or 7 flipped |
| every op: version | `every_op_rejects_wrong_version` | 63 `return Err(BadVersion)` | ops succeed |
| every op: unknown state byte (0, 3, 255) | `every_op_rejects_unknown_state` | 68 `_ => return Err(BadState)` | deleting the arm does not compile; mapping it to `Open` lets ops succeed |
| every op: length equals header plus `total_len` | `every_op_rejects_inconsistent_length` (one short, one long) | 73 `return Err(BadLength)` | `sealed_proof` returns `Ok` on a resized account |
| can_close validates the header | `every_op_rejects_wrong_tag` | 155 `header(data)?;` | `Ok` on a bad-tag account whose authority bytes still match |
| nothing changes on error | the `rejects` helper in every test above | each error line | the helper compares every byte before and after |
| after Sealed nothing changes the proof or hash | `sealed_account_is_frozen`, and the model | 110, 132, 86 | write, seal and init all fail and leave the bytes unchanged |

The model test (`library_matches_model`) cross-checks all of the above on random sequences and compares every byte of the account after every operation. It also asserts that each of init, write, seal, read and can_close reached both an accepted and a rejected outcome.

Explicit cases from the brief: `out_of_order_chunks`, `repeated_chunks`, `truncated_upload_sealed_has_another_identity`, `write_rejects_overflowing_offset` (`offset = u32::MAX`), `write_chunk_ending_at_total_len`, `write_rejects_chunk_past_total_len` (one byte past), `init_rejects_wrong_account_length` and `every_op_rejects_inconsistent_length` (one byte short and long), `every_op_rejects_unknown_state` (right tag, unknown state).

`overflow_checks_are_on` fails if the build lost overflow checks. Its `catch_unwind` prints one "attempt to add with overflow" panic message in the log; that line is expected.

## Not covered

- Line 118 `u32::try_from(chunk.len())`: only a chunk over 4 GiB reaches it, which a test cannot allocate. Replacing it with `as u32` survives the tests. On chain a chunk is under 1,232 bytes.

## Holes found in the design

1. `init`'s all-zero scan reads every byte. At `MAX_PROOF_LEN` = 1 MiB a byte loop on SBF may not fit one transaction's compute budget. UNVERIFIED; measure when wiring. A 70 KB proof is much smaller. A fresh account is always zero and only the owner program writes its data, so the scan is defence in depth; if it is too costly, scan in 8-byte words or lower the maximum.
2. `can_close` rejects an all-zero, never-initialised account (`BadTag`), so the rent of an account created but not initialised is stuck. The program should create and `init` in the same instruction.
3. The tag does not prove ownership. The program must check that the account's owner is the program itself before calling any of these functions.
4. `init` takes the authority as a value. The program must pass a key that signed the transaction.
5. On close, the program should zero the data as well as drain the lamports, so the address can be initialised again and no sealed bytes linger within the transaction.

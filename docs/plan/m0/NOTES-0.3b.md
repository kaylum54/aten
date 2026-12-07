# Notes 0.3b: proof upload in the program

Builder: Opus, branch `t3/proof-upload-program`. Written 7 December 2026. The builder ran nothing; every figure below comes from the advisor's CI log of run 47721570788 on `f878d45` (all five jobs green, `aten_vm` 11 passed, `upload_vm` 21 passed). Later commits (`MAX_PROOF_LEN`, then the fix round after `REVIEW-0.3b-upload.astra.md`) are UNVERIFIED until their CI runs.

## Files

- `programs/aten/src/lib.rs`: the six instructions. Line numbers below are at the fix-round commit.
- `tests/vm-tests/tests/upload_vm.rs`: 31 LiteSVM tests against `target/deploy/aten.so`.
- `tests/vm-tests/tests/aten_vm.rs`: VerifyRaw data changed from `[n]` to `[0, n]` at its 13 call sites into `aten.so`, and the verdict line it parses renamed to `aten raw verdict:` (lines 165 and 717); nothing else.
- `scripts/bite-upload.sh`: 47 mutants, one or more per guarded line.
- Outside the brief's list: root `Cargo.toml` excludes `crates/aten-buffer` (it keeps its own `[workspace]`; as an unexcluded path dependency Cargo would make it a member of the wrong workspace). Accepted by the advisor.
- `crates/aten-buffer`: `MAX_PROOF_LEN` lowered from 1 MiB to 196,608 on the advisor's decision (D10). Only line 10 (doc) and line 11 (value) of `src/lib.rs` changed, so no line in `scripts/bite-buffer.sh` moves. `tests/model.rs` lines 65 and 126 carried the old value; `tests/rules.rs` uses the constant and needed no change. `NOTES-0.3a.md` lines 40 and 95 updated.

## Instructions as built

| Tag | Name | Data after the tag | Accounts, exactly |
|---|---|---|---|
| 0 | VerifyRaw | none or `log_n_rows` (1 byte); empty data is also VerifyRaw with 10 | proof account |
| 1 | InitBuffer | `total_len` u32 LE (4 bytes) | buffer (writable, signer), authority (signer) |
| 2 | Write | `offset` u32 LE, then the chunk | buffer (writable), authority (signer) |
| 3 | Seal | none | buffer (writable), authority (signer) |
| 4 | CloseBuffer | none | buffer (writable), authority (signer), recipient (writable) |
| 5 | VerifySealed | `log_n_rows` (1 byte) | buffer |

Codes: verifier errors keep 1..=16. `BufferError` maps in declaration order: NotZeroed 100, BadTotalLen 101, BadLength 102, BadTag 103, BadVersion 104, BadState 105, NotOpen 106, NotSealed 107, WrongSigner 108, EmptyChunk 109, OutOfBounds 110. Program rules: not owned 200, missing signer 201, bad recipient 202, hash mismatch 203, bad instruction data or unknown tag 204, wrong account count 205 (the brief listed no code for the account count, so it got its own). A recipient whose balance would overflow gets `ProgramError::ArithmeticOverflow`.

Order of checks in every handler: account count, data length, owner, signers, then the library call. VerifyRaw has no owner check, as before: it logs a verdict and stores nothing. VerifySealed checks the verdict's hash against the sealed hash before it logs the verdict, so a logged verdict always means accepted.

Verdict logs (D10): VerifyRaw logs `aten raw verdict: proof_hash=.. statement_id=.. config_id=..`; VerifySealed logs `aten sealed verdict: buffer=<buffer key in hex> proof_hash=.. statement_id=.. config_id=..`. The test helper requires the expected line and the absence of the other kind.

Address reuse (D10): clients create every buffer at a fresh address, because a signed Write or CloseBuffer that was never sent stays valid until its blockhash expires and would apply to a new buffer at the same address with the same authority.

## Measurements (CI run 47721570788)

| What | Value |
|---|---|
| Largest Write chunk in one 1,232-byte transaction, authority pays the fee (one signature) | 1,023 bytes, as the design estimated |
| InitBuffer, 23,866 account bytes | 121,005 CU (create + init transaction 121,305) |
| InitBuffer, 72,298 account bytes | 363,165 CU (transaction 363,465) |
| One Write of 1,023 bytes | 1,745 CU |
| Seal, 23,866 account bytes | 13,708 CU |
| Seal, 72,298 account bytes | 37,924 CU |
| CloseBuffer | 2,487 CU |
| create + InitBuffer at 1 MiB | does not fit: `ProgramFailedToComplete` at 1,400,000 CU |
| Largest `total_len` whose create + InitBuffer fits 1.4M CU | 279,527 (account 279,605 bytes) |
| Full upload of `wide_fib_cairo_log5` | 24 writes of 1,023 bytes |
| VerifySealed, `wide_fib_cairo_log5` | 4,874,699 transaction CU (limit 5,000,000, 128 KiB heap) |

The transaction size is measured as one short_vec byte, plus 64 bytes per signature, plus `Transaction::message_data()`, the serialised message. This is the legacy wire format; the `serde` feature that would serialise the whole `Transaction` is not known to be enabled in vm-tests.

The zero scan costs about 5 CU a byte (363,165 / 72,298 = 5.02). On that figure the advisor set `MAX_PROOF_LEN` to 196,608 (192 KiB): about 1.0M CU for InitBuffer at the maximum, while the largest valid proof today is 147,516 bytes. `upload_measurements` now asserts that create + InitBuffer at `MAX_PROOF_LEN` succeeds within 1,200,000 transaction CU and prints the figure. UNVERIFIED until the next CI run. The route to a larger limit, once Cairo proof sizes are known, is a word-wise zero scan in `aten_buffer::init` (8 bytes per load); it was not done in this step.

**VerifySealed is not usable on a real cluster yet.** It took 4,874,699 CU for the log-5 fixture; a transaction may use at most 1,400,000. It runs only inside the test VM, which raises the limit, until split verification (step 0.4) lands. The upload, seal and close instructions fit real transactions; the verification at the end of the path does not.

## Wrong uploads (test 2)

Writing the right chunks at their right offsets in reverse order seals the same bytes and hash and is accepted. The brief's "out of order" is tested as two chunks swapped in place. All three wrong uploads seal a hash that differs from Keccak-256 of the fixture and equals Keccak-256 of the sealed bytes, and VerifySealed returns the same verifier code as native `verify_syscall` on those bytes: swapped chunks `Custom(2)`, the first chunk repeated in place of the others `Custom(7)`, the last chunk missing (it holds non-zero bytes) `Custom(12)`.

## What the program must enforce (NOTES-0.3a)

| # | Rule | Enforced at `programs/aten/src/lib.rs` | Test in `upload_vm.rs` |
|---|---|---|---|
| 1 | Buffer owned by the program before any library call | `require_owned` 67-72, called at 151 (InitBuffer), 165 (Write), 176 (Seal), 188 (CloseBuffer), 213 (VerifySealed) | `buffer_not_owned_by_the_program_is_refused` (all five) |
| 2 | Only a key that signed is passed as signer or authority | `require_signer` 74-79, called at 154, 166, 177, 189 on the authority; 153 on the buffer for InitBuffer; the checked account's key is the one passed at 156, 168, 180, 194 | `authority_must_sign`, `wrong_authority_cannot_write_or_seal`, `close_by_non_authority_is_refused`, `init_needs_the_buffer_signature` |
| 3 | Seal uses Keccak-256 and nothing else | 180, `aten_verifier::proof_hash` (the function behind `Verdict::proof_hash`; `sol_keccak256` on chain) | `upload_seal_verify_close_cairo_log5`: sealed hash equals Keccak-256 of the fixture computed on the host by `sha3` |
| 4 | `sealed_proof` trusts the stored hash; only ownership makes it trustworthy | owner check 213 before `sealed_proof` 215; and the verdict's own hash must equal the sealed hash, 217-220 | `buffer_not_owned_by_the_program_is_refused` (VerifySealed case: a correct sealed header owned by another program), `verify_sealed_rejects_a_hash_that_is_not_the_proofs` (program-owned header with one hash bit flipped: 203) |
| 5 | Bind each split step to the sealed hash | Not in this step: there is no split verification yet. VerifySealed verifies in one instruction and compares the hash at 217 | Step 0.4 |
| 6 | Zero the data on close, return the rent | 195 zeroes every byte; 196-202 move all lamports with `checked_add`; 190-192 refuse the buffer as recipient | `close_zeroes_every_byte_even_when_the_account_is_funded_again` (close and a System transfer back into the address in one transaction: the account survives with every byte zero), `verify_sealed_on_a_closed_buffer_is_refused`, `upload_seal_verify_close_cairo_log5` (recipient up by exactly the buffer's lamports, account gone), `close_refuses_a_recipient_balance_that_would_overflow`, `close_to_the_buffer_itself_is_refused` |
| 7 | Create and init in one instruction | Replaced, as the brief says, by requiring the buffer's signature on InitBuffer (153): only the holder of the buffer key, who also had to sign the `CreateAccount`, can initialise it. A client still sends both in one transaction | `init_needs_the_buffer_signature`, `second_party_cannot_init_an_account_it_did_not_create` (and the creator can still init afterwards) |

Also: a sealed buffer cannot change (`sealed_buffer_cannot_change`: Write at both ends, Write by a stranger, Seal twice, Seal by a stranger, InitBuffer again, CloseBuffer by a stranger, CloseBuffer to itself all fail with their exact codes, and bytes and lamports are identical after each). Close by the authority is allowed in any state by design.

The rent of an account created but never initialised is not stuck for its creator: the creator can still InitBuffer and then CloseBuffer. Hole 2 of `NOTES-0.3a.md` remains for anyone who creates an account with this owner and loses the key.

Every `BufferError` code is asserted exactly somewhere in `upload_vm.rs`: 100 `reinit_is_refused`, 101 `total_len_zero_or_above_the_maximum_is_101` (InitBuffer with 0 and with `MAX_PROOF_LEN + 1`), 102 `account_length_disagreeing_with_total_len_is_102` (InitBuffer on a region one byte short, and Write on a forged account one byte too long), 103 `verify_sealed_on_an_account_with_another_tag_is_refused`, 104 `unknown_version_is_104` (forged), 105 `unknown_state_byte_is_105` (forged state 0 and 3, Write and VerifySealed), 106 `write_after_seal_is_refused`, 107 `verify_sealed_on_an_open_buffer_is_refused`, 108 `wrong_authority_cannot_write_or_seal`, 109 `wrong_data_length_is_refused_for_every_tag`, 110 `write_past_the_end_or_overflowing_is_110` (one byte past, two bytes from one before the end, and `offset = u32::MAX`).

## Account arrangements the program does not check

- **Executable buffer** (`an_executable_buffer_cannot_be_made`): cannot exist. Only a loader marks an account executable, and only an account it owns; `CreateAccount` makes non-executable accounts and this program never sets the flag. LiteSVM refuses to store an executable account owned by this program (it tries to load it as a program and fails), which the test asserts. No program check added.
- **Buffer below rent exemption** (`a_buffer_below_rent_exemption_cannot_be_created_and_works_if_it_exists`): `CreateAccount` with half the minimum, followed by InitBuffer, fails the whole transaction with `InsufficientFundsForRent`, so the client path cannot make one. One planted directly in LiteSVM behaves like any buffer: Write and Seal succeed, CloseBuffer moves exactly its lamports. Harmless: no rule reads the balance, and close moves whatever is there. No program check added.

## Bite record

`scripts/bite-upload.sh` applies each mutant with `sed` on `programs/aten/src/lib.rs`, rebuilds only `aten.so` with `cargo-build-sbf`, and runs only `cargo test --release --test upload_vm` in `tests/vm-tests`. Running `scripts/ci-program.sh` per mutant (about 5 minutes, mostly two SBF builds) would take hours for 47 mutants. Estimate per mutant, UNVERIFIED: an incremental rebuild of the `aten` crate and link, 20 to 60 seconds, plus a few seconds of tests (the log-10 VerifyRaw test adds about 11.5M CU of VM work); about 20 to 50 minutes for the whole list. The script prints the seconds per mutant. NORET means deleting the `return Err(..)` so the `if` body is empty.

| Rule | Line, mutant | Test that must fail |
|---|---|---|
| each `BufferError` code | 41 to 51, each code moved to its neighbour (110 to 109) | the exact-code test for that code, listed above |
| exact account count | 63, extra accounts ignored (`accounts[..len.min(N)]`) | `wrong_account_count_is_refused_for_every_tag` (each "one account more") |
| owner, all instructions | 69 NORET | `buffer_not_owned_by_the_program_is_refused` |
| owner, per instruction | 151, 165, 176, 188, 213 deleted | `buffer_not_owned_by_the_program_is_refused` |
| signer, all | 76 NORET | `authority_must_sign` |
| buffer signs InitBuffer | 153 deleted | `init_needs_the_buffer_signature`, `second_party_cannot_init_an_account_it_did_not_create` |
| authority signs | 154, 166, 177, 189 deleted | `authority_must_sign` |
| the authority's key is the one passed | 156, 168, 180 `authority.key` to `buffer.key`; 194 to `recipient.key` | `upload_seal_verify_close_cairo_log5` and others |
| unknown tag | 119 `_ => Ok(())` | `unknown_tag_is_refused` |
| VerifyRaw data length | 129 `[b, ..] => *b` | `wrong_data_length_is_refused_for_every_tag` ("VerifyRaw, 2 bytes, raw proof") |
| raw verdict line | 137 renamed to `aten sealed verdict` | `verify_raw_with_empty_data_uses_the_default_size` |
| InitBuffer data length | 149 `_ => 16` | `wrong_data_length_is_refused_for_every_tag` (3 and 5 bytes) |
| Write data length | 163 `_ => (0, data)` | `wrong_data_length_is_refused_for_every_tag` |
| Seal data length | 174 NORET | `wrong_data_length_is_refused_for_every_tag` |
| CloseBuffer data length | 186 NORET | `wrong_data_length_is_refused_for_every_tag` |
| VerifySealed data length | 210 `_ => 5` | `wrong_data_length_is_refused_for_every_tag` |
| Seal hashes with Keccak-256 | 180 hash replaced by a constant | `upload_seal_verify_close_cairo_log5` |
| recipient is not the buffer | 191 NORET | `close_to_the_buffer_itself_is_refused`, `sealed_buffer_cannot_change` |
| close only by the authority | 194 deleted | `close_by_non_authority_is_refused`, `sealed_buffer_cannot_change` |
| close zeroes every byte | 195 deleted; 195 clearing only the tag (`bytes[..8]`) | `verify_sealed_on_a_closed_buffer_is_refused` (deleted), `close_zeroes_every_byte_even_when_the_account_is_funded_again` (both) |
| close arithmetic is checked | 199 `checked_add` replaced by a wrapping add | `close_refuses_a_recipient_balance_that_would_overflow` (the runtime then reports an unbalanced instruction, not `ArithmeticOverflow`) |
| close moves the lamports | 201 deleted, 202 deleted (the runtime rejects the unbalanced instruction) | `upload_seal_verify_close_cairo_log5` |
| verdict hash equals sealed hash | 219 NORET | `verify_sealed_rejects_a_hash_that_is_not_the_proofs` |
| sealed verdict line names the buffer | 226 renamed to `aten raw verdict`; 227 buffer key replaced by another id | `upload_seal_verify_close_cairo_log5` |

The library's own rules reached through the program are tested here with their exact codes; their mutants are in `scripts/bite-buffer.sh`.

## Not covered

- The missing-account direction of 63 is enforced by the array type: no single-line mutant can drop it and still build.
- Whether an executable or rent-paying buffer behaves the same on a validator as in LiteSVM was not checked; the reasoning above relies on the runtime rules LiteSVM copies.
- CU and size figures are LiteSVM's; on a validator they should match for the program but were not checked there.

# Notes 0.4d: split verification in the program

Builder: Opus, branch `t3/split-wiring` (from `main` at `a158e36`, with `t3/s-two-vm-spike` merged at `e7ff3ad`). Written 7 December 2026. The builder ran nothing. Every measurement section below is empty until the advisor's CI log fills it; nothing here is verified yet.

## Files

- `programs/aten/src/state.rs` (new): BeginVerify, VerifyStep, CloseState. Line numbers below are in this file.
- `programs/aten/src/lib.rs`: the three dispatch arms share line 118 with VerifySealed, and `mod state;` is the last line, so no line `scripts/bite-upload.sh` names moves. The doc table above `process_instruction` still lists tags 0 to 5 for the same reason.
- `programs/aten/Cargo.toml`, root `Cargo.toml` (`crates/aten-vstate` excluded from the workspace, as `crates/aten-buffer` is), root `Cargo.lock`.
- `tests/vm-tests/tests/split_vm.rs` (new, 32 tests), `tests/vm-tests/Cargo.toml` and lockfile (`aten-vstate`).
- `scripts/bite-split.sh` (new, 41 mutants).

Two copies the ownership rules forced: CloseState repeats CloseBuffer's eight zero-and-pay lines rather than sharing a helper in `lib.rs`, whose line numbers `bite-upload.sh` pins; and `split_vm.rs` copies `build_rule_cases` and its helpers from `aten_vm.rs` unchanged, because they are private to that file and it may not be edited. Both can be folded once the bite scripts are renumbered.

## Instructions as built

| Tag | Name | Data after the tag | Accounts, exactly |
|---|---|---|---|
| 6 | BeginVerify | `log_n_rows` (1 byte) | state (writable, signer), buffer, creator (signer) |
| 7 | VerifyStep | `log_n_rows` (1 byte), `index` u16 LE | state (writable), buffer |
| 8 | CloseState | none | state (writable), creator (signer), recipient (writable) |

Order of checks: account count (205), data length (204), owners and signers, then the statement and plan (verifier codes 5 and up), the buffer's sealed proof (`BufferError` codes 100 up), then `aten_vstate`.

Codes added: 220 the last step's verdict differs from the binding; 221 a step returned a verdict before the last step or none on the last (only a broken verifier could cause it). `StateError`: NotZeroed 300, BadLength 301, BadTag 302, BadVersion 303, BadStatus 304, BadStepCount 305, WrongStepCount 306, BadNextStep 307, NotInProgress 308, NotAccepted 309, WrongStep 310, WrongBinding 311, WrongSigner 312. CloseState to itself reuses 202; a recipient balance that would overflow gives `ArithmeticOverflow`. Existing codes did not move.

Logs: every VerifyStep logs `aten step <index>/<n_steps>` before it runs and `aten heap: ...` after. The last step logs `aten accepted: state=<hex> buffer=<hex> proof_hash=<hex> statement_id=<hex> config_id=<hex>`, after the step has succeeded. No other instruction logs a line starting `aten accepted`.

## The state account: the interface for readers

There is no query instruction. A program or client that relies on an acceptance reads the state account and checks, in this order: the account's owner is the Aten program; it is exactly `174 + plan.payload_len()` bytes for the statement claimed; then calls `aten_vstate::accepted(data, expected_len, n_steps)` with `n_steps` from the same plan, and compares the returned statement id and config id with the claim it relies on (NOTES-0.4b rule 11). Calling `accepted` alone is not enough.

| Bytes | Field |
|---|---|
| 0..8 | tag `ATENVST\0` |
| 8 | version, 1 |
| 9 | status: 1 InProgress, 2 Accepted |
| 10..12 | `next_step`, u16 LE |
| 12..14 | `n_steps`, u16 LE |
| 14..46 | creator |
| 46..78 | buffer address |
| 78..110 | sealed proof hash (Keccak-256 of the proof bytes) |
| 110..142 | statement id |
| 142..174 | config id |
| 174.. | the steps' working payload (`split.rs` module doc) |

Accepted means: every step from 0 to `n_steps - 1` ran in order on the proof whose hash is stored, read from a Sealed buffer at the stored address, and the last step's verdict equalled the stored hash and ids. An Accepted state keeps reading as Accepted after its buffer is closed. Closing the state destroys the record.

## What the program must enforce (NOTES-0.4b)

| # | Rule | `state.rs` | Test in `split_vm.rs` |
|---|---|---|---|
| 1 | State owned by the program before every call | 82 (Begin), 103 (Step), 173 (Close) | `accounts_not_owned_by_the_program_are_refused` |
| 2 | Create and begin in one instruction | Replaced, as for InitBuffer, by the state's signature on BeginVerify (84) | `begin_needs_the_state_signature`, `a_second_party_cannot_begin_an_account_it_did_not_create` |
| 3 | Creator and closer are signers | 85, 174; the signer's key passed at 92, 179 | `begin_needs_the_creator_signature`, `close_state_by_a_non_creator_is_refused` |
| 4 | Binding from checked facts on every step | `binding` 67-74 from the buffer's address and sealed hash and the plan's ids; buffer owned (86, 104) and Sealed (89, 108) in both Begin and Step | `a_step_on_another_sealed_buffer_is_refused`, `a_step_with_another_log_n_rows_is_refused`, `a_step_after_the_buffer_is_closed_is_refused`, `a_step_on_a_buffer_recreated_with_other_bytes_is_refused`, `a_step_on_a_buffer_recreated_but_not_sealed_is_refused`, `begin_on_an_open_buffer_is_refused` |
| 5 | Each index runs exactly its own operation | 115 passes `index` to `split::step_syscall` | the three whole-path tests; `random_step_sequences_match_the_model` |
| 6 | `n_steps` and `expected_len` never from instruction data | `schedule` 58-64 derives both from `log_n_rows` and the plan | `a_state_of_the_wrong_length_is_refused`; forged headers 302 to 307 |
| 7 | A failed step's error is returned | 149 returns it; the transaction reverts the body | every refusal test asserts the state is byte-identical |
| 8 | Only `aten_vstate::step` writes the counter and status | 114; no other line writes the state except `begin` (92) and close (180) | `out_of_order_repeated_and_late_steps_are_refused`, the model test |
| 9 | Sealed bytes cannot change during a verification | Sealed buffers are frozen (step 0.3b); a closed and re-created buffer is caught by the binding | rule 4 tests |
| 10 | Carried lengths | in `split.rs` (main builder) | the rejection test |
| 11 | Consumers check owner and ids | documented above; nothing for the program to do | none |
| 12 | Zero on close | 180; lamports 181-187 with `checked_add`; recipient not the state 175-177 | `close_state_zeroes_every_byte_even_when_funded_again`, `close_state_refuses_a_recipient_balance_that_would_overflow`, `close_state_to_itself_is_refused` |
| | The last verdict equals the binding | 122-127 | `the_last_step_requires_the_verdict_to_equal_the_binding` (a forged Sealed header whose stored hash is not the proof's: every step passes but the last, which returns 220) |

Each `StateError` code is asserted exactly: 300 `begin_twice_is_refused`, 301 `a_state_of_the_wrong_length_is_refused` and `a_step_with_another_log_n_rows_is_refused`, 302 to 307 the five forged-header tests, 308 and 310 `out_of_order_repeated_and_late_steps_are_refused` and the model, 311 the binding tests, 312 `close_state_by_a_non_creator_is_refused`. 305 and 309 cannot be reached: a plan always has at least one step, and the program never calls `accepted`.

## Tests

1. Whole path for log 5, 10 and 14: upload through InitBuffer, Write and Seal, BeginVerify, every step in its own transaction at 1,400,000 CU and 256 KiB, the step and accepted log lines, status Accepted, `aten_vstate::accepted` equal to the native split verdict (and to one-transaction `verify` where that accepts). Prints a per-step table (kind, CU, heap peak), total, largest step and transaction count.
2. Interleavings: out of order, repeated, after Accepted; every step from its own fee payer; 2,000 random sequences (one in eight follows the counter closely so some reach Accepted and step past it), the counter and status checked after every transaction.
3. Rejection: the 226 mutants of `native_and_vm_agree_on_220_mutants` plus the 0.4c false-statement fixture, each in a planted sealed buffer; native `verify` rejects; the split path stops at a step that returns a verifier code (1 to 99), never logs `aten accepted`, and the state stays InProgress at that step. Prints how many failed at each step and each code.
4. Binding and 5. program rules: as listed above, plus account count and data length for each tag.

## Measurements (CI run 47728859151 on `9a5035c`)

`split_vm` 32 passed. Every step ran as its own transaction at 1,400,000 CU and 256 KiB.

| Fixture | Steps | Total program CU | Largest step | Transactions including upload |
|---|---:|---:|---|---:|
| `wide_fib_cairo_log5` | 14 | 7,748,939 | step 6, 1,037,812 | 41 |
| `wide_fib_cairo_defaults` (log 10) | 23 | 15,526,391 | step 7, 1,035,391 | 97 |
| `wide_fib_cairo_log14` | 31 | 21,705,414 | step 7, 1,034,609 | 179 |

The largest step leaves about 362,000 CU of the 1,400,000 limit and sits just above D9's 1,000,000 target, under its 1,200,000 ceiling. The per-step tables (kind, CU, heap peak per step) are in the CI log and go here when copied.

Model: 2,000 sequences, 10,419 step transactions, 7,321 accepted steps, 3,098 refused, 246 sequences reached Accepted; the counter and status matched the model after every transaction.

Rejection: 227 inputs (the 226 differential mutants and the false-statement fixture), none Accepted, every failing step returned a verifier code. Failed at step 0 (WalkAndTranscript) 73, step 1 (OodsCheck) 1, step 2 (MerkleTree1) 135, step 3 (MerkleTrees0And2) 14, step 11 (FriFirstVerifyAndFold) 3, step 12 (FriInnerCombined 0..2) 1.

## Bite record

`scripts/bite-split.sh`: 41 mutants on `programs/aten/src/state.rs`, each rebuilding only `aten.so` and running only `split_vm`. The whole-path and model tests make every mutant run take about as long as `split_vm` itself; the advisor's figure of 4 seconds per mutant for `bite-upload.sh` will not hold here. Estimate UNVERIFIED until the first CI log gives `split_vm`'s run time.

| Rule | Line, mutant | Test that must fail |
|---|---|---|
| each reachable `StateError` code | 27-31, 33-35, 37-39 moved to a neighbour | its exact-code test |
| state length from the plan | 62 `+ 1` | every test that begins a state |
| binding: buffer address | 69 zeroed | `a_step_on_another_sealed_buffer_is_refused` |
| binding: sealed hash | 70 zeroed | `the_last_step_requires_the_verdict_to_equal_the_binding`, whole path (220 on the last step) |
| BeginVerify data length | 80 `_ => 5` | `wrong_data_length_is_refused_for_every_tag` |
| state owned (Begin) | 82 deleted | `accounts_not_owned_by_the_program_are_refused` |
| state signs Begin | 84 deleted | `begin_needs_the_state_signature`, `a_second_party_cannot_begin_an_account_it_did_not_create` |
| creator signs Begin | 85 deleted | `begin_needs_the_creator_signature` |
| buffer owned (Begin) | 86 deleted | `accounts_not_owned_by_the_program_are_refused` |
| buffer Sealed (Begin) | 89 replaced by a zero hash | `begin_on_an_open_buffer_is_refused` |
| creator recorded is the signer | 92 state key instead | the model test (close by the creator fails) |
| VerifyStep data length | 101 `_ => (5, 0)` | `wrong_data_length_is_refused_for_every_tag` |
| state and buffer owned (Step) | 103, 104 deleted | `accounts_not_owned_by_the_program_are_refused` |
| buffer Sealed (Step) | 108 reads bytes and hash without the Sealed check | `a_step_on_a_buffer_recreated_but_not_sealed_is_refused` |
| step log | 110 renamed | whole path |
| index runs its own operation | 115 always step 0 | whole path |
| verdict equals binding | 122 hash comparison removed | `the_last_step_requires_the_verdict_to_equal_the_binding` |
| accepted is logged | 128 deleted, 157 renamed | whole path |
| CloseState data length | 171 NORET | `wrong_data_length_is_refused_for_every_tag` |
| state owned, creator signs (Close) | 173, 174 deleted | `accounts_not_owned_by_the_program_are_refused`, `close_state_by_a_non_creator_is_refused` |
| recipient is not the state | 176 NORET | `close_state_to_itself_is_refused` |
| only the creator closes | 179 deleted; 179 recipient key passed | `close_state_by_a_non_creator_is_refused`; `close_state_zeroes_every_byte_even_when_funded_again` |
| close zeroes every byte | 180 deleted; 180 only the tag | `close_state_zeroes_every_byte_even_when_funded_again` |
| close arithmetic checked | 184 wrapping add | `close_state_refuses_a_recipient_balance_that_would_overflow` |
| close moves the lamports | 186, 187 deleted | the model test (the runtime rejects the unbalanced close) |

## Not covered

- Codes 305 and 309 are unreachable (above). 221 needs a verifier that returns a verdict at the wrong step.
- The statement-id and config-id comparisons at 123 and 124 cannot differ: both sides come from the same plan. Removing them survives; the proof-hash comparison at 122 is the one that bites.
- The state's own writable flag and the buffer's read-only flag are left to the runtime, as for the buffer instructions.

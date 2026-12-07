# Notes 1.3: uploading a proof of a megabyte

Branch `t3/m1-upload`, from `origin/main` at `41b9223`. Brief: `BRIEF-1.3-large-upload.md`.

## Files

| File | Change |
|---|---|
| `crates/aten-buffer/src/lib.rs` | `MAX_PROOF_LEN` 196,608 to 2,097,152; `init` checks `total_len` before the all-zero rule; the all-zero rule is checked four 8-byte words per loop turn |
| `crates/aten-buffer/tests/rules.rs`, `tests/model.rs` | scan positions, the new order, the new limit |
| `scripts/bite-buffer.sh` | the old scan mutant moved to the new line; six scan mutants |
| `tests/vm-tests/tests/upload_vm.rs` | measurements at 147,516, 1,131,364 and 2,097,152 bytes; a buffer at the limit; one byte over |
| `tools/aten-cli/src/{main,rpc,wire}.rs` | windowed Writes, request counts, `upload`, resume writes only differing chunks, Seal requests 1.4M CU |
| `scripts/e2e-validator.sh` | CLI unit tests and a mutant of the resume filter; the megabyte scenario |
| `docs/CLIENT.md` | the above |

`programs/aten/src/` did not change, but the program links `aten-buffer`, so `aten.so`'s bytes and hash change. The devnet program needs the upgrade after review.

## The limit (CI run 47759970776, commit `b7bc974`, all six jobs passed)

| Measurement | Value |
|---|---|
| InitBuffer at 147,516 bytes | 57,062 CU |
| InitBuffer at 1,131,364 bytes | 426,050 CU |
| InitBuffer at 2,097,152 bytes | 788,198 CU (transaction 788,498) |
| Seal at 147,516 bytes | 75,541 CU |
| Seal at 1,131,364 bytes | 567,465 CU |
| Seal at 2,097,152 bytes | 1,050,359 CU (transaction 1,050,509) |
| One Write of 1,023 bytes | 1,707 CU |
| CloseBuffer | 1,907 CU |
| Scan cost | 0.376 CU a byte; Seal's Keccak-256 0.501 |

`upload_measurements` asserts both InitBuffer and Seal at 2 MiB stay at or under 1,200,000 CU, which leaves 200,000 of the 1,400,000 limit. Seal is the tighter of the two, so the limit is set by the hash, not the scan. 2 MiB is where the brief aimed; the measured headroom would allow about 2.4 MB for Seal at the same margin, and I did not go past the target.

## How the scan got there

| Scan | CU a byte | Source |
|---|---|---|
| byte loop (milestone 0) | 5.0 | NOTES-0.3b, run 47721570788: 121,005 CU at 23,866 account bytes, 363,165 at 72,298 |
| one word a turn, `chunks_exact(8)` | 0.75 | run 47759173550, commit `98df7fa`: InitBuffer 112,364 CU at 147,516 bytes (739,915 with the byte loop) and 850,250 at 1,131,364 |
| four words a turn, `chunks_exact(32)` | 0.376 | run 47759970776, commit `b7bc974` |

An earlier version read words with `align_to`, which needs `unsafe`; the crate has none, so it was replaced. At 0.75 CU a byte InitBuffer at 2 MiB did not fit, and the MAX + 1 test failed with `ProgramFailedToComplete`, because the scan of a 2 MiB account ran before `total_len` was checked. Both were fixed in `b7bc974`.

## The order of checks in `init` changed

| | 1 | 2 | 3 | 4 |
|---|---|---|---|---|
| before (`41b9223`) | all zero (`NotZeroed`) | `total_len` is 0 (`BadTotalLen`) | `total_len` above max (`BadTotalLen`) | length (`BadLength`) |
| after (`b7bc974`) | `total_len` is 0 (`BadTotalLen`) | `total_len` above max (`BadTotalLen`) | all zero (`NotZeroed`) | length (`BadLength`) |

Every rule is the same rule. What changes is which code an account breaking two rules gets: a non-zero account with `total_len` 0 or above the limit now gets 101 (`BadTotalLen`) where it got 100 (`NotZeroed`). Both refuse; nothing is written in either order. The model in `tests/model.rs` follows the new order and `library_matches_model` checks it. The reason: a `total_len` above the limit is now refused before a scan that could cost more than the whole transaction.

## Rules of `aten-buffer` and their tests, before and after

Line numbers are in `crates/aten-buffer/src/lib.rs`. "Before" is NOTES-0.3a (commit `41b9223`); only the lines in `init` and the scan moved.

| Rule | Test (`tests/rules.rs`) | Guarded line before | Guarded line after |
|---|---|---|---|
| init only on an all-zero account | `init_rejects_nonzero_account` | 93 NORET; 92 weakened to first and last byte | 99 NORET; 98 weakened to first and last byte; scan mutants at 172, 174, 175 (below) |
| init: `total_len` above zero | `init_rejects_zero_total_len`, `init_rejects_total_len_above_max` (on a non-zero account) | 96 NORET | 93 NORET |
| init: `total_len` at most `MAX_PROOF_LEN` | `init_rejects_total_len_above_max` | 99 NORET | 96 NORET |
| init: length is header plus `total_len` | `init_rejects_wrong_account_length` | 102 NORET | 102 NORET |
| init writes tag, version, Open, authority, `total_len` | `init_writes_the_header` | 104 to 108 deleted | 104 to 108 deleted |
| write: Open | `write_requires_open` | 117 | 117 |
| write: authority | `write_requires_authority` | 120; 86 weakened | 120; 86 weakened |
| write: non-empty chunk | `write_rejects_empty_chunk` | 123 | 123 |
| write: end at most `total_len` | `write_rejects_chunk_past_total_len`, `write_chunk_ending_at_total_len` | 128; 127 `>` to `>=` | 128; 127 |
| write: checked `offset + len` | `write_rejects_overflowing_offset` | 126 | 126 |
| seal: Open | `seal_requires_open` | 139 | 139 |
| seal: authority | `seal_requires_authority` | 142 | 142 |
| seal hashes exactly the proof, stores it, sets Sealed | `seal_hashes_exactly_the_proof_and_stores_it` | 144, 145, 146 | 144, 145, 146 |
| sealed_proof only when Sealed | `sealed_proof_requires_sealed` | 154 | 154 |
| sealed_proof returns proof and hash | `sealed_proof_returns_the_proof_and_its_hash` | 157 | 157 |
| can_close: authority, any state | `can_close_requires_authority_in_any_state` | 164 | 164 |
| can_close validates the header | `every_op_rejects_wrong_tag` | 162 | 162 |
| every op: at least a header | `every_op_rejects_inconsistent_length` | 57 | 57 |
| every op: tag | `every_op_rejects_wrong_tag` | 60; 59 weakened | 60; 59 weakened |
| every op: version | `every_op_rejects_wrong_version` | 63 | 63 |
| every op: unknown state | `every_op_rejects_unknown_state` | 68 | 68 |
| every op: header `total_len` not zero | `every_op_rejects_forged_total_len` | 74 | 74 |
| every op: header `total_len` at most the limit | `every_op_rejects_forged_total_len` | 77 | 77 |
| every op: length matches header | `every_op_rejects_inconsistent_length` | 80 | 80 |
| nothing changes on error | the `rejects` helper | each error line | each error line |
| after Sealed nothing changes | `sealed_account_is_frozen`, the model | 117, 139, 93 (NotZeroed) | 117, 139, 99 (NotZeroed) |

New scan mutants, each killed by `init_rejects_nonzero_account` (positions in 96-byte and 82-byte accounts: each word of the first block, the last block, the remainder):

| Line | Mutant | What it skips |
|---|---|---|
| 172 | `data[1..].chunks_exact(32)` | the first byte |
| 174 | drop `word(b, 8)` | the second word of every block |
| 174 | drop `word(b, 24)` | the last word of every block |
| 174 | `blocks.skip(1)` | the first block |
| 174 | `blocks.rev().skip(1)` | the last block |
| 175 | `rest` check replaced by `true` | the bytes after the last whole block |

Counts in run 47759970776: `aten-buffer` 27 rule tests and the model test pass; `bite-buffer.sh` 41 mutants killed (35 before, plus 6); `upload_vm` 33 tests pass (31 before, plus `a_buffer_of_max_proof_len_fills_seals_and_closes` and `a_buffer_of_max_proof_len_plus_one_is_refused`); `bite-upload.sh` 47 killed; `bite-split.sh` 43 killed.

## The client

Before: every `Write` thread fetched its own blockhash, sent one transaction, polled `getSignatureStatuses` for that one signature four times a second, checked `getBlockHeight` every 2 s, rebroadcast every 2 s, then fetched the transaction for its fee. Per chunk that is one `getLatestBlockhash`, one `getTransaction` and several status reads.

After (`write_chunks_and_seal` in `tools/aten-cli/src/main.rs`):

- Windows of 128 Writes share one blockhash. `--concurrency` threads send them; the RPC node resends each until its blockhash expires, so the client does not rebroadcast.
- One `getSignatureStatuses` request a second reads every open signature of the window (the RPC takes up to 256). `getBlockHeight` is read every third second, before the statuses: once the height is past the window's `lastValidBlockHeight`, a signature the node has not seen will never land and its chunk goes to a later window. A signature already seen but not yet confirmed keeps being read.
- A chunk refused at preflight, or failed on chain, stops the upload with its code and logs. A send lost on the way is left to the status reads.
- The fee of one Write is read once with `getTransaction` and counted for each confirmed Write; all Writes have the same signer and instructions. The megabyte scenario checks the total against the payer's balance.
- A Write of the same bytes twice leaves the buffer as it was (`repeated_chunks` in `rules.rs`). A chunk goes to a later window only after its first transaction can no longer land.
- The 429 retry in `call_raw` is unchanged.
- `resume` on an Open buffer now writes only the chunks whose bytes on chain differ from the file (`chunks_to_write`, test `chunks_to_write_covers_every_byte_and_skips_only_chunks_already_on_chain`). `e2e-validator.sh` runs the CLI unit tests and requires that flipping its filter (`!=` to `==`) fails that test.
- Every command prints `rpc_requests` and one `rpc.<method>` line per method; a 429 retry counts again. `a_429_answer_is_retried` now also checks the count.
- Found while doing this: the Seal transaction set no compute limit, so it had the 200,000 default. Seal costs 567,465 CU at 1,131,364 bytes, so the old client could not have sealed a megabyte. Seal now requests 1,400,000 like InitBuffer.
- New subcommand `upload --file` uploads, seals, compares the sealed hash with the client's Keccak-256 of the file, and closes.

## The megabyte on a validator

Scenario 7 of `scripts/e2e-validator.sh`: 1,131,364 bytes from Python's `random.Random(20261207).randbytes`, uploaded with `aten-cli upload`. The script checks `sealed_hash` equals `client_hash`, rent locked equals rent returned, the client's fee total equals the payer's balance drop, and the buffer is gone. It prints the transaction count, fees, wall time and request counts.

CI run 47764800813, commit `da05302`, all six jobs passed and all 7 validator scenarios passed. `e2e-validator.sh` stops on a surviving resume mutant, so its success also means that mutant was killed.

| Megabyte blob, 1,131,364 bytes | Value |
|---|---|
| Transactions | 1,109 (create + InitBuffer, 1,106 Writes, Seal, CloseBuffer) |
| Fees | 5,550,000 lamports (create + InitBuffer has two signatures), equal to the payer's balance drop |
| Rent locked and returned | 7,875,727,200 lamports |
| Wall time | 10.59 s |
| RPC requests | 1,144 |

| Method | Requests |
|---|---|
| `sendTransaction` | 1,109 (one per transaction: no Write was resent) |
| `getSignatureStatuses` | 16 |
| `getLatestBlockhash` | 12 (9 Write windows, plus InitBuffer, Seal, CloseBuffer) |
| `getTransaction` | 4 (one Write fee, plus InitBuffer, Seal, CloseBuffer) |
| `getAccountInfo` | 2 |
| `getMinimumBalanceForRentExemption` | 1 |

The old client did not count requests, so there is no measured before figure. From its code each Write cost at least one `getLatestBlockhash`, one `sendTransaction`, one `getSignatureStatuses` and one `getTransaction`: at least 4,424 requests for 1,106 Writes, against 1,144 for the whole run now. The status reads went from at least one per Write to 16 for the run.

The three fixtures, same run, against run 47751639940 before the change: transactions and fees unchanged (43 and 225,000; 99 and 505,000; 181 and 915,000), wall time 8.32 to 7.83 s, 14.66 to 11.89 s, 22.21 to 16.21 s.

Not tested on a validator: an interrupted upload finished by `resume` (the unit test and its mutant cover the chunk filter only), the expiry path that moves an unseen Write to a later window (no Write was lost in this run), and the public devnet RPC.

## Review M: three client findings

The reviewer found nothing against `aten-buffer` or the handlers. Three findings on the client, all about fees or recoverable rent. Each has a test in `tools/aten-cli/tests/upload_rpc.rs` that runs `aten-cli upload --keep` on 2,500 bytes (three Writes) against a fake RPC on a local `TcpListener`. The fake keeps the buffer with `aten_buffer::init`, `write` and `seal`, so a Write that lands really changes the bytes the client reads back. The tests were committed alone first (`61d16b3`), then the fixes.

| # | Finding | Test | Fix |
|---|---|---|---|
| 1 | A fee lookup that keeps answering null after a confirmed Write exits through `?` before Seal, leaving rent in an Open buffer | `a_fee_lookup_that_finds_nothing_does_not_stop_the_upload`: `getTransaction` always null; the upload must seal and report 5 transactions, 5 with unknown fee, 0 lamports | `ConfirmedTx::fee` is `Option<u64>`; a missing record counts in `fee_unknown_txs` instead of failing (and instead of the old silent 5,000 in `send_and_confirm`). The Write fee is looked up once whatever the answer |
| 2 | `buffer=` is printed only after every Write and Seal succeed | `the_buffer_address_is_printed_before_the_first_write`: every Write refused with Custom(110); stdout must still name the buffer InitBuffer created, and stderr the `resume` line | `upload_and_seal_buffer` prints `buffer=` and the `resume` command as soon as InitBuffer is confirmed; the later prints in `verify` and `upload` are gone |
| 3 | A Write that landed but whose status left the node's cache reads as null after expiry and is sent again: a second fee, counted once | `writes_whose_status_was_lost_are_not_sent_again`: Writes land but their statuses read null and the blockhash has expired; each Write must be sent once, 3 with unknown fee, fees 10,000 (InitBuffer and Seal) | after expiry, signatures still unseen are checked against the buffer: a chunk whose bytes are there counts as landed with unknown fee, only the others are requeued. If the buffer cannot be read they are all requeued, as before |

Failing before the fix: CI run 47770420815 on `61d16b3`, job e2e: `tests/upload_rpc.rs`, `test result: FAILED. 0 passed; 3 failed`, panics at `tests/upload_rpc.rs:199:28`, `207:5` and `227:5`.

Passing after the fix: CI run 47768330076 on `3a3e2fc`, all six jobs green; `tests/upload_rpc.rs`: `test result: ok. 3 passed; 0 failed`.

Limit of fix 3: a chunk whose bytes were already in the buffer (for example a chunk of zeros) counts as landed even if its Write never did. That can only overcount transactions by those chunks, never leave wrong bytes in the buffer.

`docs/CLIENT.md` now also says that Seal's priority fee is charged on 1,400,000 requested units: at 1,000,000 micro-lamports a unit, 1,400,000 lamports against 200,000 before.

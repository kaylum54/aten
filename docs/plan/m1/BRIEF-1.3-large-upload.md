# Brief 1.3: uploading a proof of a megabyte

BRIEF FOR: sub builder (Opus), the thread that built the upload path and the split wiring
Read first: `AGENTS.md` (the build line changed: SBPF v3), `docs/plan/m0/DECISIONS.md` D10 and D12, `docs/plan/m0/NOTES-0.3b.md`, `docs/devnet/README.md` (what one upload cost on devnet) and `docs/CLIENT.md`.

## Goal

A Cairo proof is 596,164 to 1,131,364 bytes and will grow with the program proven. Today `MAX_PROOF_LEN` is 196,608 bytes, because InitBuffer checks that the new account is all zero at about 5 compute units a byte. The upload path must take a proof of at least 1,131,364 bytes at a real cluster's limits, and the client must be able to send it through a public RPC in reasonable time. The devnet upload of 145 chunks took about 17 minutes, nearly all of it waiting on the RPC's rate limit; 1,106 chunks at that rate is over two hours.

## Ownership and base

Branch `t3/m1-upload` from `origin/main`. You own `crates/aten-buffer/**`, the upload handlers in `programs/aten/src/` (InitBuffer, Write, Seal, CloseBuffer and nothing else), `tests/vm-tests/tests/upload_vm.rs`, `scripts/bite-buffer.sh`, `scripts/bite-upload.sh`, `tools/aten-cli/**`, `scripts/e2e-validator.sh`, `docs/CLIENT.md` and `docs/plan/m1/NOTES-1.3.md`. Do not touch the verification handlers, `crates/aten-verifier/**`, `crates/aten-vstate/**` or `vendor/**`. You run nothing locally; the advisor runs CI and returns the trimmed log.

## Work

1. **The limit.** Raise `MAX_PROOF_LEN` to the largest size at which InitBuffer and Seal each still fit one transaction at 1,400,000 compute units with margin, and no further: D10's rule stands, a limit nobody can reach is a false claim. The target is 2 MiB. The all-zero rule stays exactly as it is; only the way it is checked gets cheaper (D10 names a scan over machine words). If one transaction cannot cover 2 MiB, report the measured ceiling and what a scan split across transactions would take, before building that.
2. **Proof at the limit.** A test in the VM at the real limits that creates, fills, seals and closes a buffer of exactly `MAX_PROOF_LEN` bytes, and one that is refused at `MAX_PROOF_LEN + 1`. Print the compute units of InitBuffer and Seal at 147,516 bytes, 1,131,364 bytes and the limit. Every existing upload rule keeps its test, and both mutation scripts keep killing every mutant; add mutants for the new scan (a word skipped, the tail bytes after the last whole word skipped, the first byte skipped).
3. **The client.** `aten-cli` sends one `getSignatureStatuses` request per transaction four times a second. Make the upload confirm many Writes with one request and share one blockhash across a window of Writes, keeping the retry on HTTP 429 and the resend of lost chunks. Print at the end how many RPC requests the run made, by method. A repeated Write of the same bytes must stay harmless, and `resume` must still finish an interrupted upload.
4. **On a real validator.** Add a scenario to `scripts/e2e-validator.sh`: upload, seal and close a 1,131,364-byte blob of fixed pseudo-random bytes (generated in the script from a fixed seed, not a real proof), checking the sealed hash in the buffer against the Keccak-256 the client computes over the same bytes. Print the transaction count, fees, wall time and RPC request counts.

## Rules

- This is reviewed code from milestone 0 (`REVIEW-0.3a-buffer.astra.md`, `REVIEW-0.3b-upload.astra.md`). Change the least that reaches the goal, and list in the notes every rule of `aten-buffer` with the test that guards it, before and after.
- The program's bytes will change, so its hash will too. Say so in the report; the devnet program is upgraded by the advisor after review.
- Compute every figure from a run's log and name the run.

## Return

At most 15 lines: branch and commit, the new limit and the measured compute units behind it, the mutation counts, the request counts and wall time of the megabyte upload, and anything in this brief that turned out false.

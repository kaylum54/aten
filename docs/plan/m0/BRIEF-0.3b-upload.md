# Brief 0.3b: proof upload in the program

BRIEF FOR: sub builder (Opus)
Read first: `AGENTS.md`, `ROADMAP.md` (step 0.3), `docs/plan/m0/NOTES-0.3a.md` (above all "What the program must enforce"), `docs/plan/m0/REVIEW-0.3a-buffer.astra.md`, `crates/aten-buffer/src/lib.rs`, `programs/aten/src/lib.rs`, `tests/vm-tests/tests/aten_vm.rs` (how the VM tests load the program and build transactions).

## Goal

Wire `crates/aten-buffer` into `programs/aten`: a proof is uploaded in chunks into a buffer account, sealed, verified from the sealed buffer, and the buffer closed. Every rule the library leaves to the program is enforced and tested in the VM. This closes step 0.3.

## Rules for this step

- You own `programs/aten/**`, `tests/vm-tests/tests/upload_vm.rs` (new), `tests/vm-tests/Cargo.toml` and its lockfile if a dependency is needed, the root `Cargo.lock`, and `docs/plan/m0/NOTES-0.3b.md`. In `tests/vm-tests/tests/aten_vm.rs` you may change only how instruction data for the existing verify instruction is encoded. Touch nothing else; `crates/aten-buffer` changes only if you find a defect, and then say so first in your report.
- Run nothing locally. Commit, report the hash, and the advisor runs CI (`scripts/ci-program.sh` builds both programs for SBF and runs the host and LiteSVM tests on a clean runner) and sends you the log. Expect several round trips; keep each commit small enough to debug from a log.
- No Anchor, no new dependencies beyond the `solana-*` crates the program already uses, unless you justify one in the notes.

## Instructions (first byte of the data is the tag)

| Tag | Name | Data after the tag | Accounts |
|---|---|---|---|
| 0 | VerifyRaw | optional `log_n_rows` (1 byte) | proof account (read) |
| 1 | InitBuffer | `total_len` u32 little endian | buffer (writable, signer), authority (signer) |
| 2 | Write | `offset` u32 little endian, then the chunk | buffer (writable), authority (signer) |
| 3 | Seal | none | buffer (writable), authority (signer) |
| 4 | CloseBuffer | none | buffer (writable), authority (signer), recipient (writable) |
| 5 | VerifySealed | `log_n_rows` (1 byte) | buffer (read) |

- **VerifyRaw** is today's instruction, unchanged in behaviour (it logs a verdict for whatever bytes the account holds). Empty data keeps meaning VerifyRaw with the default size, so only its one-byte form changes encoding.
- **InitBuffer.** The buffer is created by the client with a top-level System `CreateAccount` in the same transaction, owned by this program, with exactly `HEADER_LEN + total_len` bytes. The program requires: buffer owned by this program; buffer is a signer (so nobody can initialise an account its creator has not initialised yet and take its rent); authority is a signer; then `aten_buffer::init`.
- **Write, Seal, CloseBuffer.** Buffer owned by this program; authority is a signer; then the library call with the authority's key. Seal hashes with the `sol_keccak256` syscall and nothing else. CloseBuffer zeroes every byte of the data, moves all lamports to the recipient with checked arithmetic, and refuses a recipient equal to the buffer.
- **VerifySealed.** Buffer owned by this program; `aten_buffer::sealed_proof`; `verify_syscall` on those bytes; require the verdict's proof hash to equal the sealed hash (a mismatch is its own error); log the verdict as VerifyRaw does.
- Errors: map each `BufferError` to its own `ProgramError::Custom` code from 100 up, and each program-level rule (not owned, missing signer, bad recipient, hash mismatch, bad instruction data) to its own code from 200 up. Verifier codes stay as they are.
- Every instruction rejects extra or missing accounts and data of the wrong length.

## Tests, in LiteSVM (`upload_vm.rs`)

1. The whole path for `wide_fib_cairo_log5` (23,788 bytes; the program has no test parameters, so the small fixture cannot be used): create and init in one transaction, write every chunk, seal, VerifySealed with a compute budget and heap frame that the measurements in `NOTES-0.2.md` say suffice, the logged verdict equal to native `verify`, and its proof hash equal to the sealed hash and to Keccak-256 of the fixture. Then close, with the recipient's balance up by the buffer's lamports and the account gone.
2. Chunks out of order, repeated chunks, and a truncated upload that is sealed: the sealed hash differs and VerifySealed rejects with a verifier code.
3. One test per program-level rule, each asserting the exact code, each built to fail if the rule is removed: buffer not owned by the program (for every instruction that takes one), authority not a signer, wrong authority, InitBuffer without the buffer's signature, InitBuffer by a second party on an account created but not yet initialised, re-init, write after seal, seal twice, VerifySealed on an open buffer, VerifySealed on a closed buffer, VerifySealed on a state-like account with another tag, close by a non-authority, close to the buffer itself, wrong data length for each tag, an unknown tag.
4. A sealed buffer cannot change: after sealing, every instruction that could write fails and the data is byte-identical.
5. Measurements, printed and copied into the notes: the largest chunk that fits in one real transaction (serialise the transaction and check it against 1,232 bytes; the design estimated 1,023); compute units for InitBuffer at 23,866 and at 72,298 bytes (the all-zero scan), for one Write, for Seal at both sizes, and for CloseBuffer; and whether InitBuffer still fits one transaction at `MAX_PROOF_LEN` (1 MiB). If it does not, report the largest size that does; do not change the constant yourself.
6. The bite record for every rule in (3), in `NOTES-0.3b.md`: the line removed and the test that failed. You cannot run it; list for each rule the line and the test, and the advisor will run a scripted version in CI as for the buffer library. Write that script as `scripts/bite-upload.sh` only if it can work by `sed` on `programs/aten/src` followed by `scripts/ci-program.sh`; say in your report how long one mutant takes if you can estimate it from the CI log.

## Done when

- CI passes on a clean runner and the log shows the measurements.
- `NOTES-0.3b.md` maps every item of "What the program must enforce" in `NOTES-0.3a.md` to the line that enforces it and the test that guards it.

## Return

At most 15 lines: branch, commit hash, the instruction table as built, the measurements, and any rule you could not enforce or test.

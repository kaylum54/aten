# Brief 0.4d: split verification in the program

BRIEF FOR: sub builder (Opus)
Read first: `docs/plan/m0/DECISIONS.md` D6, D9 and D10, `crates/aten-vstate/src/lib.rs` and `docs/plan/m0/NOTES-0.4b.md`, `docs/plan/m0/BRIEF-0.4c-steps.md`, and on branch `t3/s-two-vm-spike` the file `crates/aten-verifier/src/split.rs` (the interface: `plan`, `Plan::n_steps`, `Plan::payload_len`, `step_syscall`).

## Goal

The program verifies a sealed proof across many transactions, each inside a real cluster's limits (1,400,000 compute units, 256 KiB heap), and records acceptance in a state account. This closes step 0.4 and is the gate for milestone 0: any interleaving of steps reaches the same verdict as the native verifier.

The main builder is writing the step bodies behind that interface now. You write the handlers and the tests against the interface in parallel. Your path tests cannot pass until the step bodies land; everything else can.

## Ownership and base

Branch from `main`, then `git merge t3/s-two-vm-spike` to get the interface; merge it again whenever the advisor says it moved. You own `programs/aten/**`, a new `tests/vm-tests/tests/split_vm.rs`, `tests/vm-tests/Cargo.toml` and its lockfile for a dependency you need, `scripts/bite-split.sh`, `docs/plan/m0/NOTES-0.4d.md`. Do not touch `crates/**`, `programs/aten-profile/**`, `tests/vm-tests/tests/aten_vm.rs`, `upload_vm.rs` or `vendor/**`. If the interface lacks something you need, say so in your report; do not edit it. You run nothing locally; the advisor runs CI.

## Instructions

| Tag | Name | Data after the tag | Accounts |
|---|---|---|---|
| 6 | BeginVerify | `log_n_rows` (1 byte) | state (writable, signer), buffer (read), creator (signer) |
| 7 | VerifyStep | `log_n_rows` (1 byte), `index` u16 little endian | state (writable), buffer (read) |
| 8 | CloseState | none | state (writable), creator (signer), recipient (writable) |

- **BeginVerify.** The client creates the state account in the same transaction with a top-level System `CreateAccount`, owned by this program, with exactly `aten_vstate` header length plus `plan.payload_len()` bytes. The program requires: state owned by this program and a signer (the same reason as InitBuffer); creator a signer; buffer owned by this program and Sealed (`aten_buffer::sealed_proof`). The binding is the buffer's address, the sealed hash, the statement id and the config id. Then `aten_vstate::begin` with the plan's step count.
- **VerifyStep.** No signer: anyone may submit a step (D6). The program requires both accounts owned by this program, rebuilds the plan from `log_n_rows`, reads the sealed proof and its hash from the buffer, rebuilds the binding from what it sees now, and calls `aten_vstate::step` with `index` and a closure that runs `split::step_syscall` on the state's body. On the last step the closure also requires the returned verdict's proof hash, statement id and config id to equal the binding; a mismatch is its own error. Nothing but `aten_vstate::step` writes the step counter or the status. A failed step returns its error and changes nothing.
- **CloseState.** `aten_vstate::can_close`, zero every byte, move all lamports with checked arithmetic, refuse a recipient equal to the state.
- Logs: each step logs `aten step <index>/<n_steps>`. The last logs `aten accepted: state=<key> buffer=<key> proof_hash=.. statement_id=.. config_id=..`. No other instruction logs a line starting `aten accepted`.
- Errors: each `StateError` gets its own `Custom` code from 300 up; new program-level rules get codes from 220 up. Existing codes do not move.
- Every instruction rejects extra or missing accounts and data of the wrong length.
- No instruction to query acceptance: another program or a client reads the state account (owner, tag, status Accepted, binding). Document that layout in the notes as the interface.

## Tests, in LiteSVM (`split_vm.rs`)

Every step transaction in these tests sets the compute limit to 1,400,000 and the heap to 256 KiB, the real limits. No test raises them.

1. **The whole path** for `wide_fib_cairo_log5`, `wide_fib_cairo_defaults` and `wide_fib_cairo_log14`: upload, seal, begin, every step in its own transaction, state Accepted, `aten_vstate::accepted` equal to the native verdict (for log 14, where the one-transaction `verify` returns the budget error, equal to the ids of the split path run natively). Print compute units and heap peak per step, the largest step, the total, and the number of transactions including upload.
2. **Interleavings.** A step out of order, a repeated step, a step after Accepted: each fails with its exact code and the state is byte-identical. Steps sent by different fee payers work. A model test: at least 2,000 random sequences of step indices against one proof (use the smallest fixture), checking after every transaction that the counter moved only on the right index and that Accepted appears exactly when every step has run in order.
3. **Rejection.** For every mutant in the differential set `aten_vm.rs` already builds (read how it is generated and build the same set; do not edit that file), the split path never reaches Accepted, the failing step returns a verifier code, and native `verify` rejects too. Print how many mutants failed at each step index.
4. **Binding.** Each must fail with its exact code and leave the state unchanged: a step given another sealed buffer; another `log_n_rows`; the buffer closed midway; the buffer closed and re-created at the same address with other bytes and sealed; a state begun on an Open buffer; begin twice. After the buffer is closed, an Accepted state still reads as Accepted.
5. **Program rules**, one test per rule with the exact code, built to fail if the rule is removed: state or buffer not owned by the program (each instruction), BeginVerify without the state's signature, by a second party on an account created but not begun, wrong state length, CloseState by a non-creator, to the state itself, close zeroing (close and re-fund in one transaction, every byte zero), close arithmetic near `u64::MAX`, account count and data length for each tag, each `StateError` mapping.
6. `scripts/bite-split.sh` in the form of `scripts/bite-upload.sh` (one mutant took 4 seconds on the runner), covering every rule in 4 and 5 and the verdict-equals-binding check.

## Done when

- CI passes with the step bodies merged in, at the real limits, on all three fixtures.
- `NOTES-0.4d.md` holds the per-step table, the interface of the state account, the rule-to-line-to-test map and the bite record.

## Return

At most 15 lines: branch, commit, what compiles and passes without the step bodies, what waits for them, and anything in the interface that does not fit.

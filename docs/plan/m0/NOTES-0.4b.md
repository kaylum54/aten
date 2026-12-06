# Notes 0.4b: the verification state rules as pure logic

Builder: Opus, branch `t3/state-account-rules-library`. Written 6 December 2026. The builder compiles and runs nothing: the brief forbids local runs.

CI on `1045671`: 29 rule tests passed; the model ran 200,000 sequences and 4,096,743 operations and reached Accepted 56,242 times; `scripts/bite-vstate.sh` killed 57 of 57 mutants. The fix round after Astra's review (`docs/plan/m0/REVIEW-0.4b-state.astra.md` on `main`) is UNVERIFIED until the next CI run. Locally, each of its 72 mutants was applied with `sed` to a scratch copy of `src/lib.rs` and changes the file; whether they compile and are killed is for CI.

AGENTS.md asks for each new test to be shown to bite with the failing output recorded here. The bite script does that for every guarded line; its CI log is the record.

## Files

- `crates/aten-vstate/src/lib.rs`: the library. `#![no_std]`, no `alloc`, no dependencies, its own workspace, overflow checks on in release and bench.
- `crates/aten-vstate/tests/rules.rs`: one test per rule and the explicit cases.
- `crates/aten-vstate/tests/model.rs`: 200,000 random sequences against a reference model.
- `crates/aten-vstate/tests/common/mod.rs`: creator A, signers B, C and D that differ from it only in the last, the first and an interior byte; `BIND`, whose field k byte i is `40k + i` so a shifted or swapped field never passes for another; `bind_with(field, byte)`; the test error type.
- `scripts/ci-vstate.sh`: `cargo test --release -- --nocapture` with `RUSTFLAGS=-C overflow-checks=on`. This also runs the `compile_fail` doctest on `Verdict`.
- `scripts/bite-vstate.sh`: 72 mutants. Fails on any mutant that survives, does not apply or does not compile. It runs the quick rule tests first, and the model and doctest only when they pass.

## Public API

```rust
pub struct Binding { pub buffer: [u8; 32], pub proof_hash: [u8; 32], pub statement_id: [u8; 32], pub config_id: [u8; 32] }
pub struct Verdict { /* private */ }  // proof_hash(), statement_id(), config_id() -> [u8; 32]
pub fn begin(data: &mut [u8], expected_len: usize, n_steps: u16, creator: &[u8; 32], binding: &Binding) -> Result<(), StateError>
pub fn step<E: From<StateError>>(data: &mut [u8], expected_len: usize, n_steps: u16, index: u16, binding: &Binding,
    work: impl FnOnce(&mut [u8]) -> Result<(), E>) -> Result<(), E>
pub fn accepted(data: &[u8], expected_len: usize, n_steps: u16) -> Result<Verdict, StateError>
pub fn can_close(data: &[u8], signer: &[u8; 32]) -> Result<(), StateError>
```

Plus the layout constants, `TAG`, `VERSION` and `StateError`. `step` returns the program's own error type, which must implement `From<StateError>`; `work`'s error passes through unchanged. Only `accepted` can make a `Verdict`: its fields are private and it has no public constructor. A `compile_fail` doctest builds one outside the crate.

## Layout

| Bytes | Field |
|---|---|
| 0..8 | tag `ATENVST\0` (frozen across versions) |
| 8 | version, 1 |
| 9 | status: 1 InProgress, 2 Accepted |
| 10..12 | `next_step`, u16 little endian |
| 12..14 | `n_steps`, u16 little endian, written once by `begin` |
| 14..46 | creator (frozen across versions) |
| 46..78 | buffer address |
| 78..110 | sealed proof hash |
| 110..142 | statement id |
| 142..174 | config id |
| 174.. | body, `expected_len - 174` bytes, at least 1 |

The tag and creator offsets must not move in any later version: `can_close` reads only them, so a creator can close an account of any version. Any change to what a step does or to the body layout must bump `VERSION`. The stored `n_steps` catches a changed count, but it cannot see a changed meaning at the same count.

Header checks for `step` and `accepted`, in order, which the model copies: length equals `expected_len` (`BadLength`), length above 174 (`BadLength`), tag (`BadTag`), version (`BadVersion`), status 1 or 2 (`BadStatus`), `n_steps` passed is not zero (`BadStepCount`), stored `n_steps` equals the one passed (`WrongStepCount`), `next_step < n_steps` when InProgress and `next_step == n_steps` when Accepted (`BadNextStep`). Then `step` checks InProgress, `index == next_step`, and the four binding fields in layout order (`WrongBinding`); `accepted` checks Accepted. `begin` checks all zero, then length, then length above 174, then `n_steps` not zero. `can_close` checks length at least 174 (`BadLength`), the full tag (`BadTag`) and the creator (`WrongSigner`), and nothing else.

## Rule to test to mutant

Line numbers are in `src/lib.rs` at this commit and match `scripts/bite-vstate.sh`. "Remove" deletes the `return` inside the `if`, leaving its body empty. "First and last byte" replaces a comparison of an 8- or 32-byte field with one of only its first and last bytes.

| Rule | Test (`tests/rules.rs`) | Mutants it kills |
|---|---|---|
| header: length equals `expected_len` | `every_op_rejects_wrong_length` (one short, one long, wrong `expected_len` both ways) | 103 remove |
| header: account longer than the header | `every_op_rejects_account_without_body` (exactly 174, and 173) | 106 remove; 105 `<=` to `<` |
| header: tag | `every_op_rejects_wrong_tag` (byte 0, 3, 7; never-begun account) | 109 remove; 108 first and last byte |
| header: version | `every_op_rejects_wrong_version` (0, 2, 255) | 112 remove |
| header: status 1 or 2 | `every_op_rejects_unknown_status` (0, 3, 255) | 116 remove; 115 weakened to `status == 0` |
| header: `n_steps` at least 1 | `every_op_rejects_zero_n_steps` (incl. forged stored 0, Accepted at `next_step` 0) | 119 remove |
| header: stored `n_steps` equals the one passed | `every_op_rejects_wrong_step_count` (1, N-1, N+1, N+256, u16::MAX; stored N+256 passed N), `schedule_change_is_rejected` | 123 remove; 122 `!=` to `<`; 122 `!=` to `>`; 121 low byte only; 121 high byte only |
| header: `next_step` read as both bytes | `next_step_uses_both_bytes` (300 steps), `every_op_rejects_inconsistent_next_step` (`N + 256`) | 125 low byte only; 125 high byte only |
| header: InProgress needs `next_step < n_steps` | `every_op_rejects_inconsistent_next_step` (N, N+1, N+256, u16::MAX) | 127 remove; 126 `>=` to `>` |
| header: Accepted needs `next_step == n_steps` | `every_op_rejects_inconsistent_next_step` (0, N-1, N+1, N+256, u16::MAX) | 130 remove; 129 `!=` to `<`; 129 `!=` to `>` |
| begin: account all zero | `begin_rejects_nonzero_account` (begun account; only non-zero byte first, each `next_step` byte, each `n_steps` byte, mid-header, mid-body, last) | 152 remove; 151 first and last byte; 151 counter bytes 10..14 left out of the scan |
| begin: length equals `expected_len` | `begin_rejects_wrong_account_length` (one short, one long) | 155 remove |
| begin: account longer than the header | `begin_rejects_account_without_body` (174, 173, 0) | 158 remove; 157 `<=` to `<` |
| begin: `n_steps` at least 1 | `begin_rejects_zero_n_steps` | 161 remove |
| begin writes tag, version, InProgress, `n_steps`, creator, binding | `begin_writes_the_header` (byte for byte, `n_steps = 0x0102`) | 163, 164, 165, 167, 168, 169, 170, 171, 172 deleted |
| step: InProgress | `step_requires_in_progress`, `one_step_state`, `accepted_state_is_frozen` | 198 remove |
| step: `index == next_step` | `steps_out_of_order`, `repeated_step`, `skipped_step`, `index_equal_to_n_steps`, `index_u16_max` | 201 remove; 200 `!=` to `<`; 200 `!=` to `>` |
| step: each binding field equal | `step_requires_every_binding_field` (each field at byte 0, 15, 31) | 204, 207, 210, 213 remove; 203, 206, 209, 212 first and last byte |
| step: `work` error returned, header untouched, retry works | `work_failure_at_every_index_leaves_the_header_and_can_be_retried` | 215 `?` dropped |
| step: `work` gets exactly the body | `step_gives_work_exactly_the_body` | 215 slice starts one byte early |
| step: `next_step` becomes `index + 1` | `step_advances_next_step_and_accepts_at_n_steps`, `next_step_uses_both_bytes` | 217 `+ 2`; 218 deleted; 218 low byte only |
| step: Accepted exactly when `index + 1 == n_steps` | `step_advances_next_step_and_accepts_at_n_steps`, `one_step_state`, `full_run_of_u16_max_steps` | 220 deleted; 219 one step early |
| accepted: only when Accepted | `accepted_requires_accepted` | 229 remove |
| accepted returns proof hash, statement id, config id | `accepted_returns_the_bound_values` | 232, 233, 234 offset moved to the previous field; 137 field slice shifted by one; 62, 65, 68 getter returns another field |
| `Verdict` cannot be built outside the crate | doctest on `Verdict` (`compile_fail`) | 55..57 fields made `pub` |
| can_close: at least a header's length | `can_close_rejects_account_shorter_than_header` (173, 46, 0); `can_close_ignores_version_status_and_progress` (exactly 174) | 243 remove; 242 `<` to `<=` |
| can_close: full tag | `can_close_rejects_wrong_tag` (byte 0, 3, 7; never-begun account) | 246 remove; 245 first and last byte |
| can_close: creator only | `can_close_requires_the_creator_in_any_state` (B, C, D at steps 0, 1, Accepted) | 249 remove; 248 first and last byte; 248 last byte dropped |
| can_close ignores version, status, counters and `expected_len` | `can_close_ignores_version_status_and_progress` | (no line to mutate: a check added there would fail this test) |
| nothing changes on error | the `rejects` helper in every test above | each error line |
| `work` never runs on a rejected step | the `never` work, which panics, in every rejected step | each step error line |

Explicit cases from the brief: steps out of order, repeated, skipped, `index = n_steps`, `index = u16::MAX`, `n_steps = 1`, `work` failing at every index then retried, a binding differing in each field, each forged header, one byte short and long. `full_run_of_u16_max_steps` runs all 65,535 steps. `schedule_change_is_rejected` is Astra's case: steps 0..3 under 10, then step 3 under 4.

The model test (`library_matches_model`) runs 200,000 seeded sequences of:

- begin, with the sequence's count, another positive count or 0;
- step, with right and wrong index, right and wrong binding, failing and succeeding work that writes random body bytes, and `n_steps` that is right, 0, another positive count or differs only in the high byte;
- accepted, with right and wrong `n_steps` and `expected_len`;
- can_close;
- close, which zeroes the account;
- corrupt.

After every operation it compares the result and every byte of the account, body included, also after a failed `work`. It checks that `work` runs exactly when the model says it should. When a step on an existing state is given another positive count, it also requires, independently of the model, rejection, no `work` and every byte unchanged; the log prints how often. It asserts that the status byte is Accepted if and only if the successful steps since the last begin are exactly `0..n`, in order, where `n` is the count given at that begin. Corrupt changes a tag byte, the version, the status (0 or 3..=255), the stored `n_steps` or `next_step` (inconsistent with the status). It requires begin, step and accepted to fail with that field's error and not run `work`. `can_close` must fail only for a tag change and succeed for the creator otherwise. Nothing may change. The log prints the counts, how often Accepted was reached and how often `work` failed.

`overflow_checks_are_on` prints one expected "attempt to add with overflow" panic message in the log.

## Holes found in the design, and what became of them

1. Accepted: **`can_close` is separate from progress.** It was given `n_steps` in the first round; after review it takes only `data` and `signer` and checks length, tag and creator, so rent is recoverable after any upgrade.
2. Accepted: **`index < n_steps` has no line of its own.** It follows from `index == next_step` and the header rule `next_step < n_steps` while InProgress. A separate check could not be killed by any mutant.
3. Accepted: **`n_steps = 0` is rejected** by `begin` and by the header check (`BadStepCount`).
4. Fixed: **a changed `n_steps` could accept early** (Astra severity 1). `begin` stores `n_steps`; `step` and `accepted` reject any other value (`WrongStepCount`). A changed meaning at the same count still needs a `VERSION` bump (Layout above).
5. **The library cannot defend against a structurally valid forged header.** Bytes with the right tag, version, status 2, a stored `n_steps` and `next_step == n_steps` pass `accepted`; forged InProgress bytes can start at the last index. Only the program's ownership check stops this.
6. **The binding is compared, not proven.** The program decides what the binding is (list below).

## What the program must enforce

1. Check that the state account is owned by the Aten program before every call. The tag does not prove ownership (hole 5).
2. Create the account and `begin` it in one instruction, with `expected_len` and `n_steps` from program constants. `can_close` rejects an all-zero account (`BadTag`), so an account created without `begin` strands its rent.
3. Pass as `creator` to `begin`, and as `signer` to `can_close`, only a key that signed the transaction. `begin` accepts any creator bytes, including all zero, which nobody can close.
4. Build the `Binding` passed to `begin` and to every `step` from checked facts, not from instruction data: the buffer account's address; that buffer owned by the program and Sealed (`aten_buffer::sealed_proof`), with its stored hash as `proof_hash`; `statement_id` derived from the statement the step verifies; `config_id` recomputed from the constant. Do this on every step, so a closed and re-created buffer only continues if its sealed hash is the same.
5. Bind each step index to exactly one verifier operation, and let `work` return `Ok` only after every check of that operation has passed.
6. Never pass `n_steps` or `expected_len` from instruction data. Bump `VERSION` whenever the step schedule, what a step does, or the body layout changes.
7. Return `step`'s error from the instruction whenever it fails, so a failing `work`'s body writes are reverted. Never catch it and return success, and never retry against those body bytes inside the same transaction.
8. No other instruction writes the body, the creator or the binding. Only `step` writes `next_step` and the status.
9. The sealed hash must authenticate immutable proof bytes: the buffer is Sealed and its bytes cannot change while a verification reads them.
10. Carried query positions and evaluations must have exactly the lengths D6 requires, because upstream's last FRI check zips without a length test.
11. A consumer of a verdict must check that the state account is owned by the Aten program, read it only through `accepted`, and compare the returned statement id and config id with the claim it intends to rely on. Calling `accepted` alone is not enough.
12. Zero the data on close, as well as returning the rent. Closing an Accepted state destroys its verdict; milestone 2's verdict account has to settle that. Keep `TAG_AT` and `CREATOR_AT` fixed in every version so `can_close` keeps working.

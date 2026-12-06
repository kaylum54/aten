# Notes 0.4b: the verification state rules as pure logic

Builder: Opus, branch `t3/state-account-rules-library`. Written 6 December 2026. Nothing here was compiled or run by the builder: the brief forbids local runs. The only local check was applying each of the 57 mutants with `sed` to a scratch copy of `src/lib.rs`: every one changes the file. Whether they compile, and whether the tests pass and kill them, is UNVERIFIED until CI runs `bash scripts/ci-vstate.sh` and `bash scripts/bite-vstate.sh`.

AGENTS.md asks for each new test to be shown to bite with the failing output recorded here. The bite script does that for every guarded line; its CI log is the record.

## Files

- `crates/aten-vstate/src/lib.rs`: the library. `#![no_std]`, no `alloc`, no dependencies, its own workspace, overflow checks on in release and bench.
- `crates/aten-vstate/tests/rules.rs`: one test per rule and the explicit cases.
- `crates/aten-vstate/tests/model.rs`: 200,000 random sequences against a reference model.
- `crates/aten-vstate/tests/common/mod.rs`: creator A, signers B, C and D that differ from it only in the last, the first and an interior byte; `BIND`, whose field k byte i is `40k + i` so a shifted or swapped field never passes for another; `bind_with(field, byte)`; the test error type.
- `scripts/ci-vstate.sh`: `cargo test --release -- --nocapture` with `RUSTFLAGS=-C overflow-checks=on`.
- `scripts/bite-vstate.sh`: 57 mutants. Fails on any mutant that survives, does not apply or does not compile. It runs the quick rule tests first and the model only when they pass.

## Public API

```rust
pub struct Binding { pub buffer: [u8; 32], pub proof_hash: [u8; 32], pub statement_id: [u8; 32], pub config_id: [u8; 32] }
pub struct Verdict { pub proof_hash: [u8; 32], pub statement_id: [u8; 32], pub config_id: [u8; 32] }
pub fn begin(data: &mut [u8], expected_len: usize, creator: &[u8; 32], binding: &Binding) -> Result<(), StateError>
pub fn step<E: From<StateError>>(data: &mut [u8], expected_len: usize, n_steps: u16, index: u16, binding: &Binding,
    work: impl FnOnce(&mut [u8]) -> Result<(), E>) -> Result<(), E>
pub fn accepted(data: &[u8], expected_len: usize, n_steps: u16) -> Result<Verdict, StateError>
pub fn can_close(data: &[u8], expected_len: usize, n_steps: u16, signer: &[u8; 32]) -> Result<(), StateError>
```

Plus the layout constants, `TAG`, `VERSION` and `StateError`. `step` returns the program's own error type, which must implement `From<StateError>`; `work`'s error passes through unchanged.

## Layout

| Bytes | Field |
|---|---|
| 0..8 | tag `ATENVST\0` |
| 8 | version, 1 |
| 9 | status: 1 InProgress, 2 Accepted |
| 10..12 | `next_step`, u16 little endian |
| 12..44 | creator |
| 44..76 | buffer address |
| 76..108 | sealed proof hash |
| 108..140 | statement id |
| 140..172 | config id |
| 172.. | body, `expected_len - 172` bytes, at least 1 |

Header checks, in order, which the model copies: length equals `expected_len` (`BadLength`), length above 172 (`BadLength`), tag (`BadTag`), version (`BadVersion`), status 1 or 2 (`BadStatus`), `n_steps` not zero (`BadStepCount`), `next_step < n_steps` when InProgress and `next_step == n_steps` when Accepted (`BadNextStep`). Then `step` checks InProgress, `index == next_step`, and the four binding fields in layout order (`WrongBinding`); `accepted` checks Accepted; `can_close` checks the creator. `begin` checks all zero, then length, then length above 172.

## Rule to test to mutant

Line numbers are in `src/lib.rs` at this commit and match `scripts/bite-vstate.sh`. "Remove" deletes the `return` inside the `if`, leaving its body empty. "First and last byte" replaces a 32-byte or 8-byte comparison with one of only its first and last bytes.

| Rule | Test (`tests/rules.rs`) | Mutants it kills |
|---|---|---|
| header: length equals `expected_len` | `every_op_rejects_wrong_length` (one short, one long, wrong `expected_len` both ways) | 78 remove |
| header: account longer than the header | `every_op_rejects_account_without_body` (exactly 172, and 171) | 81 remove; 80 `<=` to `<` |
| header: tag | `every_op_rejects_wrong_tag` (byte 0, 3, 7; never-begun account) | 84 remove; 83 first and last byte |
| header: version | `every_op_rejects_wrong_version` (0, 2, 255) | 87 remove |
| header: status 1 or 2 | `every_op_rejects_unknown_status` (0, 3, 255) | 91 remove; 90 weakened to `status == 0` |
| header: `n_steps` at least 1 | `every_op_rejects_zero_n_steps` (incl. forged Accepted at `next_step` 0) | 94 remove |
| header: `next_step` read as both bytes | `next_step_uses_both_bytes` (300 steps), `every_op_rejects_inconsistent_next_step` (`N + 256`) | 96 low byte only; 96 high byte only |
| header: InProgress needs `next_step < n_steps` | `every_op_rejects_inconsistent_next_step` (N, N+1, N+256, u16::MAX) | 98 remove; 97 `>=` to `>` |
| header: Accepted needs `next_step == n_steps` | `every_op_rejects_inconsistent_next_step` (0, N-1, N+1, N+256, u16::MAX) | 101 remove; 100 `!=` to `<`; 100 `!=` to `>` |
| begin: account all zero | `begin_rejects_nonzero_account` (begun account; only non-zero byte first, mid-header, mid-body, last) | 116 remove; 115 first and last byte |
| begin: length equals `expected_len` | `begin_rejects_wrong_account_length` (one short, one long) | 119 remove |
| begin: account longer than the header | `begin_rejects_account_without_body` (172, 171, 0) | 122 remove; 121 `<=` to `<` |
| begin writes tag, version, InProgress, creator, binding | `begin_writes_the_header` (byte-for-byte) | 124, 125, 126, 128, 129, 130, 131, 132 deleted |
| step: InProgress | `step_requires_in_progress`, `one_step_state`, `accepted_state_is_frozen` | 157 remove |
| step: `index == next_step` | `steps_out_of_order`, `repeated_step`, `skipped_step`, `index_equal_to_n_steps`, `index_u16_max` | 160 remove; 159 `!=` to `<`; 159 `!=` to `>` |
| step: each binding field equal | `step_requires_every_binding_field` (each field at byte 0, 15, 31) | 163, 166, 169, 172 remove; 162, 165, 168, 171 first and last byte |
| step: `work` error returned, header untouched, retry works | `work_failure_at_every_index_leaves_the_header_and_can_be_retried` | 174 `?` dropped |
| step: `work` gets exactly the body | `step_gives_work_exactly_the_body` | 174 slice starts one byte early |
| step: `next_step` becomes `index + 1` | `step_advances_next_step_and_accepts_at_n_steps`, `next_step_uses_both_bytes` | 176 `+ 2`; 177 deleted; 177 low byte only |
| step: Accepted exactly when `index + 1 == n_steps` | `step_advances_next_step_and_accepts_at_n_steps`, `one_step_state`, `full_run_of_u16_max_steps` | 179 deleted; 178 one step early |
| accepted: only when Accepted | `accepted_requires_accepted` | 188 remove |
| accepted returns proof hash, statement id, config id | `accepted_returns_the_bound_values` | 191, 192, 193 offset moved to the previous field; 108 field slice shifted by one |
| can_close: creator only, any state | `can_close_requires_the_creator_in_any_state` (B, C, D at steps 0, 1, Accepted) | 201 remove; 200 first and last byte; 200 last byte dropped |
| can_close validates the header | `every_op_rejects_wrong_tag` via `all_reject` | 199 deleted |
| nothing changes on error | the `rejects` helper in every test above | each error line |
| `work` never runs on a rejected step | the `never` work, which panics, in every rejected step | each step error line |

Explicit cases from the brief: steps out of order, repeated, skipped, `index = n_steps`, `index = u16::MAX`, `n_steps = 1`, `work` failing at every index then retried, a binding differing in each field, each forged header, one byte short and long. `full_run_of_u16_max_steps` runs all 65,535 steps.

The model test (`library_matches_model`) runs 200,000 seeded sequences of begin, step (right and wrong index, right and wrong binding, failing and succeeding work that writes random body bytes, `n_steps` 0 now and then), accepted and can_close (with wrong `n_steps` and `expected_len` values too), close (zero the account) and corrupt. After every operation it compares the result and every byte of the account, body included, also after a failed `work`. It checks that `work` runs exactly when the model says it should. It asserts that the status byte is Accepted if and only if the successful steps since the last begin are exactly `0..n_steps` in order. Corrupt changes a tag byte, the version, the status (0 or 3..=255) or `next_step` (inconsistent with the status) and requires begin, step, accepted and can_close to fail with that field's error, leave the bytes unchanged and not run `work`. The log prints the counts, how often Accepted was reached and how often `work` failed. A wrong `n_steps` is never passed to a successful step: it is a program bug the library cannot see (see hole 4).

`overflow_checks_are_on` prints one expected "attempt to add with overflow" panic message in the log.

## Holes found in the design

1. **`can_close` takes `n_steps`.** The brief's signature had no `n_steps`, so it could not check `next_step` consistency, against the rule that every function validates it. I added the parameter. Cost: a creator cannot close a state whose header is inconsistent with the program's `n_steps`, which only a forged account or a changed constant produces (hole 4).
2. **`index < n_steps` has no line of its own.** It follows from `index == next_step` and the header rule `next_step < n_steps` while InProgress. A separate check could not be killed by any mutant, so it is a doc comment.
3. **`n_steps = 0` is rejected (`BadStepCount`).** Otherwise a forged Accepted header at `next_step = 0` passes `accepted` with `n_steps = 0`.
4. **Changing `n_steps`, `expected_len` or the meaning of the steps needs a `VERSION` bump.** If the program upgrades with a smaller `n_steps` and the same version, an InProgress state can reach Accepted early: old `n_steps = 10` at `next_step = 3`, new `n_steps = 4`, one step and it is Accepted. With a larger one, the state is stuck. After a version bump, old accounts fail `BadVersion` everywhere, including `can_close`, so the program needs a close path for old versions or the rent stays stuck.
5. **The binding is compared, not proven.** The library checks only that the caller's binding equals the stored one. The program decides what that binding is (list below).

## What the program must enforce

1. Check that the state account is owned by the program before every call. The tag does not prove ownership.
2. Create the account and `begin` it in one instruction, with `expected_len` from the program constant. `can_close` rejects an all-zero account (`BadTag`), so an account created without `begin` strands its rent.
3. Pass as `creator` to `begin`, and as `signer` to `can_close`, only a key that signed the transaction. `begin` accepts any creator bytes, including all zero, which nobody can close.
4. Build the `Binding` passed to `begin` and to every `step` from checked facts, not from instruction data: the buffer account's address; that buffer owned by the program and Sealed (`aten_buffer::sealed_proof`), with its stored hash as `proof_hash`; `statement_id` derived from the statement the step verifies; `config_id` recomputed from the constant. Do this on every step, so a closed and re-created buffer only continues if its sealed hash is the same.
5. Pass `n_steps` and `expected_len` as constants, never from instruction data, and bump `VERSION` when the step schedule or body layout changes (hole 4).
6. Return `step`'s error from the instruction whenever it fails, so a failing `work`'s body writes are reverted. Never catch it and return success.
7. Read the verdict only through `accepted`. No other code writes the status byte or `next_step`.
8. Zero the data on close, as well as returning the rent. Closing an Accepted state destroys its verdict; milestone 2's verdict account has to settle that.

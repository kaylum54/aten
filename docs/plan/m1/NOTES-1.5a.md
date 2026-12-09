# Notes 1.5a: version 2 Cairo result account review N fixes

Branch `t3/fix-result-account-review`, starting from `main` (`ddcf6a3`) with commit `73bde6d` cherry-picked (`49815c8`). Review: `docs/plan/m1/REVIEW-1.5a-result-account.astra.md`.

## Changes for review N

1. `crates/aten-vstate/src/cairo.rs`: `write_accepted_cairo` now takes `&Verdict` plus `buffer: &[u8; 32]`, `program_hash: &[u8; 32]` and `output_hash: &[u8; 32]` instead of `&Binding`. `proof_hash`, `statement_id` and `config_id` are read from `Verdict`; the zeroed-account, length and `n_steps` checks stay intact. No new public constructor was added to `Verdict`.
2. `crates/aten-vstate/tests/cairo_record.rs`: builds test `Verdict` values via `accepted()` on a real accepted version 1 account. Added `write_accepted_cairo_writes_verdict_fields_and_buffer` to verify `proof_hash`, `statement_id`, `config_id` come from `Verdict`, `buffer` comes from the `buffer` parameter, and an `InProgress` v1 account returns `Err(NotAccepted)`.
3. `docs/READING-A-VERDICT.md`:
   - Removed `proof_hash` as a replay key; states that two valid proofs of one statement have different proof hashes and instructs consumers to put a unique action id or nonce in the Cairo output and consume that id (or `statement_id`, if it uniquely names the action) in their own state in the same instruction.
   - Clarified upgrade risk: pinning the Aten program id and `config_id` does not stop a program upgrade from changing what verification means; a consumer trusts whoever holds Aten's upgrade authority or relies on an immutable deployment; Aten's devnet program is upgradeable today.
   - Fixed opening tense to state this is the version 2 layout step 1.5 will write and that the program does not write version 2 accounts yet.
4. `docs/plan/m1/BRIEF-1.5a-result-account.md`: appended "Rules for step 1.5's caller" from review N's "Binding deviation" section.

## Test output

Command in WSL (`CARGO_TARGET_DIR=$HOME/.cache/aten/target-fix-result-account-review`, `flock`, `-j 2`, `prlimit --as=1800000000 --`):

- `cargo test -j 2 -p aten-vstate`:
  - `unittests src/lib.rs`: 0 passed, 0 failed
  - `tests/cairo_record.rs`: 14 passed, 0 failed (includes 50,000-case property test: 13,153 accepted, 36,847 rejected)
  - `tests/model.rs`: 1 passed, 0 failed (200,000 sequences)
  - `tests/rules.rs`: 35 passed, 0 failed
  - `Doc-tests aten_vstate`: 2 passed, 0 failed (`Verdict` and `CairoRecord` compile_fail)
- `bash scripts/bite-vstate.sh`: 72 mutants killed, exit code 0 (`crates/aten-vstate/src/lib.rs` unchanged from `49815c8`).
- `aten.so` SBF build hash: UNVERIFIED in this turn (the advisor runs CI; `programs/**` was not modified).

## Bite record (`crates/aten-vstate/src/cairo.rs`)

Each mutant was applied one at a time to `crates/aten-vstate/src/cairo.rs`, tested with `prlimit --as=1800000000 -- cargo test -j 2 -p aten-vstate --test cairo_record`, and then reverted:

| Line | Mutant | Failing test(s) and assertion |
|---|---|---|
| 128 | `buffer` -> `&verdict.proof_hash()` | `write_accepted_cairo_writes_verdict_fields_and_buffer` (panicked at `cairo_record.rs:129:9`, `left == right`), `v2_layout_constants_and_byte_for_byte_write` (`cairo_record.rs:100:5`) |
| 129 | `verdict.proof_hash()` -> `verdict.statement_id()` | `write_accepted_cairo_writes_verdict_fields_and_buffer` (`cairo_record.rs:130:9`), `read_accepted_cairo_returns_all_five_fields` (`cairo_record.rs:237:5`), `v2_layout_constants_and_byte_for_byte_write` (`cairo_record.rs:100:5`) |
| 130 | `verdict.statement_id()` -> `verdict.config_id()` | `write_accepted_cairo_writes_verdict_fields_and_buffer` (`cairo_record.rs:131:9`), `read_accepted_cairo_returns_all_five_fields` (`cairo_record.rs:239:5`), `v2_layout_constants_and_byte_for_byte_write` (`cairo_record.rs:100:5`) |
| 131 | `verdict.config_id()` -> `verdict.proof_hash()` | `write_accepted_cairo_writes_verdict_fields_and_buffer` (`cairo_record.rs:132:9`), `read_accepted_cairo_returns_all_five_fields` (`cairo_record.rs:238:5`), `v2_layout_constants_and_byte_for_byte_write` (`cairo_record.rs:100:5`) |
| 114 | remove `return Err(StateError::NotZeroed);` | `write_accepted_cairo_rejects_nonzero_and_never_writes_twice` (`cairo_record.rs:149:5`, `left == right`) |
| 117 | remove `return Err(StateError::BadLength);` | `write_accepted_cairo_rejects_wrong_length_and_zero_steps` (panicked at `cairo.rs:122:9`, slice index out of bounds) |
| 120 | remove `return Err(StateError::BadStepCount);` | `write_accepted_cairo_rejects_wrong_length_and_zero_steps` (`cairo_record.rs:214:5`, `left == right`) |

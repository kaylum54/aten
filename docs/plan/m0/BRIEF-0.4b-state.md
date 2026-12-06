# Brief 0.4b: the verification state rules, as pure logic

BRIEF FOR: sub builder (Opus)
Read first: `AGENTS.md`, `docs/plan/m0/DESIGN-0.4-split.md` (sections 3 and 5), `docs/plan/m0/DECISIONS.md` D6, `docs/plan/m0/REVIEW-0.3a-buffer.astra.md` and `REVIEW-0.4-design.astra.md`, and `crates/aten-buffer` (the pattern to follow).

## Goal

Split verification keeps its progress in a state account. Build the rules for that account's header (who created it, what it is bound to, which step is next, when it is Accepted) as a small pure library, tested the way `aten-buffer` is. The step mathematics is not part of this: the library treats everything after the header as an opaque body. D6 holds step code back until a profiling run; these lifecycle rules do not depend on that run.

## Rules for this step

- You own `crates/aten-vstate/**`, `scripts/ci-vstate.sh`, `scripts/bite-vstate.sh`, `docs/plan/m0/NOTES-0.4b.md`. Touch nothing else. Own Cargo workspace, stable Rust, `#![no_std]`, no dependencies, overflow checks on in release.
- Run nothing locally. Commit, report the hash, and the advisor runs CI (`bash scripts/ci-vstate.sh`, then `bash scripts/bite-vstate.sh`) and sends you the log.

## Design (decided; report any hole you find)

Header, fixed offsets, in this order: tag `ATENVST\0` (8), version (1), status (1: `1` InProgress, `2` Accepted), `next_step` (u16 little endian), creator (32), buffer address (32), sealed proof hash (32), statement id (32), config id (32). 172 bytes. The body follows.

The program passes two constants to every call: `expected_len` (the whole account's length) and `n_steps` (at least 1). Neither is stored. A `Binding` value groups the buffer address, proof hash, statement id and config id.

- `begin(data, expected_len, creator, binding)`: only when the whole account is zero and `data.len() == expected_len` and `expected_len > HEADER_LEN`. Writes the header with InProgress and `next_step = 0`.
- `step(data, expected_len, n_steps, index, binding, work)`: requires a valid header, InProgress, `next_step == index`, `index < n_steps`, and every field of the stored binding equal to `binding`. Then calls `work(&mut body)`. If `work` returns an error, `step` returns it and does not touch the header. If it returns Ok, `next_step` becomes `index + 1`, and if that equals `n_steps` the status becomes Accepted. This function is the only writer of `next_step` and the only writer of Accepted. Document that `work` may have written to the body before failing and the program must return the error so the transaction reverts.
- `accepted(data, expected_len, n_steps)`: returns the proof hash, statement id and config id, only when the header is valid and the status is Accepted.
- `can_close(data, expected_len, signer)`: the creator only, in any state.

Every function first validates: length equals `expected_len`, tag, version, status is 1 or 2, and consistency (`next_step < n_steps` when InProgress, `next_step == n_steps` when Accepted). A forged header that breaks any of these is rejected by every function. Every function changes nothing on error, apart from the body rule above. There is no way to go back a step, to reset, or to change a binding.

## Tests

1. One test per rule, each built to fail if the rule is removed, with interior-byte cases from the start: creators and each binding field differing only in a middle byte, a tag wrong only in a middle byte, an account whose only non-zero byte is in the middle of the header or of the body.
2. Explicit cases: steps out of order, a repeated step, a skipped step, `index = n_steps`, `index = u16::MAX`, `n_steps = 1`, `work` failing at every index (header unchanged, same step can be retried and then succeeds), a binding that differs in each one of its four fields, each forged header named above, an account one byte short and one byte long.
3. A model test in the style of `crates/aten-buffer/tests/model.rs`: at least 200,000 seeded random sequences over begin, step (right and wrong index, right and wrong binding, failing and succeeding work that writes random body bytes), accepted, can_close and corrupt. After every operation the library and the model agree on the result and on every header byte, and on every body byte when work succeeded. Assert that Accepted is reached if and only if steps `0..n_steps` each succeeded exactly once in order. Print the counts.
4. `scripts/bite-vstate.sh` in the style of `scripts/bite-buffer.sh`: one mutant per guarded line, plus first-and-last-byte weakenings of every comparison. It must fail on a mutant that survives, does not apply or does not compile.

## Done when

CI passes, the mutation script kills every mutant, and `NOTES-0.4b.md` maps every rule to its test and its mutant, and lists what the program must enforce around the library.

## Return

At most 12 lines: branch, commit hash, the public API, any hole you found in the design.

# Brief 0.2c: run the rejection corpus against the sound core

BRIEF FOR: sub builder (Opus)
Read first: `AGENTS.md`, `docs/plan/m0/DECISIONS.md` (D1, D2, D5), `docs/plan/m0/NOTES-0.2b.md` (the gap list), `docs/plan/m0/NOTES-0.2.md` (the sound core's public surface and its fixtures), `docs/plan/m0/REVIEW-0.2-sound-core.astra.md`.

## Goal

The gate for step 0.2 is: every class in the rejection corpus's gap list is rejected by the sound core with an ordinary error, and no upstream panic is reachable. The sound core is now on `main` in `crates/aten-verifier`. Point the test kit at it and make the gate a test.

## Rules for this step

- You own `testkit/**`, `fixtures/**`, `docs/plan/m0/NOTES-0.2c.md`. Read `crates/aten-verifier/**` and `tests/fixtures/**` but do not change them (the main builder is in a fix round there). If the sound core's public surface lacks something you need, say so in your report; do not work around it by copying its code.
- Run nothing locally. Commit, report the hash, and the advisor runs CI (`cargo test --release` in `testkit/`, the fuzz targets, `testkit/scripts/bite-check.sh`) and sends you the log. Exact counts you cannot know before the first run go in as a clearly marked placeholder that fails with the real numbers printed; you fill them from the log in a second commit.

## What to change

1. **One set of fixtures.** The test kit's own proofs under `fixtures/*.proof` were made without `bind_transcript`, so the sound core rejects them all. Use the bound fixtures in `tests/fixtures/` (made by `tools/gen-fixture`) instead: the valid ones as the corpus's base proofs, and the deliberately wrong ones (`*_unbound`, `*_wrong_stmt_id`, `*_pow0`, `*_nqueries4`, `*_blowup2`, `*_fold2`, `*_lastlayer1`) as named cases that must be rejected. Delete the test kit's old proofs and its own proof generator if nothing else needs it. Keep `fixtures/crashes/` if present.
2. **`verify_sound_core`.** Replace the "not available" hook with a call to `aten_verifier::verify` (and the test-parameters variant for the small fixtures, behind the test kit's own use of the `test-params` feature). Delete the test kit's `precheck`: the sound core replaces it, and two implementations of the rules must not exist.
3. **Two verdict columns for every mutant.** Raw upstream (the channel bound with `aten_verifier::bind_transcript`, then upstream `verify` with no other check), and the sound core. Record for each: accepted, rejected with an ordinary error (and which `VerifierError` code), or panicked.
4. **The gate as assertions.** For every mutant in every group (first and last, shape, targeted value, coordinated configuration, exhaustive single-bit flips, the crash reproducers): the sound core never accepts and never panics. Print one table per fixture: mutant class, count, raw upstream accepted, raw upstream panicked, sound core error codes with counts. Assert the exact counts so drift fails the test. A coordinated configuration mutant cannot exist for the sound core through its public API (the configuration is a constant); say so in the notes and keep the raw-upstream column for it as evidence of what the constant prevents.
5. **Exhaustive single-bit flips** on `wide_fib_small` and on `wide_fib_cairo_log5` if the run stays under five minutes in release; otherwise one bit per byte in rotation for the larger one, and say so.
6. **Fuzz targets** `verify_native` and `verify_strict`: point the strict one at the sound core. The invariant is unchanged: no input other than a base fixture's exact bytes is accepted, and no panic.
7. **`testkit/scripts/bite-check.sh`**: keep both broken-upstream checks working with the new fixtures, and add `tests/coverage.rs` to what it runs. Add one more break: a patched sound core is out of scope (you do not own it), so instead show the corpus bites by running it once against raw upstream alone as if it were the sound core and requiring the gate assertions to fail.

## Done when

- CI passes with the exact counts filled in, and the log shows zero accepted and zero panics in the sound core column for every class.
- `NOTES-0.2c.md` holds the tables copied from the CI log, and one line per former gap-list class naming the `VerifierError` code that now rejects it.
- The bite check fails in all three broken configurations.

## Return

At most 15 lines: branch, commit hash, what was deleted, anything the sound core's public surface made impossible, and any mutant the sound core accepted or panicked on (that would be a finding for the main builder, not something to hide with an allowlist).

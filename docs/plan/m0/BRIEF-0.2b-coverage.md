# Brief 0.2b: test kit coverage for the sound core

BRIEF FOR: sub builder (Opus)
Read first: `AGENTS.md`, `docs/plan/m0/DECISIONS.md` (D1, D2, D5), `docs/plan/m0/REVIEW-0.1b-testkit.astra.md` (the two coverage paragraphs and findings 1 and 2), `docs/plan/m0/NOTES-0.1b.md`.

## Goal

Widen the rejection corpus so it can tell a sound core from an unsound one. The main builder is writing the sound core (`decode_checked`, `bind_transcript`) in `crates/aten-verifier` at the same time. Your tests are what it will be judged against, so they must exist first and must list exactly what today's `precheck` lets through.

## Rules for this step

- You own `testkit/**`, `fixtures/**`, `docs/plan/m0/NOTES-0.2b.md`. Touch nothing else.
- Run nothing locally. The Windows host is short of memory and WSL belongs to the main builder. Commit, report the hash, and the advisor runs CI (`cargo test --release` in `testkit/`, the fuzz targets and `testkit/scripts/bite-check.sh`) and sends you the log. Write code you can reason about without a compiler: small functions, no clever generics.
- Do not change the fixtures or the wire format in this step.

## What to build

1. **Shape mutants** (decode, change, encode), each with a label:
   - a sampled-values tree emptied; a column removed; a column added; one column's sample list shortened and lengthened;
   - a queried-values tree emptied; one column shortened and lengthened;
   - an extra empty entry appended to `decommitments`; a digest appended to the witness of the empty preprocessed tree (one digest, and 1,000 digests); a decommitment entry removed;
   - FRI: an inner layer removed, duplicated, and two layers swapped; a witness list shortened and lengthened; the last-layer polynomial shortened, lengthened and emptied; its `log_size` changed (the `core/poly/line.rs:146` panic);
   - commitment roots reordered (each pair swapped).
2. **Targeted value mutants** beyond first and last: for sampled values, queried values, FRI witnesses and last-layer coefficients, change one value in every column (or layer), at the first, a middle and the last index, in every limb. For decommitments, change an interior node of every tree.
3. **Coordinated configuration mutants**: change a parameter in the verifier's configuration and in the proof's own `config` field together, so `precheck`'s equality passes: `pow_bits` to 0, to one less, `n_queries` to one less and one more, the blowup factor changed, the last-layer degree bound changed.
4. **Exhaustive single-bit flips** on the two small fixtures: every bit of every byte. Streamed, with counts printed. If the run takes more than two minutes in release, flip one bit per byte in rotation and say so.
5. **Three verdict columns for every mutant**: raw upstream (`verify_native`), today's `precheck` then upstream, and a third column left as a clearly named hook, `verify_sound_core`, which for now returns "not available". The integration step will point it at `aten-verifier`.
6. **The gap list.** The test prints, and writes to `NOTES-0.2b.md` from the CI log you are sent, every mutant class that today's `precheck` then upstream ACCEPTS or rejects only by an upstream panic. Assert the exact counts per class so drift fails the test. This list is the acceptance test for the sound core: once the hook is wired, every class in it must be rejected by an ordinary error.
7. Add the saved panic reproducers under `fixtures/crashes/` to a test: each must be rejected, and the test prints whether by error or by panic.

## Done when

- CI passes on your branch, and the log shows the counts for each new mutant group and the gap list with exact counts.
- The bite check still fails against both broken verifiers.
- `NOTES-0.2b.md` holds the gap list copied from the CI log, with one line per class saying which D1 or D5 rule closes it.

## Return

At most 15 lines: branch, commit hash, the groups added, and anything you could not express as a mutant.

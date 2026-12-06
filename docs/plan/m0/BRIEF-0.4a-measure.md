# Brief 0.4a: measure the split before building it

BRIEF FOR: main builder (Neon)
Read first: `AGENTS.md`, `docs/plan/m0/DECISIONS.md` D6 and D7, `docs/plan/m0/DESIGN-0.4-split.md`, `docs/plan/m0/REVIEW-0.4-design.astra.md`, `docs/plan/m0/NOTES-0.2c.md` if present.

## Goal

D6 allows no step code until one profiling run shows what each step of split verification costs. Make that run possible and record its numbers. Two small follow-ups from step 0.2 come first.

## Ownership

You own: the root `Cargo.toml`, `vendor/**`, `patches/**`, `scripts/check-upstream-patch.sh`, `scripts/ci-program.sh`, `crates/aten-verifier/**`, `programs/**`, `tests/vm-tests/**`, `tools/gen-fixture/**`, `tests/fixtures/**`, `docs/UPSTREAM-PATCHES.md`, `docs/plan/m0/NOTES-0.4a.md`. Do not touch `testkit/`, `fixtures/`, `crates/aten-buffer/`, `crates/aten-vstate/`. Start with `git merge main`.

## Part 1: follow-ups from 0.2

1. **Statement size (D7).** Lower the largest `log_n_rows` that `WideFibonacciStatement::new` accepts to 14, as a named constant with a comment pointing at D7, and a test at 14 and 15.
2. **A proof of a false statement.** The rejection corpus cannot see a broken out-of-domain check: any change to an honest proof's sampled values fails the replayed proof of work first. Add to `tools/gen-fixture` a fixture made by the unmodified prover from a trace that breaks exactly one constraint in one row (small parameters and Cairo-default parameters at `log_n_rows = 5`), with transcript binding and real proof-of-work grinding. Record which check rejects it natively through raw upstream and through `verify`, and in the VM. If the prover refuses to prove a bad trace, say exactly where and stop this item. Do not rename or regenerate the existing fixtures: the test kit asserts exact counts on their bytes.

## Part 2: upstream's FRI layer code made callable (D6)

1. Put a copy of the pinned `stwo` crate in `vendor/` and point the build at it with a `[patch]` entry, so `stwo-constraint-framework` uses the same copy.
2. The only source changes are visibility: `pub` added in front of an item, or `pub(crate)` replaced by `pub`, on the private items listed in the design's table (`fri.rs` and `proof.rs:27`). If the crate's manifest must change to build outside upstream's workspace, keep that to the manifest and list every changed line in `docs/UPSTREAM-PATCHES.md`.
3. `patches/stwo-visibility.patch` holds the whole difference. `scripts/check-upstream-patch.sh` clones upstream at the pinned commit, applies the patch, and requires the result to equal `vendor/` byte for byte. It also requires every changed line in a `.rs` file to equal its original with only that visibility token added or widened, and every other difference to be in a `Cargo.toml`. Show it bites three ways: change a literal inside an attribute, change a body line, and add a line; each must fail the script. Call the script from `scripts/ci-program.sh`.
4. The full host and VM suites must pass unchanged on the vendored copy.

## Part 3: the profiling run

In `programs/aten-profile` only (it returns no verdict), drive upstream's own layer code in the order of `FriVerifier::decommit` and record, in LiteSVM with the syscall hasher:

- compute units and heap peak for: the zero-allocation walk alone; the transcript phase; the out-of-domain check; each Merkle tree; `fri_answers` for 1 row and for 14 rows (so the per-batch setup cost is visible); the first FRI layer; each inner layer; the last-layer check; and the replay of `FriVerifier::commit` from a stored digest.
- for three inputs: `wide_fib_cairo_defaults`; a valid proof at `log_n_rows = 14`; and a malformed proof whose witnesses are at the largest sizes the walk admits for that statement (the review computed 188,160 bytes for one cloned first-layer witness at a larger size; find what the walk admits now).

Then, in `NOTES-0.4a.md`: the table, a proposed schedule in which every step is under 1.0M compute units with the numbers that justify it, the one heap frame size that covers every step including the malformed input, and a plain statement of any step that cannot fit and what would have to change (a tighter bound, a smaller largest statement, or a split inside a Merkle walk).

## Do not

- Do not write step instructions, state account code or an offset table. This step measures.
- Do not change upstream logic. Do not push or deploy. WSL rules as before: lock, `-j 1`, `prlimit`, commit before heavy commands.

## Time box

Three hours. Order: part 1, part 2, part 3.

## Return

At most 20 lines: branch, commit, what the false-statement fixture is rejected by, the patch's size (items made public, manifest lines), the profiling table in brief, the proposed schedule and heap frame, and anything that does not fit.

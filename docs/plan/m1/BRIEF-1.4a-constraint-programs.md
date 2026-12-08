# Brief 1.4a: pinned constraint programs and their interpreter

BRIEF FOR: sub builder (Opus), the thread of step 1.1
Read first: `docs/plan/m1/DECISIONS.md` D5, D6 and D7; your `NOTES-1.1.md` on `t3/m1-vm`, route A sections.

Route A is chosen (D7). This step turns the spike's interpreter and generated programs into a crate the program can use. It does not wire anything into `programs/aten`; step 1.4b does.

## Branch and files

Branch `t3/m1-constraints` from `origin/main`. Commit the spike's last notes on `t3/m1-vm` first. You own:

- `crates/aten-constraints/` (new): the program format, the interpreter, the generated programs as data files, and the list of their hashes. `no_std` with `alloc`, no upstream dependency.
- `tools/gen-constraints/` (new, outside the workspace like the spike's generator): builds the programs from the pinned upstream with its `ExprEvaluator`, and holds the host equality test.
- One new job in `.github/workflows/ci.yml` and its script under `scripts/`. Touch no other job.

## What to build

1. **One program per component.** Mask inputs name a column relative to the component, and the component's size is an input, not a constant. Each component used by either fixture has exactly one program. Report which components the two fixtures share and that their programs are now byte-identical.
2. **Pinned.** The crate holds each program and a Keccak hash of it. The interpreter runs a program only through a lookup by component that returns the pinned bytes; there is no entry point that takes program bytes from a caller. Say how a consumer would get a wrong program past this, if any way exists.
3. **Regenerated in CI.** The new job rebuilds every program from the pinned upstream commit and fails if any byte differs from the committed files. Show it bites: change one committed byte, record the failing output, restore.
4. **Equality, the gate.** On the host, for every component, the interpreted result equals upstream's `PointEvaluator` on both fixtures' real out-of-domain points and on 100 random inputs, and the chained result equals the proof's composition value. Any mismatch fails the job. Show it bites with one changed operation.
5. **Interpreter limits.** Every program read is bounds-checked; a malformed program returns an error, never panics. The register file is sized from the program header with a fixed maximum, and the largest program's need is reported.
6. **Stack frames.** Build the crate into a small SBF test program and run `scripts/check-stack-frames.sh` on it in the job.

## Return

At most 20 lines: branch and hash, the components and their program sizes (largest named), the CI run with each bite's failing output, the register maximum, and anything in this brief you found false.

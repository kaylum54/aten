# Review O: pinned constraint programs and their interpreter (step 1.4a)

Reviewer: Astra (read-only), on t3/m1-constraints at 5a31b0a.

**Severity 1: `memory_id_to_big` is pinned to the first range’s zero offset.** [main.rs:475](tools/gen-constraints/src/main.rs:475)
- Steps: evaluate a second memory range with its correct cumulative offset and size-specific `Seq`.
- Expected: match upstream, which adds the preceding ranges’ total row count to the memory ID.
- Actual: the committed `memory_id_to_big.bin` contains **no `Offset` input**. Providing the correct offset cannot affect its result; later ranges use the first range’s constraints.
- Cause: [altered:526](tools/gen-constraints/src/main.rs:526) resizes existing ranges without adding another. The first offset stays zero, so the generator treats it as constant. Random equality runs also retain the original claim.
- Upstream supports multiple ranges. This mismatch is source-confirmed; complete-proof rejection or false-proof acceptance is **UNVERIFIED**. Check with a differential evaluation of a nonzero-offset instance before integration.

**Severity 3: bite checks can succeed for unrelated failures.** [ci-constraints.sh:65](scripts/ci-constraints.sh:65)
- Steps: the hash-test compilation fails before its assertion, or the final generator rebuild fails.
- Expected: CI fails because the intended bite or successful rebuild was not established.
- Actual: any nonzero hash-test exit counts as a successful bite; diagnostic greps, restores and subsequent builds have unchecked statuses. Later successful stages can leave the job green.
- Source-confirmed control flow; runtime reproduction **UNVERIFIED**. The reported green run’s intended mismatches do not eliminate this failure-handling gap.

Other review results:

- **Pinning:** callers cannot submit program bytes. `evaluate` selects embedded bytes through `Component`; callers can select the wrong component or supply wrong inputs, so integration must bind both to the validated claim. Keccak covers complete program bytes and is checked in host tests, not during evaluation. CI regenerates and diffs `generated.rs` alongside the binaries.
- **Inputs:** `ColumnSize` comes from component log size; `Seq` selects that size’s preprocessed column. Offsets come from builtin segment starts or cumulative memory-range sizes. Initial/final registers, program/output and segment ends are not varied by the generator; it would miss dependencies on them. No such dependency was found in the pinned component constructors.
- **Equality:** random runs vary masks, lookup challenges, points and coefficients, but retain claims and claimed sums. There is no field-value branch selecting different constraints. Arithmetic has value-dependent reduction/error branches. All 42 committed inverse instructions read `ColumnSize`.
- **Safety/arithmetic:** no parser/index panic found in source. Registers are header-sized and capped at 1,024. Canonical M31/QM31 arithmetic matches upstream formulas; a limb equal to `P` is rejected at construction. Zero inversion returns an error, whereas upstream asserts.
- **Measurements:** read-only binary inspection found 42 programs, 194,560 bytes, 13,664 operations, maximum 253 registers, and no encoding/index errors.
- **CI/scope:** primary generation, diff, equality and SBF/frame failures propagate with `pipefail`. Upstream pins match. Additional diff files are notes and the generator lockfile; existing CI jobs are unchanged.

Reviewed `t3/m1-constraints` at `5a31b0a`; its only change after `d695816` is notes. No files changed.
Skipped builds, runtime tests and independent CI-log verification. Main open risk: the missing memory-range offset; confirm its correction against upstream before wiring this crate into verification.

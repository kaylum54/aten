# Review I: the split verifier library (soundness)

Reviewer: GPT Astra, read-only, 7 December 2026. Branch `t3/s-two-vm-spike` at `e7ff3ad` against `main`. Line numbers are those of `e7ff3ad`. Local paths removed.

Advisor's handling: the severity 1 finding is real for the library used on its own. In the program, `crates/aten-vstate` already refuses any step whose index is not the stored counter, so the deployed path was not open to it; the library is being made to enforce its own order as well, so that it is sound without that. All three findings went to a fix round for the main builder before anything was merged. See `DECISIONS.md` D11.

Reviewed `t3/s-two-vm-spike` at `e7ff3ad` against `main`, including all of `split.rs`. **The public step API permits false acceptance through skipped checks.** No files changed; line references below refer to the reviewed commit.

- **Severity 1: step order is not enforced** at [split.rs:1134](../../../crates/aten-verifier/src/split.rs).
  **Steps:** copy `wide_fib_cairo_log5.bincode`, XOR byte **2792** with `1` (first trace-tree witness byte), start with a zero payload, and call indices `0, 1, 3, 4, …, 13`, always carrying the preceding payload.
  **Expected:** reject the missing trace Merkle check; bound upstream rejects the corrupted witness.
  **Actual, established from source:** every executed step receives unchanged relevant inputs and the final step returns `Some(Verdict)`. Step 2 leaves no completion marker. Private `Plan` fields prevent editing the schedule but do not enforce following it. OODS and answers setup are similarly skippable. Enforce the next permitted index before dispatch.

- **Severity 2: correctly sized corrupt payloads can panic** at [split.rs:1483](../../../crates/aten-verifier/src/split.rs).
  **Steps:** run step 0 on valid log5 bytes; replace the second trace position with the first; call step 2.
  **Expected:** `SplitStateCorrupt`.
  **Actual:** upstream's duplicate-position assertion panics because the corresponding authenticated row values differ. Payload reads check bounds but not position uniqueness/range. Separately, zeroing bytes `72..104` after answers setup makes the next answers batch invert a zero denominator and panic. These require corrupt payload contents; I found neither route in an honest ordered execution.

- **Severity 2: the final FRI comparison lacks a negative regression test** at [split.rs:2079](../../../crates/aten-verifier/src/split.rs).
  **Steps:** delete only the `decommit_last_layer(...)?` call, retaining all carried-length checks.
  **Expected:** a host test or `split_gate` fails.
  **Actual from source and recorded rejection tables:** existing assertions remain satisfied. Length-corruption tests fail before this call; polynomial mutations fail transcript checks; witness mutations fail earlier authentication. The deletion experiment itself is **UNVERIFIED**. Add a negative case that reaches this comparison.

The remaining audit results, in requested order:

1. **Transcript:** split matches upstream's channel operations and bytes: bind domain → FRI parameters → lifting sizes → statement ID; mix roots 0 and 1; draw composition coefficient; mix root 2; verify OODS PoW and mix nonce; draw the field element producing the OODS point; mix flattened samples; draw quotient coefficient; mix first FRI root and draw alpha; repeat root/alpha for every inner layer; mix last polynomial; verify FRI PoW and mix nonce; draw, sort and deduplicate queries. Moving OODS verification changes rejection order only.
   The saved digest omits the draw counter, safely here: replay first mixes the first FRI root, resetting that counter.

2. **Carries:** step 0 writes validated offsets, both coefficients, OODS point, replay digest and trace queries/count. Later roots, witnesses and polynomial come from proof bytes. Setup writes line coefficients; batches write evaluations/cursor; folds write positions/evaluations together. However, nothing distinguishes uninitialized zero line coefficients from completed setup, and no markers record OODS/Merkle completion.

3. **OODS/answers:** this AIR samples every trace column at offset zero; the new method matches `mask_points`. Column ordering, batch grouping, lifting domain, bit reversal and coefficient rehydration match `fri_answers`. Placeholder randomness in later batches is harmless because the stored triples already contain it. No-op batches require `cursor == q`; FRI cannot start with fewer than `q` answered rows through ordinary batch progression.

4. **Merkle:** ordered execution uses matching roots, column sizes, positions and values, calling each tree once. Empty tree 0 follows upstream's early return. Zero trace-query count is rejected. Arbitrary call sequences can omit these checks, as above.

5. **FRI:** the halves reconstruct the same witnesses and preserve exhaustion checks and folding operations. Combined variants call upstream directly. **The verified flag does not prove immediate precedence:** on log10, run through index 13, then `4, 5, 14`. Setup resets the cursor; batch 5 overwrites evaluations while preserving the inner-layer verification tag; fold 14 consumes those unauthenticated replacements. This is another consequence of missing sequence enforcement.
   Final entry and exit checks correctly compare carried positions, domain sizes and lengths against folded original queries.

6. **Plan:** source-derived enumeration of all **22** size/configuration combinations found no omitted, overlapping or unmatched FRI layers; every plan ends with the last step. The defect is enforcement when executing that plan.

7. **Decode:** the one-transaction path still enables its allocation budget and preserves its validation behavior for the sealed statement types. Added offset collection does not change acceptance.

8. **Resources:** empty/oversized proofs fail the shared walk; ordinary ordered-path allocations remain shape-bounded. Arbitrary payloads expose the panics above. No unbounded allocation route was established.

9. **Coverage:** summing the checked-in D8 tables gives **174,268** mutants passing step 0: named `0`, corpus `4,498`, coverage `1,140`, small flips `14,782`, log5 flips `153,848`. This is a source-derived count, not fresh execution. All **13 step kinds** are reachable by rejecting mutants; none of the recorded rejections exercises the final polynomial equality. The separate false-statement fixture reaches OODS.

10. **Tool isolation:** [prove_without_self_check](../../../tools/gen-fixture/src/main.rs) is private to the excluded fixture-generator binary. Current verifier dependency paths cannot include it; vendored verifier code is unchanged by this branch.

Skipped: builds, tests, VM runs and executable exploit/mutation reproduction; runtime confirmation remains **UNVERIFIED**.
Open risk: the library's arbitrary-sequence soundness claim fails; account wiring must not rely on the current dispatcher to enforce progression.

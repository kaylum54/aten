# Brief 1.1b: constraint evaluation that fits a 4,096-byte frame, and the rest measured

BRIEF FOR: sub builder (Opus), the thread of step 1.1
Read first: `docs/plan/m1/DECISIONS.md` D5, your own `NOTES-1.1.md`, and upstream's `crates/air_code_gen/src` (it emits Rust, Cairo and circuit forms of each component from `outputs/compiled_casm_air/compiled_jsons`) and `stwo-constraint-framework`'s expression evaluator.

Same ownership, branch and rules as brief 1.1. The stack-frame gate (`scripts/check-stack-frames.sh`) must pass on every program you measure. Three steps, each a workflow run, in this order.

1. **Everything except the constraints (`vm-measure-core`).** A program that runs Cairo verification on the two Keccak proofs with the constraint evaluation replaced by a value computed on the host and passed in, and that never names `CairoComponents`. Whatever layout the verifier needs from the components (mask offsets, column counts, degree bounds) is computed on the host for these two proofs and passed in as well. Print compute units, heap peak and allocation count for the parts brief 1.1 lists outside the constraint evaluation. Say plainly that this program is a measuring tool and accepts nothing.
2. **Route A, interpreted.**
   - On the host: for each component the two proofs use, produce a straight-line program (operations over base and extension field elements, reads of mask values, the lookup terms and the final combination with the random coefficient). Say which source you generate from and why. Report per component: operations, distinct values live at once, bytes when serialized.
   - An interpreter, the same code on host and SBF, values on the heap. Host test: for each component, equal to upstream's `PointEvaluator` result on 100 random inputs and on both proofs' real points. Any mismatch stops the step.
   - In the VM: compute units per component and in total for both proofs, heap peak, and the cost of one field multiplication and one addition in the interpreter against the same operations compiled.
3. **Route B, one sample.** Split `mul_opcode`'s `evaluate` by hand into pieces under the frame limit sharing values on the heap, show the gate passes and the result equals upstream's, and report its compute units next to the interpreter's for the same component. Then say what a generator patch for all components would take.

## Return

At most 25 lines: the table of step 1, the totals of step 2 with the worst component, the comparison of step 3, the program size for each route, and your recommendation with the number that decides it.

# Notes for step 1.4a: pinned constraint programs and their interpreter

Brief: `BRIEF-1.4a-constraint-programs.md`. Decisions: D5, D6, D7. Spike: `NOTES-1.1.md` on `t3/m1-vm`, route A sections.

## Setup (first commit, before any run)

- `crates/aten-constraints`: `no_std` with `alloc`, no dependency at all (only `sha3` for its tests). Its own secure field (`src/field.rs`, M31/CM31/QM31 as upstream defines them, limbs always below P), the program format and the interpreter (`src/lib.rs`), the pinned programs under `programs/` and their names and Keccak-256 hashes in `src/generated.rs`. The only way to run a program is `evaluate(component, ...)`, which takes the pinned bytes itself. Its own workspace, like `aten-vstate`, until step 1.4b wires it in.
- Program format: a 16-byte header (magic, registers, input, constant and op counts), 8-byte inputs, 16-byte constants, 12-byte ops; read in place with every field bounds-checked, unused fields required zero, at most 1,024 registers. The spike's bincode programs cost 45% of their run to decode (run 48060423508); this format is not decoded.
- One program per component: mask inputs name a column counted from the component's first column in its tree; the row count (`ColumnSize`) and the component's own `seq_<log size>` column (`Seq`) are inputs. The component's offset (`Offset`) is an input too: a builtin's segment start, or a `memory_id_to_big` range's first id. All `memory_id_to_big` ranges share one program.
- Claim check (added after run 48070054048): the first run's generation showed `memory_address_to_id` differing between the fixtures, because upstream adds `i << log_size` as constants. Reading upstream found two more values the first programs would have baked in from one fixture: each builtin's segment start (`range_check_builtin` in the bootloader) and each `memory_id_to_big` range's first id. The cross-fixture comparison could not see those, since only one fixture has each. The generator now lowers every component under two altered claims as well (every log size moved by 1 to 3, every public segment start moved). A constant that changes must be the component's offset or the same multiple of its row count in all three; it then becomes `Offset` or `k * ColumnSize`, and the three programs must be byte-identical. Anything else stops generation with `CLAIM-DEPENDENT`.
- `tools/gen-constraints` (nightly, own workspace): `generate` lowers every component of both fixtures with upstream's `ExprEvaluator`, fails if the two fixtures give one component different bytes, and writes `programs/` and `generated.rs`; `test` is the equality gate through the crate's `evaluate`, so it tests the committed programs; `flip-op` is the gate's bite.
- `scripts/ci-constraints.sh` and the `constraints` job in `ci.yml`: crate tests, regenerate and `diff`, equality gate, two bites (a changed committed byte must fail the comparison and the hash test; a changed op must fail the gate), and the SBF check program (`crates/aten-constraints/sbf-check`) through `scripts/check-stack-frames.sh`.
- Fixtures: step 1.2's `tests/fixtures/cairo/` is not on main yet, so the job proves the two Keccak proofs with the spike's driver (`spikes/m1-keccak/ci.sh keccak`) and switches to the committed ones when they exist.
- Bootstrap: `generated.rs` is a placeholder with no components and `programs/` is empty, so the first run's comparison and gate fail by design; its artifact `constraints-out` holds the generated files and the generator's lockfile to commit.

## First result (run 48223571557 at d695816, every job green; review O below changes `memory_id_to_big`)

Programs committed at d695816 from run 48221044485's artifact; run 48223571557 regenerated them and the comparison was clean.

- 42 programs, 194,560 bytes and 13,664 ops in all. Largest: `blake_compress_opcode`, 30,468 bytes and 2,231 ops (bootloader only); then `mul_opcode` (28,752) and `blake_round` (28,320).
- Shared: 30 components appear in both fixtures and their bytes are identical (`constraints.shared_by_all_fixtures 30`, `one_program_per_component true`). The other 12 appear only in the bootloader. Every program, shared or not, also passed the altered-claim check, so none depends on the fixture's sizes or segment starts.
- Registers: the largest need is 253 of the fixed maximum 1,024 (`mul_opcode`).
- Equality gate, through the crate's `evaluate` on the committed programs: upstream's `verify_cairo` accepts both proofs; 0 mismatches at the real point for every component; the chained value equals `Components::eval_composition_polynomial_at_point` for both; 0 mismatches in 100 random runs per fixture.
- Bite 5a, one committed byte changed (`verify_instruction.bin`, offset 20): the comparison fails (`Binary files .../generated/programs/verify_instruction.bin and .../programs/verify_instruction.bin differ`) and the hash test fails (`panicked at src/lib.rs:301:13: assertion left == right failed: verify_instruction`).
- Bite 5b, one op changed (`flip-op`, the first addition of `verify_instruction.bin`, byte 816, made a subtraction): the gate fails (`MISMATCH cairo0_array_sum real point verify_instruction: Ok(QM31([2086848203, 1599878508, 923044002, 1385336090]))`, and in random runs 0 to 3).
- SBF: `sbf-check` built with the crate (SBPF v3, platform-tools v1.56) is 219,888 bytes; `check-stack-frames: ok` (513 stack accesses, deepest offset 4,096, nothing outside the frame).

| component | bytes | ops | constraints | mul | add/sub/neg | registers | inputs | constants | fixtures |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `blake_compress_opcode` | 30,468 | 2,231 | 52 | 643 | 1084 | 113 | 366 | 47 | bootloader |
| `mul_opcode` | 28,752 | 2,198 | 58 | 796 | 1054 | 253 | 243 | 26 | bootloader |
| `blake_round` | 28,320 | 2,094 | 31 | 616 | 1029 | 120 | 375 | 11 | bootloader |
| `add_opcode` | 9,516 | 665 | 27 | 194 | 262 | 115 | 160 | 15 | bootloader |
| `add_opcode_small` | 7,648 | 544 | 32 | 184 | 204 | 67 | 96 | 21 | both |
| `blake_g` | 7,328 | 510 | 18 | 158 | 190 | 50 | 117 | 16 | bootloader |
| `jnz_opcode_taken` | 6,180 | 419 | 15 | 118 | 159 | 56 | 100 | 21 | both |
| `mul_opcode_small` | 5,336 | 370 | 21 | 112 | 135 | 49 | 78 | 16 | bootloader |
| `call_opcode_rel_imm` | 5,216 | 354 | 17 | 111 | 119 | 37 | 81 | 19 | both |
| `memory_id_to_big` | 5,028 | 335 | 8 | 96 | 109 | 39 | 100 | 12 | both |
| `add_ap_opcode` | 4,684 | 309 | 15 | 91 | 102 | 26 | 70 | 25 | both |
| `memory_address_to_id` | 4,476 | 299 | 8 | 81 | 108 | 12 | 75 | 17 | both |
| `call_opcode_abs` | 4,016 | 274 | 16 | 84 | 93 | 36 | 59 | 15 | bootloader |
| `jump_opcode_rel_imm` | 3,856 | 252 | 10 | 74 | 81 | 22 | 62 | 20 | bootloader |
| `verify_instruction` | 3,528 | 230 | 6 | 64 | 75 | 24 | 66 | 14 | both |
| `verify_bitwise_xor_12` | 3,448 | 238 | 8 | 46 | 107 | 21 | 62 | 5 | bootloader |
| `jnz_opcode_non_taken` | 3,328 | 220 | 7 | 62 | 75 | 22 | 58 | 13 | both |
| `assert_eq_opcode_double_deref` | 3,180 | 211 | 12 | 57 | 72 | 27 | 49 | 15 | both |
| `triple_xor_32` | 3,036 | 207 | 6 | 62 | 70 | 26 | 57 | 5 | bootloader |
| `ret_opcode` | 3,008 | 200 | 9 | 59 | 66 | 23 | 46 | 14 | both |
| `assert_eq_opcode` | 2,400 | 156 | 9 | 38 | 53 | 24 | 38 | 13 | both |
| `assert_eq_opcode_imm` | 2,196 | 141 | 7 | 33 | 48 | 20 | 35 | 13 | both |
| `range_check_9_9` | 2,080 | 136 | 4 | 27 | 54 | 11 | 36 | 9 | both |
| `range_check_20` | 1,932 | 125 | 4 | 26 | 46 | 10 | 34 | 9 | both |
| `memory_id_to_small` | 1,928 | 124 | 3 | 32 | 38 | 19 | 39 | 7 | both |
| `range_check_builtin` | 1,900 | 119 | 3 | 30 | 31 | 11 | 47 | 5 | bootloader |
| `blake_round_sigma` | 1,588 | 97 | 1 | 20 | 24 | 5 | 47 | 2 | bootloader |
| `verify_bitwise_xor_8` | 872 | 54 | 1 | 10 | 17 | 9 | 20 | 3 | both |
| `range_check_3_3_3_3_3` | 820 | 49 | 1 | 8 | 12 | 5 | 23 | 2 | both |
| `range_check_3_6_6_3` | 756 | 45 | 1 | 7 | 11 | 5 | 21 | 2 | both |
| `range_check_4_4_4_4` | 756 | 45 | 1 | 7 | 11 | 5 | 21 | 2 | both |
| `range_check_18` | 720 | 44 | 1 | 8 | 13 | 7 | 16 | 3 | both |
| `range_check_7_2_5` | 692 | 41 | 1 | 6 | 10 | 5 | 19 | 2 | both |
| `verify_bitwise_xor_4` | 692 | 41 | 1 | 6 | 10 | 5 | 19 | 2 | both |
| `verify_bitwise_xor_7` | 692 | 41 | 1 | 6 | 10 | 5 | 19 | 2 | both |
| `verify_bitwise_xor_9` | 692 | 41 | 1 | 6 | 10 | 5 | 19 | 2 | both |
| `range_check_4_3` | 628 | 37 | 1 | 5 | 9 | 5 | 17 | 2 | both |
| `range_check_4_4` | 628 | 37 | 1 | 5 | 9 | 5 | 17 | 2 | both |
| `range_check_11` | 564 | 33 | 1 | 4 | 8 | 5 | 15 | 2 | both |
| `range_check_12` | 564 | 33 | 1 | 4 | 8 | 5 | 15 | 2 | both |
| `range_check_6` | 564 | 33 | 1 | 4 | 8 | 5 | 15 | 2 | both |
| `range_check_8` | 564 | 33 | 1 | 4 | 8 | 5 | 15 | 2 | both |

## How a wrong program could get past the pinning

- Editing the committed files: a changed `.bin` alone fails the crate's hash test; a changed `.bin` with a matching hash in `generated.rs` fails CI's regeneration diff. Both shown above. A consumer who builds without running CI, or from a fork that drops the job, is not protected by either.
- Changing the generator and regenerating: the programs then match the new generator, and only the equality gate against upstream catches a wrong one. The gate covers the components in the two fixtures (42); a component neither fixture uses has no program, so `evaluate` cannot run it and a proof using it cannot be accepted.
- Wrong inputs: the program is pinned but its inputs are not. The caller supplies the mask spans (`col_start`), preprocessed indexes, `Seq`, row count, offset, lookup elements and claimed sum. A wrong one gives a wrong value with a correct program. Step 1.4b must derive each from the proof's claim and the verified transcript, never from instruction data.

## Found false or open

- The brief's "the size as an input" was not enough. Builtin segment starts and `memory_id_to_big` first ids were baked in too, and the comparison between fixtures could not see them. Fixed with `Offset` and the altered-claim check.
- The altered-claim check now moves every public value (review O, item 2), so that gap is closed for the values in the claim. A dependence on something outside the claim (the preprocessed trace variant, the channel) is not varied.
- `aten-constraints` and `sbf-check` are outside the root workspace; step 1.4b wires the crate in.

## Review O (Astra, `REVIEW-1.4a-constraints.astra.md`) and its fixes

Final state: run 48236057102 at 5d1ad97, every job green.

- Severity 1, `memory_id_to_big` pinned to the first range's zero offset: confirmed at runtime. The first range's offset is always 0, so the claim check saw a constant; the program had no `Offset` input and a second range would have run the first range's constraints. Fix (3e6b154, c05a34e): the altered claims add one and two ranges, every instance of a component under the three claims is a version, and a varying constant is now found by its position in the traversal (node numbers and values both shift when a zero offset shares an existing zero node). Regenerated at 72bef70: `memory_id_to_big` has 100 inputs, one of them `Offset`; 42 programs, 194,580 bytes in all.
- Differential test, the bite on the old program: under the altered claims the committed program before 72bef70 mismatched upstream on every random run at every nonzero offset (100 and 200 mismatches per fixture in run 48227923561, all `memory_id_to_big`, offsets 128, 32, 96 and 4096, 1024, 3072).
- Components that can repeat: only `memory_id_to_big`; it is the one list field of upstream's `CairoComponents` (`pub memory_id_to_big: Vec<memory_id_to_big::BigComponent>`), every other component is an `Option`. Builtins appear once each, with a nonzero segment start already in the bootloader. After the fix, run 48236057102: generation saw 6 instances per fixture (offsets 0, 0, 128, 0, 32, 96 and 0, 0, 4096, 0, 1024, 3072) and they gave one program; the equality gate's random runs under `altered1` (2 ranges: offsets 0, 128 and 0, 4096) and `altered2` (3 ranges: 0, 32, 96 and 0, 1024, 3072) had 0 mismatches in 100 runs each, both fixtures. Real point and real-claim random runs still 0 mismatches, chained value still equal to the composition value.
- Item 2: the altered claims move every public value (initial and final registers, program, output, segment starts and ends, safe call ids) by `1000 * step` modulo P. No program changed under them except through `Offset` and `ColumnSize`.
- Severity 3, bites passing for the wrong reason: each bite now checks its exit code and message, and every change, restore and rebuild around it stops the job on failure (5d1ad97). Run 48236057102:
  - 5a regeneration check: exit 1, one line, `Binary files .../generated/programs/verify_instruction.bin and .../programs/verify_instruction.bin differ`.
  - 5a hash test: exit 101, `assertion left == right failed: verify_instruction`, `test result: FAILED. 0 passed; 1 failed`.
  - 5b equality gate: exit 1, `MISMATCH cairo0_array_sum real point verify_instruction: Ok(QM31([2086848203, 1599878508, 923044002, 1385336090]))`, no other component; after the restore and rebuild the gate is `ok` again.
- SBF check program now 219,912 bytes; `check-stack-frames: ok` (513 stack accesses, deepest offset 4,096, nothing outside the frame).

## Rules for steps 1.4b and 1.4c (from review O)

- Bind the component to the claim. The verifier picks each `Component` from the validated claim's component list, in upstream's order (`CairoComponents::components()`), never from instruction data. A caller that picks the wrong component runs a correct program on the wrong constraints.
- Bind every input to the claim and the transcript. Mask spans (`col_start`) come from the trace allocation of the validated claim's log sizes; `Seq` is the `seq_<log size>` preprocessed column of that component's own size; `ColumnSize` is 2^log size from the claim; `Offset` is the builtin's `start_ptr.value` from the claim's public segments, or for `memory_id_to_big` range i the sum of 2^big_log_sizes[j] for j < i; lookup elements, random coefficient and the out-of-domain point come from the verified channel; the claimed sum from the validated interaction claim. None of these may come from instruction data or an account the caller writes.
- Zero inversion: the interpreter returns `Error::ZeroInverse` where upstream asserts (panics). The verifier must treat that error as a rejected proof, never skip the component or carry on. Astra found that each committed program has one inverse and it reads `ColumnSize` (the `claimed_sum / column_size` lookup shift), which is a power of two and never zero, so this cannot arise from the committed programs with a correct `ColumnSize`.
- Any other `Error` (`Malformed`, `TooManyRegisters`, `MissingInput`) is a rejected proof too; CI checks every committed program parses, so these mean a bug.

Added by the advisor from Astra's re-review (`REVIEW-1.4a-fix.astra.md`, item 4), covering the arguments of `evaluate` the rules above left out:

- `denom_inverse`: derive it from the transcript's out-of-domain point and the validated global `max_log_degree_bound`, as upstream's canonical coset vanishing inverse (the generator's own derivation is the reference). Reject a zero denominator. Never use the component's own log size.
- `acc`: start at zero and carry only the verifier's own previous result. In a split run the carried value lives in the state account, bound to the same sealed proof and verification context. Evaluate every required component instance exactly once, in upstream's order, and reject a claim with a component the verifier does not support instead of skipping it.
- `Mask`, `Seq` and `Preprocessed` values: read them from that proof's sampled values at offsets derived from the validated claim, with canonical field encoding and exact shape checks. Pin the preprocessed root, variant and column order (D2), and finish their transcript, commitment and FRI checks before any acceptance.
- A successful `evaluate` is not a verdict. Keep the full verifier's public data and interaction sum check and the final comparison with the composition value. Each of these rules needs a rejection test in the step that wires it.

## Interpreter speed-up for step 1.4c (review Q)

Step 1.4c found three bootloader constraint steps over D9's ceiling of 1,200,000 compute units, each a single component the step plan cannot split. Commit 48aaf81 changes only `crates/aten-constraints/src/field.rs` and `lib.rs`: CM31 and QM31 multiplication with Karatsuba (9 M31 multiplies per QM31 multiply instead of 20), multiplication by R = 2 + i without a general multiply, a single-branch subtraction, and each op decoded from one bounds-checked 12-byte slice. No program, `generated.rs`, format, generator or error variant changed.

- Equality test: `field::tests::optimized_ops_match_schoolbook_reference_on_edges_and_100k_random` keeps the old schoolbook formulas as the reference and checks edge values (0, 1, P - 2, P - 1, both sides of 2^30) and 100,000 random inputs.
- Bite: changing `sub(bd)` to `add(bd)` in `QM31::mul` failed that test at `src/field.rs:334:17` (exit 101, `test result: FAILED. 0 passed; 1 failed`); restored, it passes.
- `malformed_programs_are_errors` grew from 7 to 12 cases for the new decoder.
- Measured in the VM on the bootloader, `evaluate` fell from 1,133,781 to 627,479 compute units (BlakeCompressOpcode), 1,133,826 to 647,098 (MulOpcode) and 1,057,851 to 592,866 (BlakeRound).
- Astra's review Q (`REVIEW-1.4a-perf.astra.md`) checked each rewritten operation algebraically and found no arithmetic or decoder defect; its one finding was that this bite was not yet recorded here.

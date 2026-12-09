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

## Result (run 48223571557 at d695816, every job green)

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
| `memory_id_to_big` | 5,008 | 334 | 8 | 96 | 109 | 39 | 99 | 12 | both |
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
- The altered-claim check changes log sizes and public segment starts only. A constant that depended on other public data (the program, initial or final state) would not be detected. Reading upstream's `CairoComponents::new` found no such use at the pinned commit. UNVERIFIED by a run; check by extending `altered` to the other public fields.
- `aten-constraints` and `sbf-check` are outside the root workspace; step 1.4b wires the crate in.

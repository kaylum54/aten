# Notes for step 1.4a: pinned constraint programs and their interpreter

Brief: `BRIEF-1.4a-constraint-programs.md`. Decisions: D5, D6, D7. Spike: `NOTES-1.1.md` on `t3/m1-vm`, route A sections.

## Setup (first commit, before any run)

- `crates/aten-constraints`: `no_std` with `alloc`, no dependency at all (only `sha3` for its tests). Its own secure field (`src/field.rs`, M31/CM31/QM31 as upstream defines them, limbs always below P), the program format and the interpreter (`src/lib.rs`), the pinned programs under `programs/` and their names and Keccak-256 hashes in `src/generated.rs`. The only way to run a program is `evaluate(component, ...)`, which takes the pinned bytes itself. Its own workspace, like `aten-vstate`, until step 1.4b wires it in.
- Program format: a 16-byte header (magic, registers, input, constant and op counts), 8-byte inputs, 16-byte constants, 12-byte ops; read in place with every field bounds-checked, unused fields required zero, at most 1,024 registers. The spike's bincode programs cost 45% of their run to decode (run 48060423508); this format is not decoded.
- One program per component: mask inputs name a column counted from the component's first column in its tree; the row count (`ColumnSize`) and the component's own `seq_<log size>` column (`Seq`) are inputs. `memory_id_to_big` components are named by index (`memory_id_to_big_0`), since each may carry its own id offset.
- `tools/gen-constraints` (nightly, own workspace): `generate` lowers every component of both fixtures with upstream's `ExprEvaluator`, fails if the two fixtures give one component different bytes, and writes `programs/` and `generated.rs`; `test` is the equality gate through the crate's `evaluate`, so it tests the committed programs; `flip-op` is the gate's bite.
- `scripts/ci-constraints.sh` and the `constraints` job in `ci.yml`: crate tests, regenerate and `diff`, equality gate, two bites (a changed committed byte must fail the comparison and the hash test; a changed op must fail the gate), and the SBF check program (`crates/aten-constraints/sbf-check`) through `scripts/check-stack-frames.sh`.
- Fixtures: step 1.2's `tests/fixtures/cairo/` is not on main yet, so the job proves the two Keccak proofs with the spike's driver (`spikes/m1-keccak/ci.sh keccak`) and switches to the committed ones when they exist.
- Bootstrap: `generated.rs` is a placeholder with no components and `programs/` is empty, so the first run's comparison and gate fail by design; its artifact `constraints-out` holds the generated files and the generator's lockfile to commit.

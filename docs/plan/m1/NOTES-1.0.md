# Notes for brief 1.0 (measurement spike)

Every figure names the workflow run it came from. Runs use `.github/workflows/m1-spike.yml` with `ref=t3/m1-spike` and the step named below. Upstream is `starkware-libs/proving` at `303c0167b2cfaab57d1e4eb9e22bb76b605a6e28`.

## Step 1: baseline (Blake2s)

Setup, from `spikes/m1-keccak/ci.sh baseline`:

- Program: `spikes/m1-keccak/cairo/tiny`, a Cairo executable with three field operations and no builtins, compiled with Scarb 2.18.0 (the version in upstream's `.tool-versions`).
- Binaries: upstream's `dev_utils` `run_and_prove` and `verify`, built with `cargo build --release` under upstream's pinned nightly and `RUSTFLAGS="-C target-cpu=native"` (upstream's advice for speed). No build cache, so the build time is cold.
- Parameters: `spikes/m1-keccak/params-baseline.json`: Blake2s, 26 proof-of-work bits, blowup 1 (log 1), 70 queries, fold step 1, last layer bound 0, `canonical_small`. These are upstream's defaults except the preprocessed variant; upstream's default without a params file is `canonical`.
- The proof is written as JSON (the format upstream's `verify` reads) and proved a second time in upstream's compressed binary format for its size. The bincode size Aten reads comes in step 2.
- Timing and peak memory are GNU `time -v` around each command.

### Run 47729022290 (`15c26e2`)

Build `9:24.91`, peak 2,930,476 KB. The Cairo program compiled to 53 bytecode words. The first prove failed on a flag spelling: `run_and_prove` takes `--proof-format`, with a hyphen.

### Run 47730665905 (`c448719`)

Build `9:12.70`, peak 2,861,284 KB. Prove `0:07.75`, peak 1,506,848 KB, 21 steps, JSON proof 7,930,675 bytes. Upstream's `verify` panicked at `crates/cairo-air/src/verifier.rs:134`: `ECDSA segment is not empty`, left 84, right 0.

Why, from the source at the pinned commit:

- `verify_builtins` (`verifier.rs:132-137`) requires the ECDSA and Keccak segments to be empty (start pointer equal to stop pointer), because the Cairo AIR has no component for either.
- `adapt` always uses `PublicSegmentContext::bootloader_context()` (`crates/adapter/src/adapter.rs:42`), which marks all 11 builtins present. `extract_public_segments` (`crates/prover/src/witness/cairo.rs:18-54`) then reads 11 start pointers at `initial_ap` and 11 stop pointers just below `final_ap`.
- A Scarb executable's standalone entry code declares only the builtins its function uses (`cairo-lang-runnable-utils` `builder.rs`; the `builtin_list` override exists in `cairo-lang-executable` but Scarb does not expose it). So the pointers read for ECDSA were unrelated stack cells, 84 and 0.
- Every upstream test program declares all 11 builtins (`%builtins output pedersen range_check ecdsa bitwise ec_op keccak poseidon range_check96 add_mod mul_mod`). Cairo 1 programs reach the prover through the simple bootloader, which declares all 11.

Fix, one run trying both (no verifier change):

- A: upstream's compiled Cairo 0 sample `crates/stwo_run_and_prove/resources/array_sum.json` (sums 3 numbers, declares all 11 builtins), proved with `dev_utils` `run_and_prove --program_type json`.
- B: the tiny Cairo 1 executable as the single task of upstream's simple bootloader, proved with `stwo-run-and-prove`.

Each is proved to JSON and to binary, and the JSON proof is checked by upstream's `verify`.

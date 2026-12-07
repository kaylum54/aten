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

### Run 47732317390 (`55888e7`): both candidates verify

As printed by the run:

```
FIGURE build.wall 9:16.98
FIGURE build.peak_rss_kb 2815864
FIGURE program.bytecode_words 53
FIGURE cairo0_array_sum.prove_json.wall 0:06.31
FIGURE cairo0_array_sum.prove_json.peak_rss_kb 1504340
FIGURE cairo0_array_sum.proof_json.bytes 8033672
FIGURE cairo0_array_sum.prove_binary.wall 0:06.00
FIGURE cairo0_array_sum.prove_binary.peak_rss_kb 1486244
FIGURE cairo0_array_sum.proof_binary.bytes 500689
FIGURE cairo0_array_sum.verify.wall 0:00.02
FIGURE cairo0_array_sum.verify.peak_rss_kb 16824
FIGURE cairo0_array_sum.verified yes
FIGURE cairo1_tiny_bootloader.prove_json.wall 0:07.38
FIGURE cairo1_tiny_bootloader.prove_json.peak_rss_kb 2172604
FIGURE cairo1_tiny_bootloader.proof_json.bytes 11142934
FIGURE cairo1_tiny_bootloader.prove_binary.wall 0:06.83
FIGURE cairo1_tiny_bootloader.prove_binary.peak_rss_kb 2041148
FIGURE cairo1_tiny_bootloader.proof_binary.bytes 912923
FIGURE cairo1_tiny_bootloader.verify.wall 0:00.04
FIGURE cairo1_tiny_bootloader.verify.peak_rss_kb 22088
FIGURE cairo1_tiny_bootloader.verified yes
```

Upstream's `binary` format is bincode compressed with bzip2 (`cairo-air/src/utils.rs`, `binary_serialize_to_file`), so these binary sizes are compressed sizes.

## Step 2: Keccak through the library

Setup, from `spikes/m1-keccak/ci.sh keccak`:

- Driver: `spikes/m1-keccak/src/main.rs`, its own Cargo workspace (excluded in the root `Cargo.toml`), depending on upstream crates by git at the pinned commit, with no Aten patch applied. Upstream's `Cargo.lock` is copied in on the runner so third-party crates match upstream's.
- It runs each program with the configuration of `stwo_run_and_prove` (`cairo_run_program`, then `adapt`), calls `prove_cairo::<MC>`, converts to `CairoProofForRustVerifier`, writes plain bincode (Aten's encoding) and upstream's bzip2 binary, decodes the bincode bytes and verifies them with `verify_cairo::<MC>`. A panic in the verifier counts as a rejection. The driver exits 1 if the proof does not verify.
- Channels: `Blake2sMerkleChannel` as a control (its figures should match step 1) and `Keccak256MerkleChannel`. Same parameters file as step 1; `prove_cairo` ignores its `channel_hash` field.
- No patch to upstream: `prove_cairo` needs only `SimdBackend: BackendForChannel<MC>`, implemented for Keccak (`crates/stwo/src/prover/backend/simd/mod.rs:43`). The CLI's `serialize_proof_to_file` also needs `CairoSerialize` on the hash, which Keccak lacks, so the driver calls `binary_serialize_to_file` directly.
- Shape figures for step 3 are printed in the same run.

Figures: pending.

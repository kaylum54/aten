# Notes for brief 1.0 (measurement spike)

Every figure names the workflow run it came from. Runs use `.github/workflows/m1-spike.yml` with `ref=t3/m1-spike` and the step named below. Upstream is `starkware-libs/proving` at `303c0167b2cfaab57d1e4eb9e22bb76b605a6e28`.

## Step 1: baseline (Blake2s)

Setup, from `spikes/m1-keccak/ci.sh baseline`:

- Program: `spikes/m1-keccak/cairo/tiny`, a Cairo executable with three field operations and no builtins, compiled with Scarb 2.18.0 (the version in upstream's `.tool-versions`).
- Binaries: upstream's `dev_utils` `run_and_prove` and `verify`, built with `cargo build --release` under upstream's pinned nightly and `RUSTFLAGS="-C target-cpu=native"` (upstream's advice for speed). No build cache, so the build time is cold.
- Parameters: `spikes/m1-keccak/params-baseline.json`: Blake2s, 26 proof-of-work bits, blowup 1 (log 1), 70 queries, fold step 1, last layer bound 0, `canonical_small`. These are upstream's defaults except the preprocessed variant; upstream's default without a params file is `canonical`.
- The proof is written as JSON (the format upstream's `verify` reads) and proved a second time in upstream's compressed binary format for its size. The bincode size Aten reads comes in step 2.
- Timing and peak memory are GNU `time -v` around each command.

Figures: pending the first run.

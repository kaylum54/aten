#!/usr/bin/env bash
# Milestone 1 spike steps, run by .github/workflows/m1-spike.yml: bash spikes/m1-keccak/ci.sh <step>
# Needs UPSTREAM_REV and OUT_DIR from the workflow. Every figure is printed as "FIGURE <name> <value>".
set -euo pipefail

SPIKE="$(cd "$(dirname "$0")" && pwd)"
UPSTREAM="$HOME/m1/proving"
SCARB_VERSION=2.18.0
export RUSTFLAGS="-C target-cpu=native"

figure() { echo "FIGURE $1 $2" | tee -a "$OUT_DIR/figures.txt"; }

# Runs a command under GNU time and records its wall time and peak memory.
measured() {
  local name="$1"; shift
  local status=0
  /usr/bin/time -v -o "$OUT_DIR/$name.time" "$@" 2>&1 | tee "$OUT_DIR/$name.log" || status=$?
  grep -E "Elapsed \(wall clock\)|Maximum resident set size|Exit status" "$OUT_DIR/$name.time" || true
  figure "$name.wall" "$(sed -n 's/.*Elapsed (wall clock) time (h:mm:ss or m:ss): //p' "$OUT_DIR/$name.time")"
  figure "$name.peak_rss_kb" "$(sed -n 's/.*Maximum resident set size (kbytes): //p' "$OUT_DIR/$name.time")"
  return "$status"
}

clone_upstream() {
  mkdir -p "$UPSTREAM"
  cd "$UPSTREAM"
  git init -q
  git fetch -q --depth 1 https://github.com/starkware-libs/proving "$UPSTREAM_REV"
  git checkout -q FETCH_HEAD
  test "$(git rev-parse HEAD)" = "$UPSTREAM_REV"
  echo "upstream at $UPSTREAM_REV"
}

install_scarb() {
  curl --proto '=https' --tlsv1.2 -sSf https://docs.swmansion.com/scarb/install.sh | sh -s -- -v "$SCARB_VERSION"
  export PATH="$HOME/.local/bin:$PATH"
  scarb --version
}

compile_program() {
  cd "$SPIKE/cairo/tiny"
  scarb build
  PROGRAM="$SPIKE/cairo/tiny/target/dev/tiny.executable.json"
  figure program.bytecode_words "$(python3 -c "import json,sys;print(len(json.load(open(sys.argv[1]))['program']['bytecode']))" "$PROGRAM")"
}

baseline() {
  lscpu | grep -E "Model name|^CPU\(s\)"
  grep -o -m1 -w avx512f /proc/cpuinfo || echo "no avx512f"
  clone_upstream
  # Installs upstream's pinned nightly outside the timed build.
  cargo --version
  measured build cargo build --release -p stwo-cairo-dev-utils --bin run_and_prove --bin verify \
    -p stwo-run-and-prove --bin stwo-run-and-prove
  install_scarb
  compile_program

  BIN="$UPSTREAM/target/release"
  local params="$SPIKE/params-baseline.json"
  cd "$OUT_DIR"
  # Flag spellings differ between binaries; print every usage so a mismatch shows in one run.
  "$BIN/run_and_prove" --help
  "$BIN/stwo-run-and-prove" --help
  "$BIN/verify" --help

  # The adapter reads all 11 builtin pointers off the stack (bootloader_context), and the verifier
  # needs the ECDSA and Keccak segments empty. So the program must declare all 11 builtins itself,
  # or run under the bootloader, which does. A bare Scarb executable declares fewer (run 47730665905).
  # A: upstream's own compiled Cairo 0 sample (sums 3 numbers, declares all 11 builtins).
  candidate cairo0_array_sum "$BIN/run_and_prove" --program "$UPSTREAM/crates/stwo_run_and_prove/resources/array_sum.json" \
    --program_type json --params_json "$params"
  # B: the tiny Cairo 1 executable as the one task of upstream's simple bootloader.
  printf '{"fact_topologies_path": null, "single_page": true, "tasks": [{"type": "Cairo1Executable", "path": "%s", "program_hash_function": "blake"}]}\n' \
    "$PROGRAM" > "$OUT_DIR/bootloader-input.json"
  candidate cairo1_tiny_bootloader "$BIN/stwo-run-and-prove" \
    --program "$UPSTREAM/crates/cairo-program-runner-lib/resources/compiled_programs/bootloaders/simple_bootloader_compiled.json" \
    --program_input "$OUT_DIR/bootloader-input.json" --prover_params_json "$params"

  echo "== verdicts"; grep "\.verified " "$OUT_DIR/figures.txt"
  grep -q "\.verified yes" "$OUT_DIR/figures.txt"
}

# candidate <name> <prover command without proof path or format>: proves to JSON and to binary,
# then verifies the JSON proof with upstream's verify. A failure is recorded, not fatal.
candidate() {
  local name="$1"; shift
  echo "== candidate $name"
  local verified=no
  if measured "$name.prove_json" "$@" --proof_path "$OUT_DIR/$name.json" --proof-format json; then
    figure "$name.proof_json.bytes" "$(stat -c %s "$OUT_DIR/$name.json")"
    measured "$name.prove_binary" "$@" --proof_path "$OUT_DIR/$name.bin" --proof-format binary &&
      figure "$name.proof_binary.bytes" "$(stat -c %s "$OUT_DIR/$name.bin")"
    measured "$name.verify" "$BIN/verify" --proof_path "$OUT_DIR/$name.json" --channel_hash blake2s && verified=yes
  fi
  figure "$name.verified" "$verified"
}

# Step 2: the same two programs through our driver (src/main.rs), with Blake2s as a control and
# Keccak. The driver verifies its own proof with upstream's verify_cairo and exits 1 if it fails.
keccak() {
  clone_upstream
  install_scarb
  compile_program
  printf '{"fact_topologies_path": null, "single_page": true, "tasks": [{"type": "Cairo1Executable", "path": "%s", "program_hash_function": "blake"}]}\n' \
    "$PROGRAM" > "$OUT_DIR/bootloader-input.json"

  cd "$SPIKE"
  # Upstream's lockfile pins the third-party crates to the versions upstream builds with.
  test -f Cargo.lock || cp "$UPSTREAM/Cargo.lock" Cargo.lock
  cargo --version
  measured driver_build cargo build --release
  local driver="$SPIKE/target/release/m1-driver" params="$SPIKE/params-baseline.json" failed=0
  local array_sum="$UPSTREAM/crates/stwo_run_and_prove/resources/array_sum.json"
  local bootloader="$UPSTREAM/crates/cairo-program-runner-lib/resources/compiled_programs/bootloaders/simple_bootloader_compiled.json"

  cd "$OUT_DIR"
  for channel in blake2s keccak; do
    measured "cairo0_array_sum.$channel" "$driver" "$channel" "$params" "$OUT_DIR/cairo0_array_sum.$channel" \
      "$array_sum" || failed=1
    grep "^FIGURE" "$OUT_DIR/cairo0_array_sum.$channel.log" >> "$OUT_DIR/figures.txt" || true
    measured "cairo1_tiny_bootloader.$channel" "$driver" "$channel" "$params" "$OUT_DIR/cairo1_tiny_bootloader.$channel" \
      "$bootloader" "$OUT_DIR/bootloader-input.json" || failed=1
    grep "^FIGURE" "$OUT_DIR/cairo1_tiny_bootloader.$channel.log" >> "$OUT_DIR/figures.txt" || true
  done
  echo "== verdicts"; grep "\.verified " "$OUT_DIR/figures.txt" || true
  return "$failed"
}

case "${1:-}" in
  baseline) baseline ;;
  keccak) keccak ;;
  *) echo "unknown step '${1:-}' (known: baseline, keccak)"; exit 2 ;;
esac

echo "== figures"
cat "$OUT_DIR/figures.txt"

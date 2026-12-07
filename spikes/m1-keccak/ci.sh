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
  measured build cargo build --release -p stwo-cairo-dev-utils --bin run_and_prove --bin verify
  install_scarb
  compile_program

  local bin="$UPSTREAM/target/release"
  cd "$OUT_DIR"
  # Flag spellings differ between binaries; print both usages so a mismatch shows in one run.
  "$bin/run_and_prove" --help
  "$bin/verify" --help
  measured prove_json "$bin/run_and_prove" --program "$PROGRAM" --program_type executable \
    --params_json "$SPIKE/params-baseline.json" --proof_path "$OUT_DIR/baseline.json" --proof-format json
  figure proof_json.bytes "$(stat -c %s "$OUT_DIR/baseline.json")"
  measured verify "$bin/verify" --proof_path "$OUT_DIR/baseline.json" --channel_hash blake2s
  figure verify.accepted yes

  # The same proof in upstream's compressed binary format, for its size only.
  measured prove_binary "$bin/run_and_prove" --program "$PROGRAM" --program_type executable \
    --params_json "$SPIKE/params-baseline.json" --proof_path "$OUT_DIR/baseline.bin" --proof-format binary
  figure proof_binary.bytes "$(stat -c %s "$OUT_DIR/baseline.bin")"
}

case "${1:-}" in
  baseline) baseline ;;
  *) echo "unknown step '${1:-}' (known: baseline)"; exit 2 ;;
esac

echo "== figures"
cat "$OUT_DIR/figures.txt"

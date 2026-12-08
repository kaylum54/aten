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

# Step 4: the preprocessed roots computed without proving, compared with tree 0's root in the
# proofs of run 47736951271 (the same for both programs under each channel).
preprocessed() {
  clone_upstream
  cd "$SPIKE"
  test -f Cargo.lock || cp "$UPSTREAM/Cargo.lock" Cargo.lock
  cargo --version
  measured driver_build cargo build --release
  cd "$OUT_DIR"
  local status=0 channel computed expected
  measured preprocessed "$SPIKE/target/release/m1-driver" root "$SPIKE/params-baseline.json" "$OUT_DIR/preprocessed" || status=1
  grep "^FIGURE" "$OUT_DIR/preprocessed.log" >> "$OUT_DIR/figures.txt" || true
  for channel in blake2s keccak; do
    case "$channel" in
      blake2s) expected=068d1166c9f9f0ec247641ca391ee8396170e69343dfcacc632f9638670d2bec ;;
      keccak) expected=53709e5d066246cf1364536d8d0bda0558c90c1eb6f0bf35bee013287b2362e3 ;;
    esac
    computed="$(sed -n "s/^FIGURE preprocessed\.${channel}_root //p" "$OUT_DIR/figures.txt")"
    echo "$channel: computed '$computed', expected $expected (tree 0 root of both proofs in run 47736951271)"
    if [ -z "$computed" ]; then
      figure "$channel.root_equals_proofs" error; status=1
    elif [ "$computed" = "$expected" ]; then
      figure "$channel.root_equals_proofs" yes
    else
      figure "$channel.root_equals_proofs" no; status=1
    fi
  done
  return "$status"
}

# A memory cap below the runner's 15.9 GB, so an oversized command is killed and the runner
# survives (run 47738900488 lost the runner after 54 minutes with no log). Run 47746747090 showed
# `sudo systemd-run --scope` around the command ending it with SIGTERM after 10 s, so sudo is now
# used only to set up a plain cgroup; the command runs unwrapped, in the foreground, as this user.
CAP_CGROUP=/sys/fs/cgroup/m1cap

# capped <command...>: runs the command in the foreground inside the cap.
capped() {
  if [ "$CAP_MODE" = cgroup ]; then
    sh -c 'echo $$ | sudo -n tee "$0/cgroup.procs" > /dev/null && exec "$@"' "$CAP_CGROUP" "$@"
  else
    # shortcut: caps address space, not resident memory, so a large reservation can fail early.
    prlimit --as=13000000000 -- "$@"
  fi
}

# Stand-ins that must survive 30 s and must be stopped by the cap (15 GiB, every page touched).
wrapper_selftest() {
  local ok=0 status=0
  capped sleep 30 || status=$?
  if [ "$status" -eq 0 ]; then figure "wrapper_selftest.$CAP_MODE.sleep" ok; else figure "wrapper_selftest.$CAP_MODE.sleep" "failed_exit_$status"; ok=1; fi
  status=0
  capped python3 -c "x = bytearray(15 * 2**30); x[::4096] = b'\1' * len(range(0, len(x), 4096)); print('allocated')" || status=$?
  if [ "$status" -ne 0 ]; then figure "wrapper_selftest.$CAP_MODE.cap" "killed_exit_$status"; else figure "wrapper_selftest.$CAP_MODE.cap" not_killed; ok=1; fi
  return "$ok"
}

# Picks the cgroup cap if it can be set up and passes the self-test, else prlimit; fails if neither passes.
set_memory_cap() {
  # Without swap, the cap is the only limit that matters.
  sudo -n swapoff -a || true
  if sudo -n mkdir -p "$CAP_CGROUP" && echo 13G | sudo -n tee "$CAP_CGROUP/memory.max" > /dev/null; then
    CAP_MODE=cgroup
    echo "memory cap: cgroup $CAP_CGROUP, memory.max $(cat "$CAP_CGROUP/memory.max")"
    wrapper_selftest && return 0
    cat "$CAP_CGROUP/memory.events" || true
  fi
  CAP_MODE=prlimit
  echo "memory cap: prlimit --as=13000000000"
  wrapper_selftest
}

# heavy <name> <command...>: like measured, inside the memory cap, with a PHASE line and an outcome.
heavy() {
  local name="$1"; shift
  echo "PHASE $name start $(date -u +%FT%TZ)"
  local status=0
  capped /usr/bin/time -v -o "$OUT_DIR/$name.time" "$@" 2>&1 | tee "$OUT_DIR/$name.log" || status=$?
  echo "PHASE $name end $(date -u +%FT%TZ) status $status"
  grep -E "Elapsed \(wall clock\)|Maximum resident set size|Exit status|terminated by signal" "$OUT_DIR/$name.time" 2>/dev/null || true
  figure "$name.wall" "$(sed -n 's/.*Elapsed (wall clock) time (h:mm:ss or m:ss): //p' "$OUT_DIR/$name.time" 2>/dev/null)"
  figure "$name.peak_rss_kb" "$(sed -n 's/.*Maximum resident set size (kbytes): //p' "$OUT_DIR/$name.time" 2>/dev/null)"
  if [ "$status" -eq 0 ]; then
    figure "$name.outcome" ok
  elif [ "$status" -eq 137 ] || grep -q "terminated by signal 9" "$OUT_DIR/$name.time" 2>/dev/null ||
      grep -q "memory allocation of .* failed" "$OUT_DIR/$name.log"; then
    figure "$name.outcome" killed_memory_cap
    sudo -n dmesg 2>/dev/null | grep -i -E "oom|killed process" | tail -3 || true
  else
    figure "$name.outcome" "failed_exit_$status"
  fi
  return "$status"
}

# Prints the largest process's RSS and the available memory every 20 seconds.
start_sampler() {
  while true; do
    echo "SAMPLE $(date -u +%FT%TZ) rss_kb=$(ps -eo rss= --sort=-rss | head -1 | tr -d ' ') mem_available_kb=$(awk '/MemAvailable/ {print $2}' /proc/meminfo)"
    sleep 20
  done &
  SAMPLER=$!
}

# Step 5: upstream's end-to-end recursive route on its committed test registry (the only full
# registry upstream commits; production has a definition only, and generating it is not attempted).
# leaf_prover proves the leaf bootloader running our tiny Cairo 1 executable and wraps that proof in
# the leaf verifier circuit; stwo_run_and_prove_recursive_tree folds the leaf to a root.
recursive() {
  start_sampler
  trap 'kill "$SAMPLER" 2>/dev/null || true' EXIT
  if ! set_memory_cap; then
    echo "wrapper self-test failed under both caps; stopping before the leaf, which would tell us nothing"
    return 1
  fi
  clone_upstream
  install_scarb
  compile_program
  cd "$UPSTREAM"
  cargo --version
  # The bin target names of the packages this step invokes, so a wrong name shows in one run.
  cargo metadata --no-deps --format-version 1 | python3 -c "import json,sys
for p in json.load(sys.stdin)['packages']:
    if p['name'] in ('leaf-prover', 'stwo-run-and-prove-recursive-tree'):
        print(p['name'], [t['name'] for t in p['targets'] if 'bin' in t['kind']])"
  # leaf-prover has no [[bin]] table, so its binary takes the package name (crates/leaf_prover/Cargo.toml).
  measured recursive_build cargo build --release -p leaf-prover --bin leaf-prover \
    -p stwo-run-and-prove-recursive-tree --bin stwo_run_and_prove_recursive_tree
  BIN="$UPSTREAM/target/release"
  local registry="$UPSTREAM/crates/stwo_run_and_prove_recursive_tree/test_data/canonical_small_for_tests_circuit_registry.json"
  python3 -c "import json,sys; d=json.load(open(sys.argv[1])); print(json.dumps({k: d[k] for k in ('cairo_prover_params', 'circuit_proof_configs')}, indent=1))" "$registry"
  cd "$OUT_DIR"

  # The leaf input format of upstream's own test (src/test_support.rs), with our task, then
  # upstream's simple_output task as a fallback.
  local task leaf=""
  for task in cairo1_tiny simple_output; do
    if [ "$task" = cairo1_tiny ]; then
      local spec="{\"type\": \"Cairo1Executable\", \"path\": \"$PROGRAM\", \"program_hash_function\": \"blake\"}"
    else
      local spec="{\"type\": \"RunProgramTask\", \"path\": \"$UPSTREAM/crates/stwo_run_and_prove_recursive_tree/test_data/simple_output_compiled.json\", \"program_input\": {\"output\": [11, 13, 17]}, \"program_hash_function\": \"blake\"}"
    fi
    printf '{"tasks": [%s], "fact_topologies_path": null, "single_page": true, "output_preimage_dump_path": "%s", "output_hash_func": "blake"}\n' \
      "$spec" "$OUT_DIR/leaf_$task.preimage.json" > "$OUT_DIR/leaf_$task.input.json"
    if heavy "leaf_$task" "$BIN/leaf-prover" --program "$UPSTREAM/compiled_cairo_programs/leaf_simple_bootloader_compiled.json" \
        --program_input "$OUT_DIR/leaf_$task.input.json" --circuit_registry_json "$registry" --output_path "$OUT_DIR/leaf_$task.json"; then
      figure "leaf_$task.bytes" "$(stat -c %s "$OUT_DIR/leaf_$task.json")"
      leaf="$task"
      break
    fi
  done
  if [ -z "$leaf" ]; then
    echo "no leaf proved; no fold to run"
    return 1
  fi

  # The tree's leaf file: the leaf_prover output with the output preimage added (LeafInput, src/leaf_io.rs).
  python3 -c "import json,sys; d=json.load(open(sys.argv[1])); d['output']={'hash_type': 'blake2s', 'preimage': json.load(open(sys.argv[2]))}; json.dump(d, open(sys.argv[3], 'w'))" \
    "$OUT_DIR/leaf_$leaf.json" "$OUT_DIR/leaf_$leaf.preimage.json" "$OUT_DIR/leaf_$leaf.tree.json"
  printf '{"leaves": ["%s"]}\n' "$OUT_DIR/leaf_$leaf.tree.json" > "$OUT_DIR/leaves.json"

  # Default format first (the Cairo verifier's felt stream), then the circuit format (binary bytes).
  local format status=0
  for format in cairo_verifier circuit; do
    if heavy "root_$format" "$BIN/stwo_run_and_prove_recursive_tree" --program_input "$OUT_DIR/leaves.json" \
        --proof_path "$OUT_DIR/root_$format.proof" --program_output "$OUT_DIR/root_$format.output.json" \
        --packed_node_tree_path "$OUT_DIR/root_$format.packed.json" --circuit_registry_json "$registry" --proof_format "$format"; then
      figure "root_$format.bytes" "$(stat -c %s "$OUT_DIR/root_$format.proof")"
    else
      status=1
    fi
  done
  test -f "$OUT_DIR/root_cairo_verifier.proof" &&
    figure root_cairo_verifier.felts "$(python3 -c "import json,sys; print(len(json.load(open(sys.argv[1]))))" "$OUT_DIR/root_cairo_verifier.proof")"
  return "$status"
}

case "${1:-}" in
  baseline) baseline ;;
  keccak) keccak ;;
  preprocessed) preprocessed ;;
  recursive) recursive ;;
  # Brief 1.1 (spikes/m1-vm): step=vm-<name> runs vm_<name> (steps.sh).
  vm-*) source "$SPIKE/../m1-vm/steps.sh"; "$(echo "$1" | tr - _)" ;;
  *) echo "unknown step '${1:-}' (known: baseline, keccak, preprocessed, recursive, vm-compile, vm-frames, vm-measure-core, vm-route-a)"; exit 2 ;;
esac

echo "== figures"
cat "$OUT_DIR/figures.txt"

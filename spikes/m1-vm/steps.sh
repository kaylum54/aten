# Brief 1.1 steps, sourced by spikes/m1-keccak/ci.sh for `step=vm-*` (it defines figure, measured,
# clone_upstream, keccak, UPSTREAM and OUT_DIR). Run with: m1-spike workflow, step=vm-compile,
# vm-frames, vm-measure-core or vm-route-a.

VM_DIR="$SPIKE/../m1-vm"
AGAVE_VERSION=v4.4.2
# Not milestone 0's v1.56 (D12): its rustc 1.89 cannot build ruint 1.19 from upstream's lockfile
# (run 47759054520). Built for --arch v3 only.
SBF_TOOLS=v1.57
TOOLS_DIR="$HOME/.cache/solana/$SBF_TOOLS/platform-tools"

install_agave() {
  sh -c "$(curl -sSfL "https://release.anza.xyz/$AGAVE_VERSION/install")"
  export PATH="$HOME/.local/share/solana/install/active_release/bin:$PATH"
  solana --version
  cargo-build-sbf --version
}

# A fresh clone inside the spike, where program/Cargo.toml's [patch] points, with the spike's
# patches. Local UPSTREAM, so keccak's clone_upstream still gets its own.
vm_upstream() {
  local UPSTREAM="$VM_DIR/upstream"
  clone_upstream
  # Each patch says why in its first lines; none changes what the verifier checks.
  local patch
  for patch in "$VM_DIR"/patches/*.patch; do git -C "$UPSTREAM" apply --verbose "$patch"; done
  # The repository's visibility patch, as it is (docs/UPSTREAM-PATCHES.md): measured.rs calls
  # StarkProof::extract_composition_oods_eval. Its Cargo.toml part is for crates/stwo standing alone.
  git -C "$UPSTREAM" apply --verbose --directory=crates/stwo --exclude=crates/stwo/Cargo.toml \
    "$VM_DIR/../../patches/stwo-visibility.patch"
  # Upstream's lockfile pins the third-party crates to the versions upstream builds with.
  test -f "$VM_DIR/program/Cargo.lock" || cp "$UPSTREAM/Cargo.lock" "$VM_DIR/program/Cargo.lock"
}

# vm_build <name> <cairo-air opt-level> [extra SBF rustflags]: a fresh build in program/target-<name>,
# log in $OUT_DIR/vm_build_<name>.log. --keep-going reports every crate that fails.
vm_build() {
  local name="$1" opt="$2" flags="${3:-}" dir="$VM_DIR/program" value status=0
  case "$opt" in [0-9]) value="$opt" ;; *) value="'$opt'" ;; esac
  # The spike's host RUSTFLAGS (target-cpu=native) must not reach the SBF build. cargo-build-sbf
  # adds its own flags to CARGO_TARGET_<triple>_RUSTFLAGS.
  measured "vm_build_$name" env -u RUSTFLAGS CARGO_TARGET_DIR="$dir/target-$name" \
    CARGO_TARGET_SBPFV3_SOLANA_SOLANA_RUSTFLAGS="$flags" \
    cargo-build-sbf --arch v3 --tools-version "$SBF_TOOLS" --manifest-path "$dir/Cargo.toml" \
    --sbf-out-dir "$dir/target-$name/deploy" -- --keep-going \
    --config "profile.release.package.cairo-air.opt-level=$value" || status=$?
  grep -m3 "LLVM ERROR" "$OUT_DIR/vm_build_$name.log" || true
  grep -E "could not compile" "$OUT_DIR/vm_build_$name.log" | sort -u || true
  if [ "$status" -ne 0 ]; then figure "vm_build_$name.outcome" "failed_exit_$status"; return "$status"; fi
  figure "vm_build_$name.program_bytes" "$(stat -c %s "$dir/target-$name/deploy/m1_vm_program.so")"
}

# vm_frames_report <name>: every function the build flagged over the 4,096-byte frame that is in the
# linked program, largest overflow first, then scripts/check-stack-frames.sh (D12) on the build.
# Returns the gate's status (2 = the gate could not read the program).
vm_frames_report() {
  local name="$1" dir="$VM_DIR/program/target-$1" log="$OUT_DIR/vm_build_$1.log" status=0
  local so="$dir/deploy/m1_vm_program.so" unstripped="$dir/sbpfv3-solana-solana/release/m1_vm_program.so"
  local nm filt
  nm="$(find "$TOOLS_DIR" -name llvm-nm -type f | head -1)"
  filt="$(find "$TOOLS_DIR" -name llvm-cxxfilt -type f | head -1)"
  ls -l "$so" "$unstripped"
  # v1.57's wording: "Function <sym> overflows the maximum allowed frame space by accessing an
  # offset <N> bytes greater than the maximum of 4096"; one line per access, so keep each max.
  grep -oE "Function [^ ]+ overflows the maximum allowed frame space by accessing an offset [0-9]+" "$log" \
    | awk '{ if ($NF > m[$2]) m[$2] = $NF } END { for (s in m) print s, m[s] }' | LC_ALL=C sort > "$OUT_DIR/vm_frames_$name.flagged" || true
  [ -x "$nm" ] || { echo "ERROR: no llvm-nm under $TOOLS_DIR"; return 2; }
  "$nm" "$unstripped" | awk '{print $NF}' | LC_ALL=C sort -u > "$OUT_DIR/vm_frames_$name.syms"
  figure "vm_frames_$name.symbols" "$(wc -l < "$OUT_DIR/vm_frames_$name.syms")"
  # Run 47763347764's listing was empty and read as "none present"; no listing without the table.
  grep -qx entrypoint "$OUT_DIR/vm_frames_$name.syms" || { echo "ERROR: no entrypoint in $unstripped's symbols"; return 2; }
  figure "vm_frames_$name.flagged" "$(wc -l < "$OUT_DIR/vm_frames_$name.flagged")"
  echo "== $name: flagged functions in the linked program (bytes over 4096, name)"
  local sym bytes i=0
  while read -r sym bytes; do
    i=$((i + 1))
    figure "vm_frames_$name.present.$i" "over_by=$bytes $("$filt" "$sym" 2>/dev/null || echo "$sym")"
  done < <(LC_ALL=C join "$OUT_DIR/vm_frames_$name.flagged" "$OUT_DIR/vm_frames_$name.syms" | sort -k2,2nr)
  figure "vm_frames_$name.present" "$i"
  echo "== $name: check-stack-frames.sh"
  SBF_TOOLS="$TOOLS_DIR" bash "$VM_DIR/../../scripts/check-stack-frames.sh" "$so" "$log" "$unstripped" \
    > "$OUT_DIR/vm_frames_$name.gate" 2>&1 || status=$?
  cat "$OUT_DIR/vm_frames_$name.gate"
  figure "vm_frames_$name.gate" "exit_$status"
  return "$status"
}

# Step 1: does upstream's Cairo verifier compile for SBF (v3), what does the build say, and does it
# pass the stack-frame gate. Sets VM_BUILD and VM_CONFIG for vm_measure_core.
vm_compile() {
  install_agave
  vm_upstream
  # At the default opt-level 3, LLVM's SBF backend stops on cairo-air with "Branch target out of insn
  # range" (run 47761359386): a function's jump is longer than an SBF branch reaches. Less inlining
  # in cairo-air alone makes functions shorter without changing what they compute. Try opt-levels
  # in order and keep the first that builds.
  local opt status=0 log
  for opt in s z 1; do
    status=0
    vm_build "opt_$opt" "$opt" || status=$?
    if [ "$status" -eq 0 ]; then break; fi
  done
  log="$OUT_DIR/vm_build_opt_$opt.log"
  if [ "$status" -ne 0 ]; then
    echo "== distinct error lines"
    grep -E "^error(\[E[0-9]+\])?:" "$log" | sort | uniq -c | sort -rn | head -60 || true
    # Run 47760481471 failed in cairo-air with no `error:` line: print what else can end rustc.
    grep -nE "LLVM ERROR|panicked|overflowed|SIGSEGV|SIGABRT|SIGKILL|memory allocation|Caused by|^error" "$log" | cut -c1-300 | head -40 || true
    grep -oE "\((exit status|signal): [^)]*\)" "$log" | sort | uniq -c || true
    grep -m1 -B40 "could not compile" "$log" | cut -c1-300 || true
    return "$status"
  fi
  VM_BUILD="opt_$opt"
  VM_CONFIG="cairo-air opt-level $opt"
  figure vm_build.cairo_air_opt_level "$opt"
  echo "SBF rustc: $("$TOOLS_DIR/rust/bin/rustc" --version 2>&1)"

  local so="$VM_DIR/program/target-$VM_BUILD/deploy/m1_vm_program.so" objdump
  objdump="$(find "$TOOLS_DIR" -name llvm-objdump -type f | head -1)"
  figure vm_program.bytes "$(stat -c %s "$so")"
  sha256sum "$so"
  figure vm_program.writable_data_sections "$(readelf -S -W "$so" | grep -cE '\] \.(data|bss)' || true)"
  "$objdump" -d --no-show-raw-insn "$so" > "$OUT_DIR/vm_program.dis"
  figure vm_program.unresolved_syscalls "$(grep -cE 'call (-1|-0x1)$' "$OUT_DIR/vm_program.dis" || true)"
  vm_frames_report "$VM_BUILD"
}

# Which builds pass the stack-frame gate: the same program at each cheap setting, each from a fresh
# target dir so every crate is recompiled and its frame warnings are in that build's log. The step
# fails only if a build fails or the gate cannot read a program; a gate failure is a result.
vm_frames() {
  install_agave
  vm_upstream
  local config name opt flags gate failed=0
  # name|cairo-air opt-level|SBF rustflags: `s` is the measured build; `z` inlines less still;
  # `s_noinline` turns LLVM's inliner down in every crate (shortcut: llvm-args reach all crates,
  # not cairo-air alone; per-crate needs a source patch).
  for config in "s|s|" "z|z|" "s_noinline|s|-C llvm-args=-inline-threshold=0"; do
    IFS='|' read -r name opt flags <<< "$config"
    vm_build "$name" "$opt" "$flags" || { failed=1; continue; }
    gate=0
    vm_frames_report "$name" || gate=$?
    if [ "$gate" -gt 1 ]; then failed=1; fi
  done
  return "$failed"
}

# The harness (host, stable) with LiteSVM's runtime allowing heaps over 256 KiB.
vm_harness_build() {
  # litesvm 0.18.2 needs rustc 1.97.1 or newer; stwo's default (std) features build on stable.
  rustup toolchain install stable --profile minimal
  cd "$VM_DIR/harness"
  test -f Cargo.lock || cp "$VM_DIR/upstream/Cargo.lock" Cargo.lock
  # The runtime pool hands out 256 KiB heaps at most (run 48012792034); see the patch's header.
  rm -rf solana-program-runtime-4.3.2
  curl -sSfL https://static.crates.io/crates/solana-program-runtime/solana-program-runtime-4.3.2.crate | tar xz
  patch -p1 -d solana-program-runtime-4.3.2 < "$VM_DIR/patches/harness/solana-program-runtime-heap.patch"
  cargo +stable --version
  # Without the spike's target-cpu=native: on an avx512f runner stwo then enables a nightly-only
  # feature, which stable refuses (run 48010189971).
  measured vm_harness_build env -u RUSTFLAGS cargo +stable build --release
}

# Brief 1.1b step 1 (D5): verification without the constraint evaluation, in LiteSVM with the limits
# raised, on the Keccak proofs this same run writes; the host supplies each proof's Layout. The harness
# (harness/src/main.rs) first checks valid proofs pass and tampered ones are rejected,
# natively and in the VM, and only then prints compute units per part. vm_compile runs first and
# stops the run if the build fails or does not pass the stack-frame gate (D12): a build that
# overruns its frames can give any verdict.
vm_measure_core() {
  vm_compile
  keccak
  vm_harness_build
  local harness="$VM_DIR/harness" status=0
  measured vm_measure_core "$harness/target/release/m1-vm-harness" "$VM_DIR/program/target-$VM_BUILD/deploy/m1_vm_program.so" \
    "$VM_CONFIG" "cairo0_array_sum=$OUT_DIR/cairo0_array_sum.keccak.bincode" \
    "cairo1_tiny_bootloader=$OUT_DIR/cairo1_tiny_bootloader.keccak.bincode" || status=$?
  grep "^FIGURE" "$OUT_DIR/vm_measure_core.log" >> "$OUT_DIR/figures.txt" || true
  return "$status"
}

# Brief 1.1b step 2 (route A). First on the host: each component's constraints lowered to a
# straight-line program (gen/src/main.rs, from upstream's ExprEvaluator) and the interpreter
# (program/src/interp.rs) checked equal to upstream's PointEvaluator, per component, on both Keccak
# proofs' real points and on 100 random inputs; any mismatch stops the step before the VM. Then in
# the VM: the program (built and gated as for vm-measure-core) also computes the constraint value
# from the generator's programs (account 2), which must equal the proof's composition value; the
# harness also checks a copy of the programs with one op changed is rejected.
vm_route_a() {
  vm_compile
  keccak
  local gen="$VM_DIR/gen" status=0
  cd "$gen"
  test -f Cargo.lock || cp "$VM_DIR/upstream/Cargo.lock" Cargo.lock
  # rust-toolchain.toml: upstream's nightly, which keccak's driver build has installed.
  cargo --version
  measured vm_route_a_gen_build cargo build --release
  measured vm_route_a_host "$gen/target/release/m1-route-a" "$OUT_DIR" \
    "cairo0_array_sum=$OUT_DIR/cairo0_array_sum.keccak.bincode" \
    "cairo1_tiny_bootloader=$OUT_DIR/cairo1_tiny_bootloader.keccak.bincode" || status=$?
  grep "^FIGURE" "$OUT_DIR/vm_route_a_host.log" >> "$OUT_DIR/figures.txt" || true
  grep "^MISMATCH" "$OUT_DIR/vm_route_a_host.log" | head -20 || true
  if [ "$status" -ne 0 ]; then return "$status"; fi

  vm_harness_build
  local label args=()
  for label in cairo0_array_sum cairo1_tiny_bootloader; do
    args+=("$label=$OUT_DIR/$label.keccak.bincode,$OUT_DIR/$label.route_a.bincode")
  done
  measured vm_route_a_vm "$VM_DIR/harness/target/release/m1-vm-harness" \
    "$VM_DIR/program/target-$VM_BUILD/deploy/m1_vm_program.so" "$VM_CONFIG" "${args[@]}" || status=$?
  grep "^FIGURE" "$OUT_DIR/vm_route_a_vm.log" >> "$OUT_DIR/figures.txt" || true
  return "$status"
}

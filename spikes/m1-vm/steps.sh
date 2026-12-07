# Brief 1.1 steps, sourced by spikes/m1-keccak/ci.sh for `step=vm-*` (it defines figure, measured,
# clone_upstream, keccak, UPSTREAM and OUT_DIR). Run with: m1-spike workflow, step=vm-compile or vm-measure.

VM_DIR="$SPIKE/../m1-vm"
AGAVE_VERSION=v4.4.2
# Not milestone 0's v1.56 (D12): its rustc 1.89 cannot build ruint 1.19 from upstream's lockfile
# (run 47759054520). Built for --arch v3 only.
SBF_TOOLS=v1.57

install_agave() {
  sh -c "$(curl -sSfL "https://release.anza.xyz/$AGAVE_VERSION/install")"
  export PATH="$HOME/.local/share/solana/install/active_release/bin:$PATH"
  solana --version
  cargo-build-sbf --version
}

# Step 1: does upstream's Cairo verifier compile for SBF (v3), and what does the build say.
vm_compile() {
  install_agave
  # A fresh clone inside the spike, where program/Cargo.toml's [patch] points (local, so a later
  # step's clone_upstream still gets its own).
  local UPSTREAM="$VM_DIR/upstream"
  clone_upstream
  # Each patch says why in its first lines; none changes what the verifier checks.
  local patch
  for patch in "$VM_DIR"/patches/*.patch; do git -C "$UPSTREAM" apply --verbose "$patch"; done
  # The repository's visibility patch, as it is (docs/UPSTREAM-PATCHES.md): measured.rs calls
  # StarkProof::extract_composition_oods_eval. Its Cargo.toml part is for crates/stwo standing alone.
  git -C "$UPSTREAM" apply --verbose --directory=crates/stwo --exclude=crates/stwo/Cargo.toml \
    "$VM_DIR/../../patches/stwo-visibility.patch"
  local dir="$VM_DIR/program" status=0
  cd "$dir"
  # Upstream's lockfile pins the third-party crates to the versions upstream builds with.
  test -f Cargo.lock || cp "$UPSTREAM/Cargo.lock" Cargo.lock
  # At the default opt-level 3, LLVM's SBF backend stops on cairo-air with "Branch target out of insn
  # range" (run 47761359386): a function's jump is longer than an SBF branch reaches. Less inlining
  # in cairo-air alone makes functions shorter without changing what they compute. Try opt-levels
  # in order and keep the first that builds; --keep-going reports every crate that fails.
  local opt value
  for opt in s z 1; do
    case "$opt" in [0-9]) value="$opt" ;; *) value="'$opt'" ;; esac
    status=0
    # The spike's host RUSTFLAGS (target-cpu=native) must not reach the SBF build.
    measured "vm_build_opt_$opt" env -u RUSTFLAGS cargo-build-sbf --arch v3 --tools-version "$SBF_TOOLS" --manifest-path "$dir/Cargo.toml" \
      --sbf-out-dir "$dir/target/deploy" -- --keep-going --config "profile.release.package.cairo-air.opt-level=$value" || status=$?
    cp "$OUT_DIR/vm_build_opt_$opt.log" "$OUT_DIR/vm_build.log"
    grep -m3 "LLVM ERROR" "$OUT_DIR/vm_build.log" || true
    if [ "$status" -eq 0 ]; then
      figure vm_build.cairo_air_opt_level "$opt"
      figure "vm_build_opt_$opt.program_bytes" "$(stat -c %s "$dir/target/deploy/m1_vm_program.so")"
      VM_CONFIG="cairo-air opt-level $opt"
      break
    fi
    figure "vm_build_opt_$opt.outcome" "failed_exit_$status"
  done

  echo "== crates that failed"
  grep -E "could not compile" "$OUT_DIR/vm_build.log" | sort -u || echo "none"
  echo "== distinct error lines"
  grep -E "^error(\[E[0-9]+\])?:" "$OUT_DIR/vm_build.log" | sort | uniq -c | sort -rn | head -60 || true
  figure vm_build.failed_crates "$(grep -cE "could not compile" "$OUT_DIR/vm_build.log" || true)"
  # Run 47760481471 failed in cairo-air with no `error:` line, so print what else can end rustc:
  # LLVM fatal errors, panics, stack overflows, signals, and the exit reason at the end of
  # cargo's (very long) "process didn't exit successfully" line.
  echo "== other failure lines"
  grep -nE "LLVM ERROR|panicked|overflowed|SIGSEGV|SIGABRT|SIGKILL|memory allocation|Caused by|^error" "$OUT_DIR/vm_build.log" | cut -c1-300 | head -40 || true
  echo "== rustc exit reasons"
  grep -oE "\((exit status|signal): [^)]*\)" "$OUT_DIR/vm_build.log" | sort | uniq -c || true
  echo "== the 40 lines before the first failure"
  grep -m1 -B40 "could not compile" "$OUT_DIR/vm_build.log" | cut -c1-300 || true

  echo "SBF rustc: $("$HOME/.cache/solana/$SBF_TOOLS/platform-tools/rust/bin/rustc" --version 2>&1)"
  local so="$dir/target/deploy/m1_vm_program.so"
  if [ ! -f "$so" ]; then
    figure vm_build.program none
    return 1
  fi
  local tools objdump nm filt unstripped
  tools="$HOME/.cache/solana/$SBF_TOOLS/platform-tools"
  objdump="$(find "$tools" -name llvm-objdump -type f | head -1)"
  nm="$(find "$tools" -name llvm-nm -type f | head -1)"
  filt="$(find "$tools" -name llvm-cxxfilt -type f | head -1)"
  echo "llvm-objdump: $objdump; llvm-nm: $nm; llvm-cxxfilt: $filt"
  echo "== every m1_vm_program.so under target"
  find "$dir/target" -name m1_vm_program.so -exec ls -l {} \;
  unstripped="$(find "$dir/target" -name m1_vm_program.so -not -path "*/deploy/*" | head -1)"
  echo "unstripped build: $unstripped"
  figure vm_program.bytes "$(stat -c %s "$so")"
  sha256sum "$so"
  readelf -S -W "$so"
  figure vm_program.writable_data_sections "$(readelf -S -W "$so" | grep -cE '\] \.(data|bss)' || true)"
  "$objdump" -d --no-show-raw-insn "$so" > "$OUT_DIR/vm_program.dis"
  figure vm_program.unresolved_syscalls "$(grep -cE 'call (-1|-0x1)$' "$OUT_DIR/vm_program.dis" || true)"
  figure vm_program.syscall_calls "$(grep -cE 'syscall|call 0x[0-9a-f]{8}$' "$OUT_DIR/vm_program.dis" || true)"

  # Every function the build warns has a frame over 4,096 bytes, and whether it is linked.
  echo "== stack frames over 4096 bytes (present = in the unstripped program's symbol table)"
  # Run 47763347764's listing was empty (a missing tool or file hidden by `|| true`), so an empty
  # one now stops the step: "absent" means nothing unless the symbol table was read.
  if [ ! -x "$nm" ] || [ ! -f "$unstripped" ]; then
    echo "ERROR: no llvm-nm under $tools or no unstripped program; tools there:"
    find "$tools" -name "llvm-*" -type f | sort
    return 1
  fi
  "$nm" "$unstripped" > "$OUT_DIR/vm_program.nm"
  figure vm_program.nm_symbols "$(wc -l < "$OUT_DIR/vm_program.nm")"
  if [ ! -s "$OUT_DIR/vm_program.nm" ]; then
    echo "ERROR: llvm-nm printed no symbols for $unstripped; its symbol sections:"
    readelf -S -W "$unstripped" | grep -E "symtab|dynsym|strtab" || echo "none"
    return 1
  fi
  local sym bytes name over=0 present=0
  while read -r sym bytes; do
    over=$((over + 1))
    name="$("$filt" "$sym" 2>/dev/null || echo "$sym")"
    if grep -qF "$sym" "$OUT_DIR/vm_program.nm"; then
      present=$((present + 1))
      figure "vm_program.stack_present.$present" "over_by=$bytes $name"
    else
      echo "STACK absent $bytes $name"
    fi
  # v1.57 words it "Function <sym> overflows the maximum allowed frame space by accessing an offset
  # <N> bytes greater than the maximum of 4096"; older tools "Function <sym> Stack offset of <N>".
  done < <(grep -oE "Function [^ ]+ (Stack offset of|overflows the maximum allowed frame space by accessing an offset) [0-9]+"     "$OUT_DIR/vm_build.log" | awk '{print $2, $NF}' | sort -u)
  grep -iE "stack offset|exceeded max offset" "$OUT_DIR/vm_build.log" | head -5 || true
  figure vm_program.stack_over_4096 "$over"
  figure vm_program.stack_over_4096_present "$present"
  return "$status"
}

# Step 2: the program in LiteSVM with the limits raised, on the Keccak proofs this same run writes.
# The harness (harness/src/main.rs) first checks valid proofs pass and a tampered one is rejected,
# natively and in the VM, and only then prints compute units per part. The SBF build runs first so a
# build or symbol-listing failure stops the run before the proving.
vm_measure() {
  vm_compile
  keccak
  # litesvm 0.18.2 needs rustc 1.97.1 or newer; stwo's default (std) features build on stable.
  rustup toolchain install stable --profile minimal
  local harness="$VM_DIR/harness" status=0
  cd "$harness"
  test -f Cargo.lock || cp "$VM_DIR/upstream/Cargo.lock" Cargo.lock
  cargo +stable --version
  measured vm_harness_build cargo +stable build --release
  measured vm_measure "$harness/target/release/m1-vm-harness" "$VM_DIR/program/target/deploy/m1_vm_program.so" \
    "$VM_CONFIG" "cairo0_array_sum=$OUT_DIR/cairo0_array_sum.keccak.bincode" \
    "cairo1_tiny_bootloader=$OUT_DIR/cairo1_tiny_bootloader.keccak.bincode" || status=$?
  grep "^FIGURE" "$OUT_DIR/vm_measure.log" >> "$OUT_DIR/figures.txt" || true
  return "$status"
}

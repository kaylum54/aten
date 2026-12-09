#!/usr/bin/env bash
# Step 1.4a, crates/aten-constraints (D7): the crate's own tests; every pinned program rebuilt from
# the pinned upstream by tools/gen-constraints and compared byte for byte with the committed files;
# the equality gate against upstream's PointEvaluator on both Cairo fixtures; a bite for each of
# the two; and the stack-frame gate on an SBF program built with the crate. Any failure fails the
# job, after every stage has run. Needs cargo-build-sbf on the path.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CRATE="$ROOT/crates/aten-constraints"
GEN="$ROOT/tools/gen-constraints"
export UPSTREAM_REV=303c0167b2cfaab57d1e4eb9e22bb76b605a6e28
export OUT_DIR="${RUNNER_TEMP:-/tmp}/constraints-out"
mkdir -p "$OUT_DIR"
failed=0
fail() { echo "FAILED: $*"; failed=1; }

echo "=== 0. Cairo fixtures"
FIX="$ROOT/tests/fixtures/cairo"
if [ -f "$FIX/cairo0_array_sum.keccak.bincode" ] && [ -f "$FIX/cairo1_tiny_bootloader.keccak.bincode" ]; then
  PROOFS="$FIX"
else
  # shortcut: proved here with the spike's driver until step 1.2's fixtures reach main; then the
  # branch above is taken.
  PROOFS="$OUT_DIR"
  bash "$ROOT/spikes/m1-keccak/ci.sh" keccak || fail "fixture generation"
fi
fixtures=("cairo0_array_sum=$PROOFS/cairo0_array_sum.keccak.bincode" "cairo1_tiny_bootloader=$PROOFS/cairo1_tiny_bootloader.keccak.bincode")
sha256sum "$PROOFS"/cairo0_array_sum.keccak.bincode "$PROOFS"/cairo1_tiny_bootloader.keccak.bincode

echo "=== 1. aten-constraints host tests"
(cd "$CRATE" && cargo test --release) || fail "aten-constraints tests"

echo "=== 2. The generator (upstream's nightly, rust-toolchain.toml)"
cd "$GEN"
if [ ! -f Cargo.lock ]; then
  # The first build takes upstream's lockfile; CI uploads the resulting one to be committed.
  up="$(mktemp -d)"
  git -C "$up" init -q && git -C "$up" fetch -q --depth 1 https://github.com/starkware-libs/proving "$UPSTREAM_REV" \
    && git -C "$up" checkout -q FETCH_HEAD && cp "$up/Cargo.lock" Cargo.lock
fi
build() { (cd "$GEN" && cargo build --release 2>&1 | tail -3); }
build || { echo "FAILED: generator build"; exit 1; }
cp Cargo.lock "$OUT_DIR/gen-constraints.Cargo.lock"
G="$GEN/target/release/gen-constraints"

echo "=== 3. Regenerate and compare with the committed programs"
rm -rf "$OUT_DIR/generated"
"$G" generate "$OUT_DIR/generated" "${fixtures[@]}" || fail "generation"
compare() {
  diff -r "$OUT_DIR/generated/programs" "$CRATE/programs" && diff "$OUT_DIR/generated/generated.rs" "$CRATE/src/generated.rs"
}
compare || fail "committed programs differ from the regenerated ones"

echo "=== 4. Equality gate (the committed programs, through the crate)"
"$G" test "${fixtures[@]}" | tee "$OUT_DIR/equality.log" || fail "equality gate"

echo "=== 5. Bites"
if [ "$failed" = 0 ]; then
  # Each bite must fail for its own reason (the exit code and the message naming the changed
  # program), and every change, restore and rebuild around it must succeed; anything else fails.
  die() { echo "FAILED: $*"; exit 1; }
  name=verify_instruction
  program="$CRATE/programs/$name.bin"
  restore() {
    git -C "$ROOT" checkout -- "$program" && git -C "$ROOT" diff --quiet -- "$program" \
      && cmp -s "$program" "$OUT_DIR/generated/programs/$name.bin" || die "restoring $program"
  }
  # 5a. One committed byte changed: the comparison and the crate's hash test must both fail.
  printf '\x01' | dd of="$program" bs=1 seek=20 conv=notrunc status=none || die "changing a byte"
  cmp -s "$program" "$OUT_DIR/generated/programs/$name.bin" && die "the byte change did not change $program"
  compare > "$OUT_DIR/bite-regenerate.log" 2>&1
  rc=$?
  echo "bite 5a, regeneration check (exit $rc):"; cat "$OUT_DIR/bite-regenerate.log"
  [ "$rc" = 1 ] && [ "$(wc -l < "$OUT_DIR/bite-regenerate.log")" = 1 ] \
    && grep -q "programs/$name.bin and .*programs/$name.bin differ$" "$OUT_DIR/bite-regenerate.log" \
    || fail "the regeneration check did not fail on the changed byte alone"
  (cd "$CRATE" && cargo test --release pinned_hashes > "$OUT_DIR/bite-hash.log" 2>&1)
  rc=$?
  echo "bite 5a, hash test (exit $rc):"; grep -E "panicked|failed: |^test result" "$OUT_DIR/bite-hash.log"
  [ "$rc" = 101 ] && grep -q "^test tests::pinned_hashes_match_the_programs \.\.\. FAILED$" "$OUT_DIR/bite-hash.log" \
    && grep -q "failed: $name$" "$OUT_DIR/bite-hash.log" \
    && grep -q "^test result: FAILED\. 0 passed; 1 failed" "$OUT_DIR/bite-hash.log" \
    || fail "the hash test did not fail on $name's hash"
  restore
  # 5b. One operation changed (an addition made a subtraction): the equality gate must fail on
  # that component only, then pass again once the program is restored.
  "$G" flip-op "$program" || die "flip-op"
  build || die "generator rebuild with the changed program"
  "$G" test "${fixtures[@]}" > "$OUT_DIR/bite-equality.log" 2>&1
  rc=$?
  echo "bite 5b, equality gate (exit $rc):"; grep -E "^MISMATCH|equality_gate" "$OUT_DIR/bite-equality.log" | head -5
  [ "$rc" = 1 ] && grep -q "^MISMATCH cairo0_array_sum real point $name: " "$OUT_DIR/bite-equality.log" \
    && ! grep "^MISMATCH" "$OUT_DIR/bite-equality.log" | grep -vq " $name[ :]" \
    && grep -q "^FIGURE constraints.equality_gate failed$" "$OUT_DIR/bite-equality.log" \
    || fail "the equality gate did not fail on $name's changed operation alone"
  restore
  build || die "generator rebuild after restoring"
  "$G" test "${fixtures[@]}" > "$OUT_DIR/bite-restored.log" 2>&1 || die "the equality gate after restoring"
  echo "bite 5b, restored: $(grep equality_gate "$OUT_DIR/bite-restored.log")"
else
  echo "skipped: an earlier stage failed"
fi

echo "=== 6. The interpreter in an SBF program, and the stack-frame gate (D12)"
SBF="$OUT_DIR/sbf"
cargo-build-sbf --arch v3 --tools-version v1.56 --manifest-path "$CRATE/sbf-check/Cargo.toml" --sbf-out-dir "$SBF" \
  || fail "SBF build"
ls -la "$SBF"/aten_constraints_sbf_check.so
bash "$ROOT/scripts/check-stack-frames.sh" "$SBF/aten_constraints_sbf_check.so" || fail "stack-frame gate"

exit "$failed"

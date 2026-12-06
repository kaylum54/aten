#!/usr/bin/env bash
# Mutation check for crates/aten-buffer: break one rule at a time and require the tests to fail.
# Each entry is "line|sed command for that line". A mutant that does not change the file,
# does not compile, or survives the tests fails this script.
set -uo pipefail
cd "$(dirname "$0")/../crates/aten-buffer"
export RUSTFLAGS="-C overflow-checks=on"
SRC=src/lib.rs
cp "$SRC" "$SRC.orig"
trap 'mv "$SRC.orig" "$SRC"' EXIT

NORET='s/return Err([A-Za-z]*);//'
MUTANTS=(
  "57|$NORET" "60|$NORET" "63|$NORET" "73|$NORET"
  "68|s/return Err(BadState)/State::Open/"
  "79|s/TOTAL_LEN_AT\] == signer\[\.\.\]/TOTAL_LEN_AT - 1] == signer[..31]/"
  "86|$NORET" "89|$NORET" "92|$NORET" "95|$NORET"
  "97|d" "98|d" "99|d" "100|d" "101|d"
  "110|$NORET" "113|$NORET" "116|$NORET" "121|$NORET"
  "119|s/checked_add(len).ok_or(OutOfBounds)?/wrapping_add(len)/"
  "120|s/end > total_len/end >= total_len/"
  "132|$NORET" "135|$NORET"
  "137|s/HEADER_LEN\.\./HEADER_LEN - 1../"
  "138|d" "139|d"
  "147|$NORET"
  "150|s/HEADER_LEN\.\./HEADER_LEN + 1../"
  "155|d"
  "157|$NORET"
)

cargo test --release >/dev/null 2>&1 || { echo "baseline tests fail"; exit 1; }
bad=0
for m in "${MUTANTS[@]}"; do
  line=${m%%|*}; cmd=${m#*|}
  cp "$SRC.orig" "$SRC"
  sed -i "${line}${cmd}" "$SRC"
  if cmp -s "$SRC" "$SRC.orig"; then echo "line $line: NOT APPLIED ($cmd)"; bad=1; continue; fi
  if ! cargo build --release >/dev/null 2>&1; then echo "line $line: DOES NOT COMPILE ($cmd)"; bad=1; continue; fi
  if cargo test --release >/dev/null 2>&1; then echo "line $line: SURVIVED ($cmd)"; bad=1
  else echo "line $line: killed"; fi
done
echo "${#MUTANTS[@]} mutants"
exit $bad

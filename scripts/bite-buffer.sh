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
  "57|$NORET" "60|$NORET" "63|$NORET" "74|$NORET" "77|$NORET" "80|$NORET"
  "68|s/return Err(BadState)/State::Open/"
  "59|c\    if data[TAG_AT] != TAG[0] || data[VERSION_AT - 1] != TAG[7] {"
  "86|s/TOTAL_LEN_AT\] == signer\[\.\.\]/TOTAL_LEN_AT - 1] == signer[..31]/"
  "86|c\    data[AUTHORITY_AT] == signer[0] && data[TOTAL_LEN_AT - 1] == signer[31]"
  "92|c\    if data.first().is_some_and(|&b| b != 0) || data.last().is_some_and(|&b| b != 0) {"
  "93|$NORET" "96|$NORET" "99|$NORET" "102|$NORET"
  "104|d" "105|d" "106|d" "107|d" "108|d"
  "117|$NORET" "120|$NORET" "123|$NORET" "128|$NORET"
  "126|s/checked_add(len).ok_or(OutOfBounds)?/wrapping_add(len)/"
  "127|s/end > total_len/end >= total_len/"
  "139|$NORET" "142|$NORET"
  "144|s/HEADER_LEN\.\./HEADER_LEN - 1../"
  "145|d" "146|d"
  "154|$NORET"
  "157|s/HEADER_LEN\.\./HEADER_LEN + 1../"
  "162|d"
  "164|$NORET"
  # all_zero (step 1.3): the first byte, a word, the last whole word, the head and the tail skipped
  "173|s/data.align_to/data[1..].align_to/"
  "174|s/head.iter().all(|&b| b == 0)/true/"
  "175|s/words.iter().fold/words.iter().skip(1).fold/"
  "175|s/words.iter().fold/words.iter().step_by(2).fold/"
  "175|s/words.iter().fold/words[..words.len().saturating_sub(1)].iter().fold/"
  "176|s/tail.iter().all(|&b| b == 0)/true/"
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

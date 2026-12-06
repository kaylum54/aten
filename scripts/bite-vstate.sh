#!/usr/bin/env bash
# Mutation check for crates/aten-vstate: break one rule at a time and require the tests to fail.
# Each entry is "line|sed command for that line". A mutant that does not change the file,
# does not compile, or survives the tests fails this script.
set -uo pipefail
cd "$(dirname "$0")/../crates/aten-vstate"
export RUSTFLAGS="-C overflow-checks=on"
SRC=src/lib.rs
cp "$SRC" "$SRC.orig"
trap 'mv "$SRC.orig" "$SRC"' EXIT

NORET='s/return Err([A-Za-z]*);//'
NORETI='s/return Err([A-Za-z]*\.into());//'
MUTANTS=(
  # header
  "78|$NORET" "81|$NORET" "84|$NORET" "87|$NORET" "91|$NORET" "94|$NORET" "98|$NORET" "101|$NORET"
  "80|s/<= HEADER_LEN/< HEADER_LEN/"
  "83|c\    if data[TAG_AT] != TAG[0] || data[VERSION_AT - 1] != TAG[7] {"
  "90|s/status != IN_PROGRESS && status != ACCEPTED/status == 0/"
  "96|s/data\[NEXT_STEP_AT + 1\]/0/"
  "96|s/\[data\[NEXT_STEP_AT\], /[0, /"
  "97|s/next >= n_steps/next > n_steps/"
  "100|s/next != n_steps/next < n_steps/"
  "100|s/next != n_steps/next > n_steps/"
  # field
  "108|s/at\.\.at + 32/at + 1..at + 33/"
  # begin
  "115|c\    if data.first().is_some_and(|&b| b != 0) || data.last().is_some_and(|&b| b != 0) {"
  "116|$NORET" "119|$NORET" "122|$NORET"
  "121|s/<= HEADER_LEN/< HEADER_LEN/"
  "124|d" "125|d" "126|d" "128|d" "129|d" "130|d" "131|d" "132|d"
  # step
  "157|$NORETI" "160|$NORETI" "163|$NORETI" "166|$NORETI" "169|$NORETI" "172|$NORETI"
  "159|s/index != next/index < next/"
  "159|s/index != next/index > next/"
  "162|c\    if data[BUFFER_AT] != binding.buffer[0] || data[PROOF_HASH_AT - 1] != binding.buffer[31] {"
  "165|c\    if data[PROOF_HASH_AT] != binding.proof_hash[0] || data[STATEMENT_AT - 1] != binding.proof_hash[31] {"
  "168|c\    if data[STATEMENT_AT] != binding.statement_id[0] || data[CONFIG_AT - 1] != binding.statement_id[31] {"
  "171|c\    if data[CONFIG_AT] != binding.config_id[0] || data[HEADER_LEN - 1] != binding.config_id[31] {"
  "174|s/)?;/);/"
  "174|s/HEADER_LEN\.\./HEADER_LEN - 1../"
  "176|s/index + 1/index + 2/"
  "177|d"
  "177|c\    data[NEXT_STEP_AT] = next as u8;"
  "178|s/next == n_steps/next + 1 == n_steps/"
  "179|d"
  # accepted
  "188|$NORET"
  "191|s/PROOF_HASH_AT/BUFFER_AT/"
  "192|s/STATEMENT_AT/PROOF_HASH_AT/"
  "193|s/CONFIG_AT/STATEMENT_AT/"
  # can_close
  "199|d"
  "201|$NORET"
  "200|c\    if data[CREATOR_AT] != signer[0] || data[BUFFER_AT - 1] != signer[31] {"
  "200|s/BUFFER_AT\] != signer\[\.\.\]/BUFFER_AT - 1] != signer[..31]/"
)

cargo test --release >/dev/null 2>&1 || { echo "baseline tests fail"; exit 1; }
bad=0
for m in "${MUTANTS[@]}"; do
  line=${m%%|*}; cmd=${m#*|}
  cp "$SRC.orig" "$SRC"
  sed -i "${line}${cmd}" "$SRC"
  if cmp -s "$SRC" "$SRC.orig"; then echo "line $line: NOT APPLIED ($cmd)"; bad=1; continue; fi
  if ! cargo build --release >/dev/null 2>&1; then echo "line $line: DOES NOT COMPILE ($cmd)"; bad=1; continue; fi
  # The rule tests are quick and kill most mutants; the 200,000-sequence model runs only if they pass.
  if cargo test --release --test rules >/dev/null 2>&1 && cargo test --release >/dev/null 2>&1; then
    echo "line $line: SURVIVED ($cmd)"; bad=1
  else echo "line $line: killed"; fi
done
echo "${#MUTANTS[@]} mutants"
exit $bad

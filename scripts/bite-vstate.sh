#!/usr/bin/env bash
# Mutation check for crates/aten-vstate: break one rule at a time and require the tests to fail.
# Each entry is "line|sed command for that line" (line may be a range). A mutant that does not
# change the file, does not compile, or survives the tests fails this script.
set -uo pipefail
cd "$(dirname "$0")/../crates/aten-vstate"
export RUSTFLAGS="-C overflow-checks=on"
SRC=src/lib.rs
cp "$SRC" "$SRC.orig"
trap 'mv "$SRC.orig" "$SRC"' EXIT

NORET='s/return Err([A-Za-z]*);//'
NORETI='s/return Err([A-Za-z]*\.into());//'
MUTANTS=(
  # Verdict: public fields (the compile_fail doctest must then fail), getters
  "55,57|s/^    /    pub /"
  "62|s/self.proof_hash/self.statement_id/"
  "65|s/self.statement_id/self.config_id/"
  "68|s/self.config_id/self.proof_hash/"
  # header
  "103|$NORET" "106|$NORET" "109|$NORET" "112|$NORET" "116|$NORET" "119|$NORET" "123|$NORET" "127|$NORET" "130|$NORET"
  "105|s/<= HEADER_LEN/< HEADER_LEN/"
  "108|c\    if data[TAG_AT] != TAG[0] || data[VERSION_AT - 1] != TAG[7] {"
  "115|s/status != IN_PROGRESS && status != ACCEPTED/status == 0/"
  "121|s/data\[N_STEPS_AT + 1\]/0/"
  "121|s/\[data\[N_STEPS_AT\], /[0, /"
  "122|s/stored != n_steps/stored < n_steps/"
  "122|s/stored != n_steps/stored > n_steps/"
  "125|s/data\[NEXT_STEP_AT + 1\]/0/"
  "125|s/\[data\[NEXT_STEP_AT\], /[0, /"
  "126|s/next >= n_steps/next > n_steps/"
  "129|s/next != n_steps/next < n_steps/"
  "129|s/next != n_steps/next > n_steps/"
  # field
  "137|s/at\.\.at + 32/at + 1..at + 33/"
  # begin
  "151|c\    if data.first().is_some_and(|&b| b != 0) || data.last().is_some_and(|&b| b != 0) {"
  "151|c\    if data.iter().enumerate().any(|(i, &b)| b != 0 && !(NEXT_STEP_AT..CREATOR_AT).contains(&i)) {"
  "152|$NORET" "155|$NORET" "158|$NORET" "161|$NORET"
  "157|s/<= HEADER_LEN/< HEADER_LEN/"
  "163|d" "164|d" "165|d" "167|d" "168|d" "169|d" "170|d" "171|d" "172|d"
  # step
  "198|$NORETI" "201|$NORETI" "204|$NORETI" "207|$NORETI" "210|$NORETI" "213|$NORETI"
  "200|s/index != next/index < next/"
  "200|s/index != next/index > next/"
  "203|c\    if data[BUFFER_AT] != binding.buffer[0] || data[PROOF_HASH_AT - 1] != binding.buffer[31] {"
  "206|c\    if data[PROOF_HASH_AT] != binding.proof_hash[0] || data[STATEMENT_AT - 1] != binding.proof_hash[31] {"
  "209|c\    if data[STATEMENT_AT] != binding.statement_id[0] || data[CONFIG_AT - 1] != binding.statement_id[31] {"
  "212|c\    if data[CONFIG_AT] != binding.config_id[0] || data[HEADER_LEN - 1] != binding.config_id[31] {"
  "215|s/)?;/);/"
  "215|s/HEADER_LEN\.\./HEADER_LEN - 1../"
  "217|s/index + 1/index + 2/"
  "218|d"
  "218|c\    data[NEXT_STEP_AT] = next as u8;"
  "219|s/next == n_steps/next + 1 == n_steps/"
  "220|d"
  # accepted
  "229|$NORET"
  "232|s/PROOF_HASH_AT/BUFFER_AT/"
  "233|s/STATEMENT_AT/PROOF_HASH_AT/"
  "234|s/CONFIG_AT/STATEMENT_AT/"
  # can_close
  "243|$NORET" "246|$NORET" "249|$NORET"
  "242|s/< HEADER_LEN/<= HEADER_LEN/"
  "245|c\    if data[TAG_AT] != TAG[0] || data[VERSION_AT - 1] != TAG[7] {"
  "248|c\    if data[CREATOR_AT] != signer[0] || data[BUFFER_AT - 1] != signer[31] {"
  "248|s/BUFFER_AT\] != signer\[\.\.\]/BUFFER_AT - 1] != signer[..31]/"
)

cargo test --release >/dev/null 2>&1 || { echo "baseline tests fail"; exit 1; }
bad=0
for m in "${MUTANTS[@]}"; do
  line=${m%%|*}; cmd=${m#*|}
  cp "$SRC.orig" "$SRC"
  sed -i "${line}${cmd}" "$SRC"
  if cmp -s "$SRC" "$SRC.orig"; then echo "line $line: NOT APPLIED ($cmd)"; bad=1; continue; fi
  if ! cargo build --release >/dev/null 2>&1; then echo "line $line: DOES NOT COMPILE ($cmd)"; bad=1; continue; fi
  # The rule tests are quick and kill most mutants; the model and the doctest run only if they pass.
  if cargo test --release --test rules >/dev/null 2>&1 && cargo test --release >/dev/null 2>&1; then
    echo "line $line: SURVIVED ($cmd)"; bad=1
  else echo "line $line: killed"; fi
done
echo "${#MUTANTS[@]} mutants"
exit $bad

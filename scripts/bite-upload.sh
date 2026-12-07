#!/usr/bin/env bash
# Mutation check for programs/aten: break one rule at a time and require upload_vm to fail.
# Each entry is "line|sed command for that line". A mutant that does not change the file,
# does not build, or survives the tests fails this script. Per mutant it rebuilds only aten.so
# and runs only tests/vm-tests/tests/upload_vm.rs (scripts/ci-program.sh runs everything).
set -uo pipefail
cd "$(dirname "$0")/.."
SRC=programs/aten/src/lib.rs
cp "$SRC" "$SRC.orig"
trap 'mv "$SRC.orig" "$SRC"' EXIT

build() { cargo-build-sbf --arch v3 --tools-version v1.56 --manifest-path programs/aten/Cargo.toml --sbf-out-dir target/deploy >/dev/null 2>&1; }
tests() { (cd tests/vm-tests && cargo test --release --test upload_vm >/dev/null 2>&1); }

NORET='s/return Err(custom([A-Z_]*));//'
MUTANTS=(
  "41|s/=> 100/=> 101/" "42|s/=> 101/=> 102/" "43|s/=> 102/=> 103/" "44|s/=> 103/=> 104/"
  "45|s/=> 104/=> 105/" "46|s/=> 105/=> 106/" "47|s/=> 106/=> 107/" "48|s/=> 107/=> 108/"
  "49|s/=> 108/=> 109/" "50|s/=> 109/=> 110/" "51|s/=> 110/=> 109/"
  "63|s/accounts.try_into()/accounts[..accounts.len().min(N)].try_into()/"
  "69|$NORET" "76|$NORET"
  "119|s/_ => Err(custom(ERR_BAD_INSTRUCTION_DATA))/_ => Ok(())/"
  "129|s/_ => return Err(custom(ERR_BAD_INSTRUCTION_DATA))/[b, ..] => *b/"
  "137|s/aten raw verdict/aten sealed verdict/"
  "149|s/_ => return Err(custom(ERR_BAD_INSTRUCTION_DATA))/_ => 16/"
  "151|d" "153|d" "154|d"
  "156|s/authority.key/buffer.key/"
  "163|s/_ => return Err(custom(ERR_BAD_INSTRUCTION_DATA))/_ => (0, data)/"
  "165|d" "166|d"
  "168|s/authority.key/buffer.key/"
  "174|$NORET"
  "176|d" "177|d"
  "180|s/aten_verifier::proof_hash/|_| [7u8; 32]/"
  "180|s/authority.key/buffer.key/"
  "186|$NORET"
  "188|d" "189|d"
  "191|$NORET"
  "194|d"
  "194|s/authority.key/recipient.key/"
  "195|d"
  "195|s/bytes.fill(0)/bytes[..8].fill(0)/"
  "199|s/\.checked_add(amount)/.checked_add(0).map(|l| l.wrapping_add(amount))/"
  "201|d" "202|d"
  "210|s/_ => return Err(custom(ERR_BAD_INSTRUCTION_DATA))/_ => 5/"
  "213|d"
  "219|$NORET"
  "226|s/aten sealed verdict/aten raw verdict/"
  "227|s/buffer.key.as_array()/verdict.config_id()/"
)

{ build && tests; } || { echo "baseline build or tests fail"; exit 1; }
bad=0
for m in "${MUTANTS[@]}"; do
  line=${m%%|*}; cmd=${m#*|}
  cp "$SRC.orig" "$SRC"
  sed -i "${line}${cmd}" "$SRC"
  if cmp -s "$SRC" "$SRC.orig"; then echo "line $line: NOT APPLIED ($cmd)"; bad=1; continue; fi
  start=$SECONDS
  if ! build; then echo "line $line: DOES NOT BUILD ($cmd)"; bad=1; continue; fi
  if tests; then echo "line $line: SURVIVED ($cmd)"; bad=1
  else echo "line $line: killed ($((SECONDS - start)) s)"; fi
done
# Leave a correct aten.so behind for whatever runs next.
cp "$SRC.orig" "$SRC" && build
echo "${#MUTANTS[@]} mutants"
exit $bad

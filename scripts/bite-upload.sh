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

build() { cargo-build-sbf --manifest-path programs/aten/Cargo.toml --sbf-out-dir target/deploy >/dev/null 2>&1; }
tests() { (cd tests/vm-tests && cargo test --release --test upload_vm >/dev/null 2>&1); }

NORET='s/return Err(custom([A-Z_]*));//'
MUTANTS=(
  "63|s/accounts.try_into()/accounts[..accounts.len().min(N)].try_into()/"
  "69|$NORET" "76|$NORET"
  "119|s/_ => Err(custom(ERR_BAD_INSTRUCTION_DATA))/_ => Ok(())/"
  "129|s/_ => return Err(custom(ERR_BAD_INSTRUCTION_DATA))/[b, ..] => *b/"
  "141|s/_ => return Err(custom(ERR_BAD_INSTRUCTION_DATA))/_ => 16/"
  "143|d" "145|d" "146|d"
  "148|s/authority.key/buffer.key/"
  "155|s/_ => return Err(custom(ERR_BAD_INSTRUCTION_DATA))/_ => (0, data)/"
  "157|d" "158|d"
  "160|s/authority.key/buffer.key/"
  "166|$NORET"
  "168|d" "169|d"
  "172|s/aten_verifier::proof_hash/|_| [7u8; 32]/"
  "172|s/authority.key/buffer.key/"
  "178|$NORET"
  "180|d" "181|d"
  "183|$NORET"
  "186|d"
  "186|s/authority.key/recipient.key/"
  "187|d"
  "193|d" "194|d"
  "202|s/_ => return Err(custom(ERR_BAD_INSTRUCTION_DATA))/_ => 5/"
  "205|d"
  "211|$NORET"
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

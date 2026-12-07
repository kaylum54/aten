#!/usr/bin/env bash
# Mutation check for programs/aten/src/state.rs: break one rule at a time and require split_vm to fail.
# Each entry is "line|sed command for that line". A mutant that does not change the file,
# does not build, or survives the tests fails this script. Per mutant it rebuilds only aten.so
# and runs only tests/vm-tests/tests/split_vm.rs.
set -uo pipefail
cd "$(dirname "$0")/.."
SRC=programs/aten/src/state.rs
TEST=tests/vm-tests/tests/split_vm.rs
cp "$SRC" "$SRC.orig"
cp "$TEST" "$TEST.orig"
trap 'mv "$SRC.orig" "$SRC"; mv "$TEST.orig" "$TEST"' EXIT

build() { cargo-build-sbf --arch v3 --tools-version v1.56 --manifest-path programs/aten/Cargo.toml --sbf-out-dir target/deploy >/dev/null 2>&1; }
tests() { (cd tests/vm-tests && cargo test --release --test split_vm >/dev/null 2>&1); }

NORET='s/return Err(custom([A-Z_]*));//'
BADDATA='_ => return Err(custom(ERR_BAD_INSTRUCTION_DATA))'
MUTANTS=(
  # StateError codes (305 and 309 cannot be reached through the program)
  "27|s/=> 300/=> 301/" "28|s/=> 301/=> 302/" "29|s/=> 302/=> 303/" "30|s/=> 303/=> 304/"
  "31|s/=> 304/=> 305/" "33|s/=> 306/=> 307/" "34|s/=> 307/=> 308/" "35|s/=> 308/=> 309/"
  "37|s/=> 310/=> 311/" "38|s/=> 311/=> 312/" "39|s/=> 312/=> 311/"
  # state length from the plan
  "62|s/plan.payload_len()/plan.payload_len() + 1/"
  # binding: buffer address and sealed hash
  "69|s/\*buffer.key.as_array()/[0u8; 32]/"
  "70|s/\*sealed_hash/[0u8; 32]/"
  # BeginVerify
  "80|s/$BADDATA/_ => 5/"
  "82|d" "84|d" "85|d" "86|d"
  "89|c\    let sealed_hash = &[0u8; 32];"
  "92|s/creator.key.as_array()/state.key.as_array()/"
  # VerifyStep
  "101|s/$BADDATA/_ => (5, 0)/"
  "103|d" "104|d"
  "108|c\    let (proof, sealed_hash) = (&buffer_bytes[78..], <&[u8; 32]>::try_from(&buffer_bytes[46..78]).unwrap());"
  "110|s/aten step/aten stp/"
  "115|s/step_syscall(&plan, index,/step_syscall(\&plan, 0,/"
  "122|s/v.proof_hash() != &binding.proof_hash/false/"
  "128|s/verdict = Some(v);/verdict = Some(v).filter(|_| false);/"
  "157|s/aten accepted/aten ok/"
  # CloseState
  "171|$NORET"
  "173|d" "174|d"
  "176|$NORET"
  "179|d"
  "179|s/creator.key/recipient.key/"
  "180|d"
  "180|s/bytes.fill(0)/bytes[..8].fill(0)/"
  "184|s/\.checked_add(amount)/.checked_add(0).map(|l| l.wrapping_add(amount))/"
  "186|d" "187|d"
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
# Leave a correct aten.so behind, for the test mutants and whatever runs next.
cp "$SRC.orig" "$SRC" && build

# Mutants of the test itself: the cross-check against native `verify` in the whole-path tests (Review J).
TEST_MUTANTS=(
  "388|s/verify(&f.proof, &stmt)/verify(\&f.proof[1..], \&stmt)/"
  "391|s/e.error_code() == 16/e.error_code() == 15/"
)
for m in "${TEST_MUTANTS[@]}"; do
  line=${m%%|*}; cmd=${m#*|}
  cp "$TEST.orig" "$TEST"
  sed -i "${line}${cmd}" "$TEST"
  if cmp -s "$TEST" "$TEST.orig"; then echo "split_vm.rs line $line: NOT APPLIED ($cmd)"; bad=1; continue; fi
  if ! (cd tests/vm-tests && cargo test --release --test split_vm --no-run >/dev/null 2>&1); then
    echo "split_vm.rs line $line: DOES NOT BUILD ($cmd)"; bad=1; continue
  fi
  if tests; then echo "split_vm.rs line $line: SURVIVED ($cmd)"; bad=1
  else echo "split_vm.rs line $line: killed"; fi
done
cp "$TEST.orig" "$TEST"
echo "$(( ${#MUTANTS[@]} + ${#TEST_MUTANTS[@]} )) mutants"
exit $bad

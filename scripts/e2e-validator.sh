#!/usr/bin/env bash
# Step 0.5a real-validator end-to-end test for Aten split verification, and (step 1.3) a megabyte upload.
# Intended for a clean Linux runner with Solana CLI 4.4.2 installed (do NOT run in 4 GB WSL).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

# Ensure host stable rustc meets crate MSRV (>= 1.97.1) on clean runners.
rustc_ver="$(rustc --version | awk '{print $2}')"
echo "Host rustc: $rustc_ver"
if [ "$(printf '%s\n' "1.97.1" "$rustc_ver" | sort -V | head -n1)" != "1.97.1" ]; then
  echo "Updating stable toolchain (>= 1.97.1)..."
  rustup update stable --no-self-update
  rustc --version
fi

echo "=== 1. Build aten.so and aten-cli ==="
cargo-build-sbf --arch v3 --tools-version v1.56 \
  --manifest-path programs/aten/Cargo.toml \
  --sbf-out-dir target/deploy
sha256sum target/deploy/aten.so

(cd tools/aten-cli && cargo test --locked --release)
# The resume test must bite: a filter that skips the chunks still to write has to fail it.
CLI_MAIN=tools/aten-cli/src/main.rs
cp "$CLI_MAIN" "$CLI_MAIN.orig"
sed -i 's/ != Some(c)))/ == Some(c)))/' "$CLI_MAIN"
if cmp -s "$CLI_MAIN" "$CLI_MAIN.orig"; then echo "ERROR: resume mutant not applied"; mv "$CLI_MAIN.orig" "$CLI_MAIN"; exit 1; fi
if (cd tools/aten-cli && cargo test --locked --release chunks_to_write >/dev/null 2>&1); then
  echo "ERROR: resume mutant SURVIVED"; mv "$CLI_MAIN.orig" "$CLI_MAIN"; exit 1
fi
mv "$CLI_MAIN.orig" "$CLI_MAIN"
echo "resume mutant killed"
(cd tools/aten-cli && cargo build --locked --release)
CLI="$REPO_ROOT/tools/aten-cli/target/release/aten-cli"
test -x "$CLI"

TMPDIR_E2E="$(mktemp -d)"
VAL_PID=""
cleanup() {
  if [ -n "$VAL_PID" ]; then
    kill "$VAL_PID" 2>/dev/null || true
    wait "$VAL_PID" 2>/dev/null || true
  fi
  rm -rf "$TMPDIR_E2E"
}
trap cleanup EXIT

RPC="http://127.0.0.1:8899"
KP1="$TMPDIR_E2E/payer1.json"
KP2="$TMPDIR_E2E/payer2.json"

echo "=== 2. Start fresh local solana-test-validator in $TMPDIR_E2E ==="
solana-keygen new --no-bip39-passphrase --silent --force -o "$KP1" >/dev/null
solana-keygen new --no-bip39-passphrase --silent --force -o "$KP2" >/dev/null
PUB1="$(solana-keygen pubkey "$KP1")"
PUB2="$(solana-keygen pubkey "$KP2")"

solana-test-validator \
  --ledger "$TMPDIR_E2E/ledger" \
  --reset \
  --quiet \
  --rpc-port 8899 \
  >"$TMPDIR_E2E/validator.log" 2>&1 &
VAL_PID=$!

ready=0
for _ in $(seq 1 60); do
  if solana --url "$RPC" cluster-version >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 1
done
if [ "$ready" -ne 1 ]; then
  echo "ERROR: solana-test-validator did not become ready in 60s"
  tail -n 50 "$TMPDIR_E2E/validator.log" || true
  exit 1
fi

echo "=== 3. Fund throwaway keypairs and deploy target/deploy/aten.so ==="
solana --url "$RPC" airdrop 100 "$PUB1" --commitment confirmed >/dev/null
solana --url "$RPC" airdrop 50 "$PUB2" --commitment confirmed >/dev/null

DEPLOY_JSON="$TMPDIR_E2E/deploy.json"
solana --url "$RPC" --keypair "$KP1" program deploy \
  target/deploy/aten.so \
  --commitment confirmed \
  --output json >"$DEPLOY_JSON"
PROG_ID="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["programId"])' "$DEPLOY_JSON")"
echo "Deployed aten.so at program id: $PROG_ID"
# A program deployed in slot N is callable from slot N+1; before that every call fails with UnsupportedProgramId.
SLOT0="$(solana --url "$RPC" slot --commitment confirmed)"
until [ "$(solana --url "$RPC" slot --commitment confirmed)" -gt "$((SLOT0 + 1))" ]; do sleep 0.2; done

# Helper: extract key=value or key = value field from aten-cli output.
extract_field() {
  local file="$1"
  local key="$2"
  awk -v k="$key" '
    $1 == k && $2 == "=" { print $3; exit }
    index($0, k "=") == 1 { print substr($0, length(k) + 2); exit }
  ' "$file"
}

# Helper: run aten-cli status from a process with NO HOME and NO keypair access.
check_status_no_keypair() {
  local state_addr="$1"
  local out_file="$2"
  env -i PATH="$PATH" "$CLI" status \
    --url "$RPC" \
    --program "$PROG_ID" \
    --state "$state_addr" >"$out_file"
}

TABLE_ROWS="$TMPDIR_E2E/table.txt"
: > "$TABLE_ROWS"

echo "=== 4. Scenario 1 & 6: full verify + keypair-free status + close on log5, defaults, log14 ==="
for spec in \
  "wide_fib_cairo_log5:wide_fib_cairo_log5.bincode:5" \
  "wide_fib_cairo_defaults:wide_fib_cairo_defaults.bincode:10" \
  "wide_fib_cairo_log14:wide_fib_cairo_log14.bincode:14"
do
  IFS=':' read -r name file log_n <<< "$spec"
  echo "--- Running $name (log_n_rows=$log_n) ---"
  v_out="$TMPDIR_E2E/verify_${name}.txt"
  "$CLI" verify \
    --url "$RPC" \
    --keypair "$KP1" \
    --program "$PROG_ID" \
    --proof "$REPO_ROOT/tests/fixtures/$file" \
    --log-n-rows "$log_n" \
    --keep | tee "$v_out"

  grep -q "^verdict: Accepted$" "$v_out"

  # Extract native preflight IDs and on-chain accepted IDs and require exact equality.
  nat_ph="$(sed -n 's/^native preflight: OK (proof_hash=\([0-9a-f]*\) .*/\1/p' "$v_out")"
  nat_sid="$(sed -n 's/^native preflight: OK (.* statement_id=\([0-9a-f]*\) .*/\1/p' "$v_out")"
  nat_cid="$(sed -n 's/^native preflight: OK (.* config_id=\([0-9a-f]*\))$/\1/p' "$v_out")"

  acc_ph="$(extract_field "$v_out" "proof_hash")"
  acc_sid="$(extract_field "$v_out" "statement_id")"
  acc_cid="$(extract_field "$v_out" "config_id")"
  buf_addr="$(extract_field "$v_out" "buffer")"
  st_addr="$(extract_field "$v_out" "state")"

  [ -n "$nat_ph" ] && [ "$nat_ph" = "$acc_ph" ]
  [ -n "$nat_sid" ] && [ "$nat_sid" = "$acc_sid" ]
  [ -n "$nat_cid" ] && [ "$nat_cid" = "$acc_cid" ]

  # Scenario 6: third-party status check from a keypair-free process.
  st_out="$TMPDIR_E2E/status_${name}.txt"
  check_status_no_keypair "$st_addr" "$st_out"
  grep -q "^status=Accepted$" "$st_out"
  [ "$(extract_field "$st_out" "proof_hash")" = "$nat_ph" ]
  [ "$(extract_field "$st_out" "statement_id")" = "$nat_sid" ]
  [ "$(extract_field "$st_out" "config_id")" = "$nat_cid" ]

  # Close both accounts via resume (without --keep) and verify full rent reclamation.
  c_out="$TMPDIR_E2E/close_${name}.txt"
  "$CLI" resume \
    --url "$RPC" \
    --keypair "$KP1" \
    --program "$PROG_ID" \
    --buffer "$buf_addr" \
    --state "$st_addr" \
    --log-n-rows "$log_n" >"$c_out"

  rent_locked="$(extract_field "$v_out" "rent_locked_lamports")"
  rent_returned="$(extract_field "$c_out" "rent_returned_lamports")"
  [ "$rent_locked" = "$rent_returned" ]

  tx_v="$(extract_field "$v_out" "transactions_sent")"
  tx_c="$(extract_field "$c_out" "transactions_sent")"
  fee_v="$(extract_field "$v_out" "total_fee_lamports")"
  fee_c="$(extract_field "$c_out" "total_fee_lamports")"
  wall_v="$(extract_field "$v_out" "wall_seconds")"
  max_cu="$(extract_field "$v_out" "largest_step_cu")"
  total_tx=$((tx_v + tx_c))
  total_fee=$((fee_v + fee_c))

  printf "| %s | %d | %d | %s | %s |\n" "$name" "$total_tx" "$total_fee" "$wall_v" "$max_cu" >> "$TABLE_ROWS"
done

echo "=== 5. Scenario 2: false-statement fixture with --force stops at step 1 (OodsCheck, code 4) ==="
f_out="$TMPDIR_E2E/false_stmt.txt"
set +e
"$CLI" verify \
  --url "$RPC" \
  --keypair "$KP1" \
  --program "$PROG_ID" \
  --proof "$REPO_ROOT/tests/fixtures/wide_fib_cairo_log5_false.bincode" \
  --log-n-rows 5 \
  --force >"$f_out" 2>&1
f_rc=$?
set -e
cat "$f_out"
[ "$f_rc" -ne 0 ]
grep -q "VerifyStep(1/14) failed with Custom(4)" "$f_out"
f_state="$(extract_field "$f_out" "state")"
[ -n "$f_state" ]
f_st="$TMPDIR_E2E/status_false.txt"
check_status_no_keypair "$f_state" "$f_st"
grep -q "^status=InProgress$" "$f_st"
grep -q "^next_step=1$" "$f_st"

echo "=== 6. Scenario 3: flipped Merkle witness byte with --force stops at step 2 (MerkleTree1, code 4) ==="
BAD_MERKLE="$TMPDIR_E2E/wide_fib_cairo_log5_bad_merkle.bincode"
python3 - "$REPO_ROOT/tests/fixtures/wide_fib_cairo_log5.bincode" "$BAD_MERKLE" <<'PY'
import sys
b = bytearray(open(sys.argv[1], "rb").read())
# Offset 2804 is byte 0 of decommitments[1].hash_witness[0] in wide_fib_cairo_log5.bincode.
b[2804] ^= 0x01
open(sys.argv[2], "wb").write(b)
PY
m_out="$TMPDIR_E2E/bad_merkle.txt"
set +e
"$CLI" verify \
  --url "$RPC" \
  --keypair "$KP1" \
  --program "$PROG_ID" \
  --proof "$BAD_MERKLE" \
  --log-n-rows 5 \
  --force >"$m_out" 2>&1
m_rc=$?
set -e
cat "$m_out"
[ "$m_rc" -ne 0 ]
grep -q "VerifyStep(2/14) failed with Custom(4)" "$m_out"
m_state="$(extract_field "$m_out" "state")"
[ -n "$m_state" ]
m_st="$TMPDIR_E2E/status_merkle.txt"
check_status_no_keypair "$m_state" "$m_st"
grep -q "^status=InProgress$" "$m_st"
grep -q "^next_step=2$" "$m_st"

echo "=== 7. Scenario 4: interrupted run (5 steps), then resume ends Accepted ==="
int_out="$TMPDIR_E2E/interrupted.txt"
"$CLI" verify \
  --url "$RPC" \
  --keypair "$KP1" \
  --program "$PROG_ID" \
  --proof "$REPO_ROOT/tests/fixtures/wide_fib_cairo_log5.bincode" \
  --log-n-rows 5 \
  --max-steps 5 \
  --keep | tee "$int_out"
int_buf="$(extract_field "$int_out" "buffer")"
int_st="$(extract_field "$int_out" "state")"
int_st_check="$TMPDIR_E2E/status_interrupted.txt"
check_status_no_keypair "$int_st" "$int_st_check"
grep -q "^status=InProgress$" "$int_st_check"
grep -q "^next_step=5$" "$int_st_check"

res_out="$TMPDIR_E2E/resumed.txt"
"$CLI" resume \
  --url "$RPC" \
  --keypair "$KP1" \
  --program "$PROG_ID" \
  --buffer "$int_buf" \
  --state "$int_st" \
  --log-n-rows 5 | tee "$res_out"
grep -q "^verdict: Accepted$" "$res_out"
[ "$(extract_field "$res_out" "rent_returned_lamports")" -gt 0 ]

echo "=== 8. Scenario 5: second keypair sends middle steps permissionlessly, ends Accepted ==="
p1_out="$TMPDIR_E2E/multi_p1.txt"
"$CLI" verify \
  --url "$RPC" \
  --keypair "$KP1" \
  --program "$PROG_ID" \
  --proof "$REPO_ROOT/tests/fixtures/wide_fib_cairo_log5.bincode" \
  --log-n-rows 5 \
  --max-steps 4 \
  --keep | tee "$p1_out"
mp_buf="$(extract_field "$p1_out" "buffer")"
mp_st="$(extract_field "$p1_out" "state")"

p2_out="$TMPDIR_E2E/multi_p2.txt"
"$CLI" resume \
  --url "$RPC" \
  --keypair "$KP2" \
  --program "$PROG_ID" \
  --buffer "$mp_buf" \
  --state "$mp_st" \
  --log-n-rows 5 \
  --max-steps 4 \
  --keep | tee "$p2_out"
p2_check="$TMPDIR_E2E/status_multi_p2.txt"
check_status_no_keypair "$mp_st" "$p2_check"
grep -q "^next_step=8$" "$p2_check"

p3_out="$TMPDIR_E2E/multi_p3.txt"
"$CLI" resume \
  --url "$RPC" \
  --keypair "$KP1" \
  --program "$PROG_ID" \
  --buffer "$mp_buf" \
  --state "$mp_st" \
  --log-n-rows 5 | tee "$p3_out"
grep -q "^verdict: Accepted$" "$p3_out"

echo "=== 9. Scenario 7: upload, seal and close a 1,131,364-byte blob of fixed pseudo-random bytes ==="
BLOB="$TMPDIR_E2E/blob_1131364.bin"
python3 -c 'import random, sys; open(sys.argv[1], "wb").write(random.Random(20261207).randbytes(1131364))' "$BLOB"
sha256sum "$BLOB"
balance() { solana --url "$RPC" balance --lamports --commitment confirmed "$PUB1" | awk '{print $1}'; }
bal0="$(balance)"
u_out="$TMPDIR_E2E/upload_blob.txt"
"$CLI" upload \
  --url "$RPC" \
  --keypair "$KP1" \
  --program "$PROG_ID" \
  --file "$BLOB" | tee "$u_out"
bal1="$(balance)"
u_buf="$(extract_field "$u_out" "buffer")"
u_sealed="$(extract_field "$u_out" "sealed_hash")"
[ -n "$u_sealed" ] && [ "$u_sealed" = "$(extract_field "$u_out" "client_hash")" ]
[ "$(extract_field "$u_out" "rent_locked_lamports")" = "$(extract_field "$u_out" "rent_returned_lamports")" ]
u_fee="$(extract_field "$u_out" "total_fee_lamports")"
# The client's fee total must be what the payer lost: the rent came back on close.
[ "$((bal0 - bal1))" = "$u_fee" ]
if solana --url "$RPC" account "$u_buf" >/dev/null 2>&1; then echo "ERROR: buffer $u_buf still exists"; exit 1; fi

echo ""
echo "=== Real-Validator E2E Summary ==="
echo "| fixture | transactions | fees (lamports) | wall (s) | largest step CU |"
echo "|---|---:|---:|---:|---:|"
cat "$TABLE_ROWS"
echo ""
echo "Megabyte blob (1,131,364 B): sealed_hash=$u_sealed transactions=$(extract_field "$u_out" "transactions_sent") fees=$u_fee lamports wall=$(extract_field "$u_out" "wall_seconds") s"
grep '^  rpc' "$u_out"
echo "ALL 7 REAL-VALIDATOR SCENARIOS PASSED."

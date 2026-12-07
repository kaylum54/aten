# Notes 0.5a: `aten-cli` client and real-validator E2E script

Branch: `t3/s-two-vm-spike`

## 1. Files and workspace structure

- `tools/aten-cli/`: standalone Cargo workspace excluded from the root `Cargo.toml`.
  - `Cargo.toml` / `Cargo.lock`: modular Solana transaction crates matching `tests/vm-tests` (`solana-address`, `solana-compute-budget-interface`, `solana-hash`, `solana-instruction`, `solana-keypair`, `solana-message`, `solana-signer`, `solana-transaction` with `wincode`), `ureq 2.12` (pure-Rust `tls` + `json`, no `cmake`/`aws-lc-sys`), `pico-args 0.5`, `base64`, `bs58`, `hex`, `serde`, `serde_json`, plus path dependencies `aten-buffer`, `aten-vstate`, and `aten-verifier` (patched to `vendor/stwo` and `crates/foldhash-patch`).
  - `src/wire.rs`: exact instruction builders for tags `1..=4` (`InitBuffer`, `Write`, `Seal`, `CloseBuffer`) and `6..=8` (`BeginVerify`, `VerifyStep`, `CloseState`), top-level System `CreateAccount`, legacy wire serialization, `<= 1,232`-byte size checks, `ATENBUF`/`ATENVST` header decoders, custom error name table (`1..=21`, `100..=110`, `200..=205`, `220`, `300..=312`), and `dry_run_build_all`.
  - `src/rpc.rs`: blocking JSON-RPC client over `ureq` (`getMinimumBalanceForRentExemption`, `getLatestBlockhash`, `getBlockHeight`, `getAccountInfo`, `sendTransaction`, `getSignatureStatuses`, `getTransaction`) with preflight and on-chain `Custom(code)` + log extraction.
  - `src/main.rs`: `verify` (with `--dry-run`, `--keep`, `--force`, `--priority-micro-lamports`, `--concurrency`, `--max-steps`), keypair-free `status`, and `resume` with bounded-concurrency chunk upload (`default 8`), blockhash-expiry retries, and permissionless `VerifyStep` counter-race reconciliation.
- `scripts/e2e-validator.sh`: clean-Linux real-validator test script covering all 6 scenarios from `BRIEF-0.5a-client.md` with `trap cleanup EXIT`.
- `docs/CLIENT.md`: operator and third-party usage guide.

## 2. What was run locally (WSL, no validator)

Commands run under `flock`, `-j 1`, and `prlimit --as=1800000000 --`:

1. `cargo test --release -j 1` in `tools/aten-cli`: **5 passed, 0 failed, 0 warnings** (`extract_custom_code_parses_solana_json_error`, `step_reconciliation_treats_advanced_counter_as_progress_and_verifier_errors_as_fatal`, `state_and_buffer_header_decoders_round_trip`, `write_chunk_over_limit_is_rejected`, `dry_run_tx_sizes_all_fit_1232_for_all_three_cairo_fixtures`).
2. `cargo build --release -j 1` in `tools/aten-cli`: succeeded with 0 warnings.
3. `aten-cli verify --dry-run` on all three Cairo fixtures (`priority=0` and `priority=1000`):

| Fixture | Proof (B) | Buffer (B) | State (B) | Writes (`p=0` / `p>0`) | Steps | Total txs (`p=0` / `p>0`) | Base fee lamports (`p=0` / `p>0`) |
|---|---:|---:|---:|---|---:|---|---|
| `wide_fib_cairo_log5` (`log 5`) | 23,788 | 23,866 | 7,208 | 24 / 25 | 14 | 43 / 44 | 225,000 / 230,000 |
| `wide_fib_cairo_defaults` (`log 10`) | 72,220 | 72,298 | 7,228 | 71 / 74 | 23 | 99 / 102 | 505,000 / 520,000 |
| `wide_fib_cairo_log14` (`log 14`) | 147,516 | 147,594 | 7,244 | 145 / 151 | 31 | 181 / 187 | 915,000 / 945,000 |

Measured legacy transaction wire sizes (all `<= 1,232` B):

| Transaction | `priority = 0` (B) | `priority = 1000` (B) |
|---|---:|---:|
| `CreateAccount + InitBuffer` (2 sigs, `1.4M` CU) | 369 | 381 |
| `Write` full chunk (`1,023` B / `979` B) | 1,232 | 1,232 |
| `Seal` | 204 | 248 |
| `CreateAccount + BeginVerify` (2 sigs) | 359 | 403 |
| `VerifyStep` (`1.4M` CU + `256 KiB` heap) | 287 | 299 |
| `CloseState` / `CloseBuffer` | 205 / 205 | 249 / 249 |

4. Native preflight negative checks:
   - `wide_fib_cairo_log5_false.bincode` without `--force`: exits 1 at `step 1/14 (Some(OodsCheck)): code 4 (DEEP-ALI failure)`. With `--force`: dry-run builds all 43 txs cleanly (`24,348` B).
   - `wide_fib_cairo_log5.bincode` with byte `2804` (`decommitments[1].hash_witness[0]`) flipped: exits 1 at `step 2/14 (Some(MerkleTree1)): code 4 (Root mismatch)`.
5. `bash -n scripts/e2e-validator.sh`: passed (LF line endings and mode `100755`).

## 3. Real-validator CI run (`47732521981`) and post-fix status

All 6 scenarios in `scripts/e2e-validator.sh` passed on a clean Ubuntu GitHub runner (`t3/e2e-try` merging `t3/split-wiring` + 0.5a, CI run `47732521981`; `aten.so` `563,400` B, SHA-256 `8803ddcb5c09423058aed73525cae8133457439b593d268ab9f91c99e36bc4c3`). One script fix was needed and cherry-picked from `2c2ff1e`: waiting past slot `N + 1` after `solana program deploy` so the first call does not hit `UnsupportedProgramId`.

Measured real-validator results from run `47732521981` (split library before the Review I step-order fix):

| Fixture | Transactions | Base fee (lamports) | Rent locked (lamports, returned on close) | Wall (s) | Largest step CU |
|---|---:|---:|---:|---:|---:|
| `wide_fib_cairo_log5` (`log 5`) | 43 | 225,000 | 218,042,880 | 8.33 | 1,038,168 |
| `wide_fib_cairo_defaults` (`log 10`) | 99 | 505,000 | 555,268,800 | 14.66 | 1,035,747 |
| `wide_fib_cairo_log14` (`log 14`) | 181 | 915,000 | 1,079,440,320 | 22.18 | 1,034,965 |

Note: the Review I step-order fix (`721e98f`) grows the working payload by `+2` bytes (`OFF_NEXT_STEP` at offset 152), so post-fix state-account rent and step CU will shift slightly (transaction counts and base fees do not move). Post-fix real-validator measurements remain **UNVERIFIED** until the post-fix CI run completes after `t3/split-wiring` and Review I merge.

## 4. Wire-format observations for review before deployment

1. **Priority fees reduce the max `Write` chunk from 1,023 B to 979 B.** A 1,023-byte `Write` chunk fills all `1,232` bytes of a legacy transaction with zero room for `ComputeBudgetInstruction::set_compute_unit_price` (`+44` B). `aten-cli` handles this automatically by switching to `979`-byte chunks whenever `--priority-micro-lamports > 0` (`1,232` B exact). No program change is needed because `Write` accepts arbitrary chunk sizes.
2. **`CreateAccount + InitBuffer` needs `SetComputeUnitLimit` above ~40 KiB.** `InitBuffer`'s zero scan costs ~5 CU/byte (`363k` CU at `log 10`, `~740k` CU at `log 14`), which exceeds Solana's default 200k CU per-instruction budget. `aten-cli` attaches `SetComputeUnitLimit(1_400_000)` to `CreateAccount + InitBuffer`.
3. **`ATENVST` header does not store `log_n_rows` explicitly.** `BeginVerify` records `statement_id` (a 32-byte Keccak-256 hash) and `n_steps`, so `aten-cli resume` requires `--log-n-rows <n>` on the CLI to build `VerifyStep([7, log_n_rows, index_le2])`, whereas `status` needs only `--state`. Acceptable for Milestone 0; if future AIRs carry richer statement parameters, either storing the statement params or deriving them from a small table avoids requiring the flag on `resume`.
4. **`StateError` code range (`300+`).** `aten-cli` treats any `Custom(code)` with `code < 300` as fatal and only reconciles a concurrent counter advance when `code >= 300` (or dropped tx) AND re-reading the state account confirms `next_step` moved or `status == Accepted`. `t3/split-wiring` must keep `StateError` codes at `300+` per `BRIEF-0.4d-wiring.md`.

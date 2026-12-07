# Notes 0.4c: split verifier library, measurements, corpus gate, and false-statement fixture

Branch: `t3/s-two-vm-spike`

## 1. Build settings and binary hashes

Every VM measurement in this note uses the exact SBF build that `scripts/ci-program.sh` produces: Cargo's default release profile (`codegen-units = 16`, `opt-level = 3`, `lto = false`), with all `CARGO_PROFILE_*` environment overrides unset, Solana platform-tools v1.52 (`rustc 1.89`), and `bash scripts/check-upstream-patch.sh` passing (`vendor/stwo` byte-identical to pinned upstream `303c0167b2cfaab57d1e4eb9e22bb76b605a6e28` plus `patches/stwo-visibility.patch`).

| Binary | Size (B) | ELF sections | SHA-256 |
|---|---:|---:|---|
| `aten_profile.so` | 704,912 | 9 | `2b2c923f2e6b0b59cb6bbc907c3d9f02444fe61f002fb90581e29440a5e942c7` |
| `aten.so` | 443,632 | 9 | `245794279b389405f5f3e08b2bb2002342cf66d8a81c8bc547771d73c55280b3` |

## 2. Fixed payload layout (`crates/aten-verifier/src/split.rs`)

Every multi-byte integer is little-endian. Every `QM31` is stored as four canonical `M31` `u32` limbs `(a, b, c, d)` and checked with `< P` on read. Let `n_inner = n_fri_inner_layers`, `q_max = n_queries`, and `n_lc = total_sampled_values` (`108` for `WideFibonacci<100>`).

| Offset | Length (B) | Field | Notes |
|---|---:|---|---|
| `0` | `2` | `q: u16` | Distinct trace query count (`1..=q_max`) |
| `2` | `2` | `answers_cursor: u16` | Next answer row index (`0..=q`); must equal `q` before FRI |
| `4` | `2` | `cur_layer_len: u16` | Active FRI layer query/eval count (`1..=q`) |
| `6` | `1` | `cur_layer_log_size: u8` | Active FRI layer `Queries::log_domain_size` |
| `7` | `1` | `fri_verified_layer: u8` | `0` = none, `1` = first verified, `2 + k` = inner `k` verified |
| `8` | `12` | `off_commitments`, `off_oods_pow`, `off_sampled_values` (`3 x u32`) | Proof byte offsets |
| `20` | `12` | `off_decommitments: [u32; 3]` | Proof byte offsets for trees 0, 1, 2 |
| `32` | `12` | `off_queried_values: [u32; 3]` | Proof byte offsets for trees 0, 1, 2 |
| `44` | `12` | `off_fri_first_layer`, `off_fri_last_layer_poly`, `off_fri_pow` (`3 x u32`) | FRI proof byte offsets |
| `56` | `16` | `random_coeff: QM31` | DEEP-ALI composition coefficient |
| `72` | `32` | `oods_point: CirclePoint<QM31>` | Out-of-domain sample point `(x, y)` |
| `104` | `16` | `quotient_coeff: QM31` | FRI quotient combination coefficient |
| `120` | `32` | `fri_commit_digest: [u8; 32]` | Channel digest immediately before `FriVerifier::commit` |
| `152` | `4 * n_inner` | `off_fri_inner_layers: [u32; n_inner]` | Proof byte offset of each inner FRI layer |
| `off_trace_positions` | `4 * q_max` | `trace_query_positions: [u32; q_max]` | First `q` entries: sorted distinct trace queries |
| `off_layer_positions` | `4 * q_max` | `cur_layer_positions: [u32; q_max]` | First `cur_layer_len` entries: active FRI queries |
| `off_layer_evals` | `16 * q_max` | `cur_layer_evals: [QM31; q_max]` | First `cur_layer_len` entries: answers / folded evals |
| `off_line_coeffs` | `48 * n_lc` | `line_coeffs: [(QM31, QM31, QM31); n_lc]` | Precomputed complex-conjugate line coefficients |

Concrete plan sizes (`aten-vstate` header is 174 B, Solana single-account creation cap is 10,240 B):

| Statement / config | `n_inner` | `q_max` | `n_steps` | `payload_len` (B) | With `aten-vstate` header (B) |
|---|---:|---:|---:|---:|---:|
| `wide_fib_small` (`log_n_rows = 4`, test-params) | 3 | 3 | 8 | 5,420 | 5,594 |
| `wide_fib_cairo_log5` (`log_n_rows = 5`, Cairo-default) | 4 | 70 | 14 | 7,032 | 7,206 |
| `wide_fib_cairo_defaults` (`log_n_rows = 10`, Cairo-default) | 9 | 70 | 23 | 7,052 | 7,226 |
| `wide_fib_cairo_log14` (`log_n_rows = 14`, Cairo-default) | 13 | 70 | 31 | 7,068 | 7,242 |

Every read from `payload` checks `payload.len() == plan.payload_len()` and returns `VerifierError::InvalidPayloadLength` (code 18) on mismatch. `Plan` fields are private (verified by a `compile_fail` doctest) so callers cannot forge a schedule that skips a verify half or substitutes weaker parameters. Only the final `FriTailAndLast` step constructs `Some(Verdict)`.

## 3. Plan schedule and D9 adjustment

Initial measurement with D9's proposed `ANSWERS_BATCH_ROWS = 18` (4 batches, 21 steps at log 10 and 29 steps at log 14, `aten_profile.so` SHA-256 `997a370e6c983d0601ab508144c2b1a3db0da212e2b834a54d08fdf4d822dc3c`) showed `AnswersBatch(0..+18)` taking **1,275,824 CU** at log 14 (`1,275,594` CU at log 10), exceeding D9's 1,200,000 CU ceiling.

Cause: each `AnswersBatch` step still pays ~477k CU of fixed per-batch work (calling `build_sample_batches`, rehydrating 108 stored `(a, b, c)` triples from `payload` with canonical checks, and slicing 108 columns of `queried_values`), plus ~44.4k CU per evaluated row. D9 estimated ~720k CU for 18 rows by extrapolating `fri_answers` without accounting for `build_sample_batches` and payload rehydration in each batch.

Following D9's split rule, `ANSWERS_BATCH_ROWS` was reduced from `18` to `12` (6 batches: `12, 12, 12, 12, 12, 10`), and `read_queried_values_row_slice` was flattened to a single row-major `Vec<BaseField>` (1 allocation instead of 112). This adds 2 steps (`log 10`: 21 -> 23; `log 14`: 29 -> 31) and drops the peak `AnswersBatch` step from `1,275,824` CU to **1,034,350 CU** (`log 10`) / **1,033,568 CU** (`log 14`).

## 4. Host tests (1 to 6) and bite checks

Command: `cargo test --locked --release -p aten-verifier -j 1` (under `flock` and `prlimit --as=1800000000 --`).
Result: **30 unit tests passed, 5 compile-fail doctests passed, 0 warnings**.

Bite checks (each mutation was applied temporarily, run against its targeted test under `prlimit`, confirmed to fail with exit code 101 on the guarded assertion, then restored):

1. **Test 2 (`split_test_2_sample_points_equal_upstream_mask_points`)**: shifted column 0 in `WideFibonacciStatement::sample_points` by one coset step (`CanonicCoset::new(self.log_n_rows).step().into_ef()`).
   - Output: `assertion left == right failed: mismatch at log_n_rows=4` (`split.rs:2253`).
2. **Test 3a (`split_test_3_answers_batch_loop_matches_fri_answers`)**: skipped row 0 in `exec_answers_batch` (`for local_idx in 1..batch_len`).
   - Output: `assertion left == right failed: small batch_size=1 mismatch` (`split.rs:2329`).
3. **Test 3b (`split_test_3_answers_batch_loop_matches_fri_answers`)**: swapped rows 0 and 1 in `exec_answers_batch` when `batch_len >= 2`.
   - Output: `assertion left == right failed: small batch_size=18 mismatch` (`split.rs:2330`).
4. **Test 3c (`split_test_3_answers_batch_loop_matches_fri_answers`)**: removed the `if cursor != start` check in `exec_answers_batch`.
   - Output: `assertion failed: matches!(exec_answers_batch(&p, bytes, &mut stale_payload, 0, 1), Err(VerifierError::SplitStateCorrupt))` (`split.rs:2333`).
5. **Test 4 (`split_test_4_layer_halves_match_upstream_and_block_unverified_fold`)**: removed the `if read_u8(payload, OFF_FRI_VERIFIED_LAYER)? != 1` guard in `exec_fri_first_fold`.
   - Output: `assertion failed: matches!(step(&p, idx + 1, bytes, &mut skipped), Err(VerifierError::SplitStateCorrupt))` (`split.rs:2493`).
   - Plan guarantee: `build_plan` emits `FriFirstFold` only immediately after `FriFirstVerify`, and `FriInnerFold { layer_idx }` only immediately after `FriInnerVerify { layer_idx }`; `Plan` fields are private; and `OFF_FRI_VERIFIED_LAYER` enforces that the fold half rejects with `SplitStateCorrupt` unless its verify half succeeded immediately before it.
6. **Test 5 (`split_test_5_last_step_rejects_short_or_long_carried_lengths`)**: removed the carried length/position checks before `fri_verifier.decommit_last_layer` in `exec_fri_tail_and_last`.
   - Output: `assertion failed: matches!(step(&p, last_idx, bytes, &mut short_payload), Err(VerifierError::CarriedLengthMismatch { expected, actual }) ...)` (`split.rs:2606`), confirming upstream's unchecked zip at `fri.rs:328` accepted the 1-short payload without our check.

## 5. LiteSVM split-step measurements (256 KiB heap frame)

Build: `aten_profile.so` (`704,912` B, default release profile, SHA-256 `2b2c923f2e6b0b59cb6bbc907c3d9f02444fe61f002fb90581e29440a5e942c7`), tag `20` calling the real `aten_verifier::split::step_syscall`. Test: `vm_profile_real_split_steps_0_4c` in `tests/vm-tests/tests/aten_vm.rs`. Every step asserts its exact `Custom(...)` error code, a non-zero `aten-profile heap:` log line, and `tx_cu <= 1,200,000`.

### Peak summary across all four inputs

| Input | Steps | Total CU | Largest step (CU) | Peak heap bump (B) |
|---|---:|---:|---|---:|
| 1. `wide_fib_cairo_defaults` (`log 10`, valid, 72,220 B) | 23 | 15,501,828 | step 7 `AnswersBatch(24..+12)`: **1,034,350** | 86,400 |
| 2. `wide_fib_cairo_log14` (`log 14`, valid, 147,516 B) | 31 | 21,665,996 | step 7 `AnswersBatch(24..+12)`: **1,033,568** | 96,352 |
| 3. `malformed_log14_max_witnesses` (`log 14`, 644,028 B) | 31 | n/a | step 7 `AnswersBatch(24..+12)`: **1,033,568** | 190,496 |
| 4. `adversarial_log14_injected_positions` (`log 14`, 645,948 B) | 22 Merkle+FRI | n/a | step 2 `MerkleTree1`: **946,972** | 190,496 |

### Table 1: `wide_fib_cairo_defaults` (`log_n_rows = 10`, 23 steps, payload 7,052 B)

| Step | Kind | TX CU | Peak bump (B) | Peak live (B) | Allocs | Outcome |
|---:|---|---:|---:|---:|---:|---|
| 0 | `WalkAndTranscript` | 432,604 | 17,072 | 16,672 | 587 | `Custom(99)` |
| 1 | `OodsCheck` | 532,990 | 16,464 | 16,208 | 638 | `Custom(99)` |
| 2 | `MerkleTree1` | 811,289 | 86,400 | 81,408 | 716 | `Custom(99)` |
| 3 | `MerkleTrees0And2` | 652,106 | 38,624 | 31,136 | 1,035 | `Custom(99)` |
| 4 | `AnswersSetup` | 797,837 | 63,664 | 60,832 | 878 | `Custom(99)` |
| 5 | `AnswersBatch(0..+12)` | 1,033,276 | 58,096 | 55,232 | 805 | `Custom(99)` |
| 6 | `AnswersBatch(12..+12)` | 1,033,605 | 58,096 | 55,232 | 805 | `Custom(99)` |
| 7 | `AnswersBatch(24..+12)` | 1,034,350 | 58,096 | 55,232 | 805 | `Custom(99)` |
| 8 | `AnswersBatch(36..+12)` | 1,032,507 | 58,096 | 55,232 | 805 | `Custom(99)` |
| 9 | `AnswersBatch(48..+12)` | 1,033,234 | 58,096 | 55,232 | 805 | `Custom(99)` |
| 10 | `AnswersBatch(60..+10)` | 895,806 | 58,096 | 55,232 | 796 | `Custom(99)` |
| 11 | `FriFirstVerify` | 465,600 | 68,032 | 59,264 | 464 | `Custom(99)` |
| 12 | `FriFirstFold` | 825,669 | 22,304 | 21,200 | 190 | `Custom(99)` |
| 13 | `FriInnerVerify(0)` | 433,770 | 44,704 | 40,768 | 440 | `Custom(99)` |
| 14 | `FriInnerFold(0)` | 744,093 | 18,032 | 17,296 | 118 | `Custom(99)` |
| 15 | `FriInnerVerify(1)` | 391,450 | 41,056 | 38,064 | 410 | `Custom(99)` |
| 16 | `FriInnerFold(1)` | 690,585 | 17,424 | 16,560 | 113 | `Custom(99)` |
| 17 | `FriInnerVerify(2)` | 326,693 | 38,656 | 32,752 | 369 | `Custom(99)` |
| 18 | `FriInnerFold(2)` | 605,974 | 16,512 | 15,712 | 106 | `Custom(99)` |
| 19 | `FriInnerCombined(3..4)` | 653,069 | 31,552 | 28,736 | 311 | `Custom(99)` |
| 20 | `FriInnerCombined(4..5)` | 459,481 | 22,080 | 19,376 | 236 | `Custom(99)` |
| 21 | `FriInnerCombined(5..7)` | 391,835 | 13,824 | 12,992 | 238 | `Custom(99)` |
| 22 | `FriTailAndLast(7..9)` | 224,005 | 9,264 | 7,840 | 182 | `Custom(99)` |

### Table 2: `log_n_rows = 14` (31 steps, payload 7,068 B) across valid, malformed max-witness, and adversarial positions

| Step | Kind | Valid CU | Valid heap (B) | Malformed CU | Malformed heap (B) | Adversarial CU | Adversarial heap (B) |
|---:|---|---:|---:|---:|---:|---:|---:|
| 0 | `WalkAndTranscript` | 445,735 | 17,456 | 445,735 | 17,456 | - | - |
| 1 | `OodsCheck` | 543,660 | 16,464 | 543,660 | 16,464 | - | - |
| 2 | `MerkleTree1` | 918,614 | 96,352 | 932,266 (`C4`) | 111,840 | **946,972** (`C4`) | 111,840 |
| 3 | `MerkleTrees0And2` | 756,368 | 56,384 | 770,002 (`C4`) | 71,872 | 784,708 (`C4`) | 71,872 |
| 4 | `AnswersSetup` | 797,749 | 63,664 | 797,749 | 63,664 | - | - |
| 5 | `AnswersBatch(0..+12)` | 1,033,257 | 58,096 | 1,033,257 | 58,096 | - | - |
| 6 | `AnswersBatch(12..+12)` | 1,032,285 | 58,096 | 1,032,285 | 58,096 | - | - |
| 7 | `AnswersBatch(24..+12)` | **1,033,568** | 58,096 | **1,033,568** | 58,096 | - | - |
| 8 | `AnswersBatch(36..+12)` | 1,033,138 | 58,096 | 1,033,138 | 58,096 | - | - |
| 9 | `AnswersBatch(48..+12)` | 1,032,243 | 58,096 | 1,032,243 | 58,096 | - | - |
| 10 | `AnswersBatch(60..+10)` | 943,214 | 58,096 | 943,214 | 58,096 | - | - |
| 11 | `FriFirstVerify` | 587,884 | 87,840 | 631,108 (`C4`) | **190,496** | 648,887 (`C4`) | **190,496** |
| 12 | `FriFirstFold` | 896,243 | 22,416 | 896,243 | 22,416 | 893,110 | 22,416 |
| 13 | `FriInnerVerify(0)` | 564,777 | 69,760 | 606,261 (`C4`) | 118,848 | 620,678 (`C4`) | 118,848 |
| 14 | `FriInnerFold(0)` | 837,156 | 22,416 | 837,156 | 22,416 | 832,883 | 22,416 |
| 15 | `FriInnerVerify(1)` | 532,414 | 63,072 | 572,027 (`C4`) | 109,856 | 594,595 (`C4`) | 114,368 |
| 16 | `FriInnerFold(1)` | 817,495 | 22,336 | 817,495 | 22,336 | 827,306 | 22,416 |
| 17 | `FriInnerVerify(2)` | 505,916 | 60,896 | 543,683 (`C4`) | 105,408 | 566,073 (`C4`) | 109,888 |
| 18 | `FriInnerFold(2)` | 814,105 | 22,336 | 814,105 | 22,336 | 822,355 | 22,416 |
| 19 | `FriInnerVerify(3)` | 476,685 | 62,496 | 512,545 (`C4`) | 104,672 | 541,476 (`C4`) | 105,408 |
| 20 | `FriInnerFold(3)` | 796,823 | 22,336 | 796,823 | 22,336 | 817,232 | 22,416 |
| 21 | `FriInnerVerify(4)` | 461,544 | 60,288 | 495,532 (`C4`) | 100,160 | 513,676 (`C4`) | 100,928 |
| 22 | `FriInnerFold(4)` | 787,551 | 22,336 | 787,551 | 22,336 | 811,964 | 22,416 |
| 23 | `FriInnerVerify(5)` | 410,090 | 42,368 | 441,885 (`C4`) | 79,552 | 485,792 (`C4`) | 96,448 |
| 24 | `FriInnerFold(5)` | 718,646 | 17,856 | 718,646 | 17,856 | 806,695 | 22,416 |
| 25 | `FriInnerVerify(6)` | 341,209 | 39,808 | 370,673 (`C4`) | 74,112 | 457,211 (`C4`) | 91,968 |
| 26 | `FriInnerFold(6)` | 651,461 | 17,088 | 651,461 | 17,088 | 801,566 | 22,416 |
| 27 | `FriInnerCombined(7..8)` | 702,507 | 32,352 | 304,042 (`C4`) | 93,920 | 403,689 (`C4`) | 102,688 |
| 28 | `FriInnerCombined(8..9)` | 487,486 | 21,888 | 228,211 (`C4`) | 75,424 | 235,801 (`C4`) | 74,864 |
| 29 | `FriInnerCombined(9..11)` | 408,120 | 13,280 | 168,036 (`C4`) | 77,024 | 168,946 (`C4`) | 76,192 |
| 30 | `FriTailAndLast(11..13)` | 298,053 | 9,648 | 128,667 (`C4`) | 44,544 | 110,807 (`C4`) | 32,112 |

(`C4` denotes `Custom(4)` `VerificationError`; unmarked steps returned `Custom(99)` `ERR_PROFILE_ONLY`.)

### Table 3: Measured justification of every FRI split and grouping threshold in `split::build_plan`

Every threshold in `crates/aten-verifier/src/split.rs` (`build_plan`) is justified directly by LiteSVM measurements (`vm_profile_fri_threshold_boundaries_0_4c` and `vm_profile_real_split_steps_0_4c`, `aten_profile.so` SHA-256 `2b2c923f2e6b0b59cb6bbc907c3d9f02444fe61f002fb90581e29440a5e942c7`, 256 KiB heap). For the combined-step boundary checks (`L <= 7`), the test builds valid `Keccak256MerkleHasher` roots over all `2^L` leaves so BOTH Merkle verification AND full `fold_circle` / `fold_line` execute to completion (`Custom(99)`).

| Threshold in `build_plan` | Boundary input tested | Measured TX CU | Peak heap (B) | Why this threshold |
|---|---|---:|---:|---|
| `n_queries <= 16` (all inner layers in `FriTailAndLast`) | `wide_fib_small` (`n_queries = 3`), whole FRI decommit (`after_fri_decommit`) | 101,450 | 77,616 (whole proof) | All FRI layers combined stay far under 1.0M CU for small test parameters (`n_queries = 3`). |
| `trace_log_size >= 8` (split `FriFirstVerify` + `FriFirstFold`) | `log 14` (`L = 15`, 70 subsets): verify `648,887` + fold `893,110` | 648,887 / 893,110 | 190,496 / 22,416 | Unsplit verify + fold exceeds 1.4M CU (and at `L = 8` with 70 cosets, fold_circle + Merkle verify exceeds 1.2M CU). Splitting keeps both halves under 900k CU. |
| `trace_log_size <= 7` (`FriFirstVerifyAndFold` combined) | `log 6` (`L = 7`, **64/64 cosets**, 128 leaves, full verify + `fold_circle`) | **1,038,750** | 38,208 | Mathematical worst case at `L = 7` (100% of cosets) fits under D9's 1.2M CU ceiling with 361k CU headroom below 1.4M. At `L = 6` (`wide_fib_cairo_log5`, real fixture), `FriFirstVerifyAndFold` takes 509,885 CU (`19,808` B heap). |
| `layer_log_size >= 8` (split `FriInnerVerify` + `FriInnerFold`) | `log 14` `inner_6` (`L = 8`, **70 subsets**): verify `457,211` + fold `801,566` | 457,211 / 801,566 | 91,968 / 22,416 | At `L = 8`, 70 distinct cosets fit in 128 cosets; sum of halves is 1,258,777 CU (even minus one ~60k commit replay, right at D9's 1.2M ceiling). Splitting keeps both halves <= 802k CU. |
| `layer_log_size == 7` (1 layer `FriInnerCombined`) | `log 14` `inner_7` (`L = 7`, **64/64 cosets**, 128 leaves, full verify + `fold_line`) | **1,008,084** | 39,904 | Mathematical worst case at `L = 7` (all 64 cosets) fits under 1.2M CU as one combined step (702,507 CU on valid `log 14`). Cannot pair with `L = 6` (`+525,685` CU would exceed 1.4M). |
| `layer_log_size == 6` (1 layer `FriInnerCombined`) | `log 14` `inner_8` (`L = 6`, **32/32 cosets**, 64 leaves, full verify + `fold_line`) | **525,685** | 21,040 | Mathematical worst case at `L = 6` fits with 674k CU headroom below 1.2M (487,486 CU on valid `log 14`). Kept separate from `L = 5..4` for margin under 1.0M. |
| `layer_log_size in 4..=5` (2 layers `FriInnerCombined`) | `log 14` `inner_9..11` (`L = 5, 4`, **16/16 + 8/8 cosets**, 32 + 16 leaves, both pass Merkle + fold) | **409,362** | 14,080 | Mathematical worst case across both layers combined stays under 410k CU (400,180 CU on real `wide_fib_cairo_log5`). |
| `layer_log_size <= 3` (`FriTailAndLast`) | `log 14` `inner_11..13` + `decommit_last_layer` (`L = 3, 2`, **4/4 + 2/2 cosets**, 8 + 4 + 2 leaves) | **302,122** | 9,648 | Mathematical worst case for tail layers plus last-layer check stays under 303k CU (160,899 CU on real `wide_fib_cairo_log5`). |

On real `wide_fib_cairo_log5` (`log_n_rows = 5`, `trace_log_size = 6`, `q = 42` distinct queries, 14 steps), `AnswersBatch(12..+12)` is the largest step at **1,036,725 CU** (`57,728` B heap), steps 9 and 10 (`start >= q` no-op batches) take 10,504 CU (`2,016` B heap), `FriFirstVerifyAndFold` takes 509,885 CU, `FriInnerCombined(0..2)` takes 400,180 CU, and `FriTailAndLast(2..4)` takes 160,899 CU.

## 6. Corpus differential gate (`testkit/tests/split_gate.rs`)

Command: `cargo test --locked --release --test split_gate -j 1 -- --nocapture --test-threads=1` in `testkit/` under `flock` and `prlimit --as=1800000000 --` (61.92 s for the full D8 corpus).

| Suite | Total mutants | Applicable | N/A | Split accepts | Split panics | Outcome mismatches | Differing error codes |
|---|---:|---:|---:|---:|---:|---:|---:|
| `named` | 12 | 7 | 5 | 0 | 0 | 0 | 0 |
| `corpus` | 10,525 | 10,498 | 27 | 0 | 0 | 0 | 0 |
| `coverage` | 2,585 | 2,567 | 18 | 0 | 0 | 0 | 0 |
| `flips-small` | 46,560 | 46,560 | 0 | 0 | 0 | 0 | 0 |
| `flips-cairo-log5` | 190,304 | 190,304 | 0 | 0 | 0 | 0 | 0 |
| **Total** | **249,986** | **249,936** | **50** | **0** | **0** | **0** | **0** |

In addition, `split_accepts_base_and_over_budget_fixtures` verified that `split` accepts all 3 `BASE` fixtures plus `OVER_BUDGET` (`wide_fib_cairo_log14`, 147,516 B, where one-tx `verify` returns `16 AllocBudgetExceeded`). All 7 tests in `testkit/tests/corpus.rs` also passed with zero count drift.

## 7. False-statement fixture (`wide_fib_cairo_log5_false`)

- Generated by `tools/gen-fixture --preset cairo-log5 --name wide_fib_cairo_log5_false --break-constraint` (`tests/fixtures/wide_fib_cairo_log5_false.bincode`, 24,348 B, `log_n_rows = 5`, Cairo-default 96-bit parameters, real transcript binding, real 16-bit OODS PoW and 26-bit FRI PoW grinding).
- Implementation: every field and method used by `stwo::prover::prove_ex` (`vendor/stwo/src/prover/mod.rs:39-135`) is public, so `tools/gen-fixture/src/main.rs` defines `prove_without_self_check` by copying `prove_ex`'s body without the prover self-check at lines 123-132. `vendor/stwo` remained byte-identical (verified by `scripts/check-upstream-patch.sh`).
- Trace edit: `col[99]` at row 0 incremented by `+1`, breaking only the final recurrence constraint in row 0.
- Registered in `testkit/src/lib.rs` under `FALSE_STATEMENTS`.

Rejection trace across all four verifiers:

| Verifier | Outcome | Exact check / step |
|---|---|---|
| Raw upstream (`stwo::core::verifier::verify`) | Rejected | `VerificationError::OodsNotMatching` |
| Sound core (`aten_verifier::verify` / `verify_syscall`) | Rejected | `4 Verify(OodsNotMatching)` |
| Split verifier (`aten_verifier::split::step` / `step_syscall`) | Rejected | Step 0 (`WalkAndTranscript`) passes (`Ok(None)`); **Step 1 (`OodsCheck`)** rejects with `4 Verify(OodsNotMatching)` |
| LiteSVM VM (`aten_profile.so` tag 20 & tag 3) | Rejected | Tag 20 Step 0 passes (`Custom(99)`, 402,090 CU, 16,528 B heap); **Tag 20 Step 1 (`OodsCheck`)** rejects with `Custom(4)` (`DEEP-ALI failure`, 519,737 CU, 16,352 B heap); Tag 3 full-proof rejects with `Custom(4)` (`DEEP-ALI failure`, 1,550,846 CU) |

## 8. Findings against D9

1. **`AnswersBatch` batch size (18 -> 12)**: D9 estimated ~720k CU per 18-row batch (4 batches, 21 steps at log 10, 29 at log 14). On real SBF code, 18 rows took 1,275,824 CU (> 1,200,000 CU ceiling) because each batch pays ~477k CU of fixed setup (`build_sample_batches`, rehydrating 108 line-coefficient triples from `payload`, and slicing `queried_values`) plus ~44.4k CU/row. Splitting to 12 rows (6 batches, 23 steps at log 10, 31 at log 14) brought peak CU to 1,034,350 (`log 10`) / 1,033,568 (`log 14`).
2. **FRI inner layer 6 at `log 14` (`layer_log_size = 8`)**: as noted in Review G #3, an adversarial 70-distinct-subset input forces 70 subsets even at `inner_6` (`layer_log_size = 8`), where fold alone takes 801,566 CU and verify takes 457,211 CU (~1.26M combined). Splitting every layer with `layer_log_size >= 8` (including `inner_6` at `log 14`) keeps both halves well below 1.0M CU.
3. **Zero differing error codes on the D8 corpus**: D9 condition 4 expected some differing error codes when decode-budget checks differ between `verify` and `split`. Because none of the D8 base-fixture mutants (`wide_fib_small`, `wide_fib_cairo_log5`, `wide_fib_cairo_defaults`) trip `AllocBudgetExceeded`, and Step 0 reuses the exact same `validate_proof_bytes_inner` rules as `verify`, all 249,936 applicable mutants produced identical numeric error codes across `verify` and `split` (only the separate `OVER_BUDGET` fixture `wide_fib_cairo_log14` differs: `16` on `verify`, accepted on `split`).

# Notes 0.4c: split verifier library, measurements, corpus gate, and false-statement / bad-last-layer fixtures

Branch: `t3/s-two-vm-spike`

## 1. Build settings and binary hashes

Every VM measurement in this note uses the exact SBF build that `scripts/ci-program.sh` produces: Cargo's default release profile (`codegen-units = 16`, `opt-level = 3`, `lto = false`), with all `CARGO_PROFILE_*` environment overrides unset, Solana platform-tools v1.52 (`rustc 1.89`), and `bash scripts/check-upstream-patch.sh` passing (`vendor/stwo` byte-identical to pinned upstream `303c0167b2cfaab57d1e4eb9e22bb76b605a6e28` plus `patches/stwo-visibility.patch`).

| Binary | Size (B) | ELF sections | SHA-256 |
|---|---:|---:|---|
| `aten_profile.so` | 708,144 | 9 | `121ee6c61a9472a60f6d16a704195d38ed8fd959b3780ca45dad3a2ac96ccff9` |
| `aten.so` | 443,904 | 9 | `2104f3e7dd17ee86c4aceb96eef382b53623db3cfaacda8c81db677629517879` |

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
| `152` | `2` | `next_step: u16` | Next permitted step index (`0..=n_steps`); advanced on `Ok` as the last write |
| `154` | `4 * n_inner` | `off_fri_inner_layers: [u32; n_inner]` | Proof byte offset of each inner FRI layer |
| `off_trace_positions` | `4 * q_max` | `trace_query_positions: [u32; q_max]` | First `q` entries: strictly increasing trace queries `< 2^trace_lifting_log_size` |
| `off_layer_positions` | `4 * q_max` | `cur_layer_positions: [u32; q_max]` | First `cur_layer_len` entries: strictly increasing active FRI queries `< 2^log_domain_size` |
| `off_layer_evals` | `16 * q_max` | `cur_layer_evals: [QM31; q_max]` | First `cur_layer_len` entries: answers / folded evals |
| `off_line_coeffs` | `48 * n_lc` | `line_coeffs: [(QM31, QM31, QM31); n_lc]` | Precomputed complex-conjugate line coefficients |

Concrete plan sizes (`aten-vstate` header is 174 B, Solana single-account creation cap is 10,240 B):

| Statement / config | `n_inner` | `q_max` | `n_steps` | `payload_len` (B) | With `aten-vstate` header (B) |
|---|---:|---:|---:|---:|---:|
| `wide_fib_small` (`log_n_rows = 4`, test-params) | 3 | 3 | 8 | 5,422 | 5,596 |
| `wide_fib_cairo_log5` (`log_n_rows = 5`, Cairo-default) | 4 | 70 | 14 | 7,034 | 7,208 |
| `wide_fib_cairo_defaults` (`log_n_rows = 10`, Cairo-default) | 9 | 70 | 23 | 7,054 | 7,228 |
| `wide_fib_cairo_log14` (`log_n_rows = 14`, Cairo-default) | 13 | 70 | 31 | 7,070 | 7,244 |

Step-order and payload invariants (Review I fixes):
- Every read from `payload` checks `payload.len() == plan.payload_len()` (`InvalidPayloadLength`, code `18`) and `index < plan.n_steps()` (`InvalidStepIndex`, code `17`).
- Every step checks `index == next_step` before dispatch (`StepOutOfOrder { expected, got }`, code `21`) and advances `next_step` to `index + 1` only on `Ok`, as its final write.
- Step 0 scans the whole payload (`u64`-chunked `is_all_zero`, adding `+4,664` CU at log 10 and `+4,675` CU at log 14) and returns `SplitStateCorrupt` (code `20`) if any byte is non-zero. Starting from an all-zero payload, any sequence of `step` calls returning `Ok(Some(Verdict))` ran every step `0..n_steps` exactly once in order.
- `read_trace_positions` and `read_cur_layer_state` require strictly increasing positions inside `0..2^log_domain_size` (`SplitStateCorrupt` otherwise). `read_oods_point` requires `x^2 + y^2 == 1` and `(x.1, y.1) != (0, 0)` (`SplitStateCorrupt` otherwise). `Plan` fields are private (`compile_fail` doctest) and only `FriTailAndLast` constructs `Some(Verdict)`.

## 3. Plan schedule and D9 adjustment

Initial measurement with D9's proposed `ANSWERS_BATCH_ROWS = 18` (4 batches, 21 steps at log 10 and 29 steps at log 14, `aten_profile.so` SHA-256 `997a370e6c983d0601ab508144c2b1a3db0da212e2b834a54d08fdf4d822dc3c`) showed `AnswersBatch(0..+18)` taking **1,275,824 CU** at log 14 (`1,275,594` CU at log 10), exceeding D9's 1,200,000 CU ceiling.

Cause: each `AnswersBatch` step pays ~477k CU of fixed per-batch work (calling `build_sample_batches`, rehydrating 108 stored `(a, b, c)` triples from `payload` with canonical checks, and slicing 108 columns of `queried_values`), plus ~44.4k CU per evaluated row. Following D9's split rule, `ANSWERS_BATCH_ROWS` was reduced from `18` to `12` (6 batches: `12, 12, 12, 12, 12, 10`), and `read_queried_values_row_slice` was flattened to a single row-major `Vec<BaseField>`. After the Review I hardening (`next_step` check/write, position monotonicity, and `oods_point` circle check), the peak `AnswersBatch` step is **1,036,182 CU** (`log 10`) / **1,035,408 CU** (`log 14`) / **1,038,286 CU** (`log 5`).

## 4. Host tests and bite checks

Command: `cargo test --locked --release -p aten-verifier -j 1` (under `flock` and `prlimit --as=1800000000 --`).
Result: **36 unit tests passed, 5 compile-fail doctests passed, 0 warnings** in `aten-verifier`.

### Original 0.4c bite checks

1. **Test 2 (`split_test_2_sample_points_equal_upstream_mask_points`)**: shifted column 0 in `WideFibonacciStatement::sample_points` by one coset step -> `assertion left == right failed: mismatch at log_n_rows=4`.
2. **Test 3a (`split_test_3_answers_batch_loop_matches_fri_answers`)**: skipped row 0 in `exec_answers_batch` -> `assertion left == right failed: small batch_size=1 mismatch`.
3. **Test 3b (`split_test_3_answers_batch_loop_matches_fri_answers`)**: swapped rows 0 and 1 in `exec_answers_batch` -> `assertion left == right failed: small batch_size=18 mismatch`.
4. **Test 3c (`split_test_3_answers_batch_loop_matches_fri_answers`)**: removed `if cursor != start` -> `assertion failed: matches!(exec_answers_batch(...), Err(VerifierError::SplitStateCorrupt))`.
5. **Test 4 (`split_test_4_layer_halves_match_upstream_and_block_unverified_fold`)**: removed `if read_u8(payload, OFF_FRI_VERIFIED_LAYER)? != 1` -> `assertion failed: matches!(step(&p, idx + 1, bytes, &mut skipped), Err(VerifierError::SplitStateCorrupt))`.
6. **Test 5 (`split_test_5_last_step_rejects_short_or_long_carried_lengths`)**: removed carried length/position checks before `decommit_last_layer` -> `assertion failed: matches!(step(&p, last_idx, bytes, &mut short_payload), Err(VerifierError::CarriedLengthMismatch { .. }))`.

### Review I bite checks (each applied temporarily, verified to fail with exit 101, then restored)

7. **Review I Finding 1 (remove `if index != expected_step` counter check in `step_inner`)**:
   - `review_i_astra_repro_1_skip_merkle_tree1_rejected`: panicked at `split.rs:2849:13`: `step 3 after skipping step 2 returned Ok(None)`.
   - `review_i_astra_repro_2_rewind_answers_before_inner_fold_rejected`: panicked at `split.rs:2889:9`: `assertion failed: matches!(step(&p, 4, bytes, &mut payload), Err(VerifierError::StepOutOfOrder { expected: 14, got: 4 }))`.
   - `review_i_model_test_20000_random_step_sequences`: panicked at `split.rs:3119:25`: `assertion left == right failed: trial 0 (valid_log5): Some(Verdict) without exact in-order 0..n_steps (seq=[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 13, 0])`.
8. **Review I Finding 2a (remove `pos >= domain_size || (i > 0 && pos <= prev)` guard)**:
   - `review_i_corrupt_payload_duplicate_positions_and_zero_oods_point`: panicked at `vendor/stwo/src/core/vcs_lifted/verifier.rs:146:21`: `assertion left == right failed` (upstream duplicate-position assertion).
9. **Review I Finding 2b (remove `oods_point` unit-circle / non-CM31 guard in `read_oods_point`)**:
   - `review_i_corrupt_payload_duplicate_positions_and_zero_oods_point`: panicked at `vendor/stwo/src/core/fields/cm31.rs:66:9`: `0 has no inverse` (zero denominator in `CM31::batch_inverse`). With the 2-line guard in `read_oods_point`, zeroing bytes `72..104` returns `Err(VerifierError::SplitStateCorrupt)`.
10. **Review I Finding 3 (delete ONLY `fri_verifier.decommit_last_layer(cur_queries, cur_evals).map_err(VerificationError::from)?;`)**:
   - Confirmed Astra's observation: all 6 old host tests (`split_test_1..6`) still passed (`6 passed; 0 failed`).
   - All 3 new final-FRI tests failed (`0 passed; 3 failed`, exit 101):
     - `review_i_final_fri_comparison_rejects_tampered_eval_and_last_poly`: panicked at `split.rs:3249:9`: `tampered carried eval must trigger LastLayerEvaluationsInvalid, got Ok(())`.
     - `split_and_verify_reject_bad_last_layer_fixture_at_final_step`: panicked at `split.rs:3343:9`: `assertion failed: matches!(step(&p, last_idx, bytes, &mut pl_soft), Err(...LastLayerEvaluationsInvalid))` (returned `Ok(Some(Verdict))`).
     - `review_i_model_test_20000_random_step_sequences`: panicked at `split.rs:3026:13`: `assertion left == right failed: bad_last_layer_step13 in-order fail step: left: None, right: Some(13)`.

## 5. LiteSVM split-step measurements (256 KiB heap frame)

Build: `aten_profile.so` (`708,144` B, default release profile, SHA-256 `121ee6c61a9472a60f6d16a704195d38ed8fd959b3780ca45dad3a2ac96ccff9`), tag `20` calling the real `aten_verifier::split::step_syscall`. Test: `vm_profile_real_split_steps_0_4c` in `tests/vm-tests/tests/aten_vm.rs`. Every step asserts its exact `Custom(...)` error code, a non-zero `aten-profile heap:` log line, and `tx_cu <= 1,200,000`.

### Peak summary across all four inputs

| Input | Steps | Total CU | Largest step (CU) | Peak heap bump (B) |
|---|---:|---:|---|---:|
| 1. `wide_fib_cairo_defaults` (`log 10`, valid, 72,220 B) | 23 | 15,536,376 | step 7 `AnswersBatch(24..+12)`: **1,036,182** | 86,400 |
| 2. `wide_fib_cairo_log14` (`log 14`, valid, 147,516 B) | 31 | 21,713,369 | step 7 `AnswersBatch(24..+12)`: **1,035,408** | 96,352 |
| 3. `malformed_log14_max_witnesses` (`log 14`, 644,028 B) | 31 | n/a | step 7 `AnswersBatch(24..+12)`: **1,035,408** | 190,496 |
| 4. `adversarial_log14_injected_positions` (`log 14`, 645,948 B) | 22 Merkle+FRI | n/a | step 2 `MerkleTree1`: **947,667** | 190,496 |

### Table 1: `wide_fib_cairo_defaults` (`log_n_rows = 10`, 23 steps, payload 7,054 B)

| Step | Kind | TX CU | Peak bump (B) | Peak live (B) | Allocs | Outcome |
|---:|---|---:|---:|---:|---:|---|
| 0 | `WalkAndTranscript` | 437,268 | 17,072 | 16,672 | 587 | `Custom(99)` |
| 1 | `OodsCheck` | 534,138 | 16,464 | 16,208 | 638 | `Custom(99)` |
| 2 | `MerkleTree1` | 812,012 | 86,400 | 81,408 | 716 | `Custom(99)` |
| 3 | `MerkleTrees0And2` | 653,510 | 38,624 | 31,136 | 1,035 | `Custom(99)` |
| 4 | `AnswersSetup` | 798,986 | 63,664 | 60,832 | 878 | `Custom(99)` |
| 5 | `AnswersBatch(0..+12)` | 1,035,108 | 58,096 | 55,232 | 805 | `Custom(99)` |
| 6 | `AnswersBatch(12..+12)` | 1,035,437 | 58,096 | 55,232 | 805 | `Custom(99)` |
| 7 | `AnswersBatch(24..+12)` | 1,036,182 | 58,096 | 55,232 | 805 | `Custom(99)` |
| 8 | `AnswersBatch(36..+12)` | 1,034,339 | 58,096 | 55,232 | 805 | `Custom(99)` |
| 9 | `AnswersBatch(48..+12)` | 1,035,066 | 58,096 | 55,232 | 805 | `Custom(99)` |
| 10 | `AnswersBatch(60..+10)` | 897,638 | 58,096 | 55,232 | 796 | `Custom(99)` |
| 11 | `FriFirstVerify` | 467,063 | 68,032 | 59,264 | 464 | `Custom(99)` |
| 12 | `FriFirstFold` | 827,133 | 22,304 | 21,200 | 190 | `Custom(99)` |
| 13 | `FriInnerVerify(0)` | 435,175 | 44,704 | 40,768 | 440 | `Custom(99)` |
| 14 | `FriInnerFold(0)` | 745,496 | 18,032 | 17,296 | 118 | `Custom(99)` |
| 15 | `FriInnerVerify(1)` | 392,813 | 41,056 | 38,064 | 410 | `Custom(99)` |
| 16 | `FriInnerFold(1)` | 691,946 | 17,424 | 16,560 | 113 | `Custom(99)` |
| 17 | `FriInnerVerify(2)` | 327,951 | 38,656 | 32,752 | 369 | `Custom(99)` |
| 18 | `FriInnerFold(2)` | 607,230 | 16,512 | 15,712 | 106 | `Custom(99)` |
| 19 | `FriInnerCombined(3..4)` | 654,189 | 31,552 | 28,736 | 311 | `Custom(99)` |
| 20 | `FriInnerCombined(4..5)` | 460,349 | 22,080 | 19,376 | 236 | `Custom(99)` |
| 21 | `FriInnerCombined(5..7)` | 392,456 | 13,824 | 12,992 | 238 | `Custom(99)` |
| 22 | `FriTailAndLast(7..9)` | 224,891 | 8,224 | 7,840 | 182 | `Custom(99)` |

### Table 2: `log_n_rows = 14` (31 steps, payload 7,070 B) across valid, malformed max-witness, and adversarial positions

| Step | Kind | Valid CU | Valid heap (B) | Malformed CU | Malformed heap (B) | Adversarial CU | Adversarial heap (B) |
|---:|---|---:|---:|---:|---:|---:|---:|
| 0 | `WalkAndTranscript` | 450,410 | 17,456 | 450,410 | 17,456 | - | - |
| 1 | `OodsCheck` | 544,806 | 16,464 | 544,806 | 16,464 | - | - |
| 2 | `MerkleTree1` | 919,347 | 96,352 | 932,961 (`C4`) | 111,840 | **947,667** (`C4`) | 111,840 |
| 3 | `MerkleTrees0And2` | 757,792 | 56,384 | 771,389 (`C4`) | 71,872 | 786,095 (`C4`) | 71,872 |
| 4 | `AnswersSetup` | 798,896 | 63,664 | 798,896 | 63,664 | - | - |
| 5 | `AnswersBatch(0..+12)` | 1,035,097 | 58,096 | 1,035,097 | 58,096 | - | - |
| 6 | `AnswersBatch(12..+12)` | 1,034,125 | 58,096 | 1,034,125 | 58,096 | - | - |
| 7 | `AnswersBatch(24..+12)` | **1,035,408** | 58,096 | **1,035,408** | 58,096 | - | - |
| 8 | `AnswersBatch(36..+12)` | 1,034,978 | 58,096 | 1,034,978 | 58,096 | - | - |
| 9 | `AnswersBatch(48..+12)` | 1,034,083 | 58,096 | 1,034,083 | 58,096 | - | - |
| 10 | `AnswersBatch(60..+10)` | 945,054 | 58,096 | 945,054 | 58,096 | - | - |
| 11 | `FriFirstVerify` | 589,368 | 87,840 | 632,554 (`C4`) | **190,496** | 650,333 (`C4`) | **190,496** |
| 12 | `FriFirstFold` | 897,728 | 22,416 | 897,728 | 22,416 | 894,595 | 22,416 |
| 13 | `FriInnerVerify(0)` | 566,266 | 69,760 | 607,709 (`C4`) | 118,848 | 622,126 (`C4`) | 118,848 |
| 14 | `FriInnerFold(0)` | 838,643 | 22,416 | 838,643 | 22,416 | 834,370 | 22,416 |
| 15 | `FriInnerVerify(1)` | 533,903 | 63,072 | 573,475 (`C4`) | 109,856 | 596,043 (`C4`) | 114,368 |
| 16 | `FriInnerFold(1)` | 818,982 | 22,336 | 818,982 | 22,336 | 828,793 | 22,416 |
| 17 | `FriInnerVerify(2)` | 507,384 | 60,896 | 545,110 (`C4`) | 105,408 | 567,521 (`C4`) | 109,888 |
| 18 | `FriInnerFold(2)` | 815,571 | 22,336 | 815,571 | 22,336 | 823,842 | 22,416 |
| 19 | `FriInnerVerify(3)` | 478,153 | 62,496 | 513,972 (`C4`) | 104,672 | 542,924 (`C4`) | 105,408 |
| 20 | `FriInnerFold(3)` | 798,289 | 22,336 | 798,289 | 22,336 | 818,719 | 22,416 |
| 21 | `FriInnerVerify(4)` | 462,991 | 60,288 | 496,938 (`C4`) | 100,160 | 515,124 (`C4`) | 100,928 |
| 22 | `FriInnerFold(4)` | 788,996 | 22,336 | 788,996 | 22,336 | 813,451 | 22,416 |
| 23 | `FriInnerVerify(5)` | 411,537 | 42,368 | 443,291 (`C4`) | 79,552 | 487,240 (`C4`) | 96,448 |
| 24 | `FriInnerFold(5)` | 720,091 | 17,856 | 720,091 | 17,856 | 808,182 | 22,416 |
| 25 | `FriInnerVerify(6)` | 342,530 | 39,808 | 371,953 (`C4`) | 74,112 | 458,659 (`C4`) | 91,968 |
| 26 | `FriInnerFold(6)` | 652,780 | 17,088 | 652,780 | 17,088 | 803,053 | 22,416 |
| 27 | `FriInnerCombined(7..8)` | 703,711 | 32,352 | 305,200 (`C4`) | 93,920 | 405,015 (`C4`) | 102,688 |
| 28 | `FriInnerCombined(8..9)` | 488,417 | 21,888 | 229,096 (`C4`) | 75,424 | 236,455 (`C4`) | 74,864 |
| 29 | `FriInnerCombined(9..11)` | 408,762 | 13,280 | 168,627 (`C4`) | 77,024 | 169,264 (`C4`) | 76,192 |
| 30 | `FriTailAndLast(11..13)` | 299,271 | 9,648 | 129,833 (`C4`) | 44,544 | 111,177 (`C4`) | 32,112 |

(`C4` denotes `Custom(4)` `VerificationError`; unmarked steps returned `Custom(99)` `ERR_PROFILE_ONLY`.)

### Table 3: Measured justification of every FRI split and grouping threshold in `split::build_plan`

Every threshold in `crates/aten-verifier/src/split.rs` (`build_plan`) is justified directly by LiteSVM measurements (`vm_profile_fri_threshold_boundaries_0_4c` and `vm_profile_real_split_steps_0_4c`, `aten_profile.so` SHA-256 `121ee6c61a9472a60f6d16a704195d38ed8fd959b3780ca45dad3a2ac96ccff9`, 256 KiB heap). For the combined-step boundary checks (`L <= 7`), the test builds valid `Keccak256MerkleHasher` roots over all `2^L` leaves so BOTH Merkle verification AND full `fold_circle` / `fold_line` execute to completion (`Custom(99)`).

| Threshold in `build_plan` | Boundary input tested | Measured TX CU | Peak heap (B) | Why this threshold |
|---|---|---:|---:|---|
| `n_queries <= 16` (all inner layers in `FriTailAndLast`) | `wide_fib_small` (`n_queries = 3`), whole FRI decommit (`after_fri_decommit`) | 101,450 | 77,616 (whole proof) | All FRI layers combined stay far under 1.0M CU for small test parameters (`n_queries = 3`). |
| `trace_log_size >= 8` (split `FriFirstVerify` + `FriFirstFold`) | `log 14` (`L = 15`, 70 subsets): verify `650,333` + fold `894,595` | 650,333 / 894,595 | 190,496 / 22,416 | Unsplit verify + fold exceeds 1.4M CU (and at `L = 8` with 70 cosets, fold_circle + Merkle verify exceeds 1.2M CU). Splitting keeps both halves under 900k CU. |
| `trace_log_size <= 7` (`FriFirstVerifyAndFold` combined) | `log 6` (`L = 7`, **64/64 cosets**, 128 leaves, full verify + `fold_circle`) | **1,040,104** | 38,208 | Mathematical worst case at `L = 7` (100% of cosets) fits under D9's 1.2M CU ceiling with 359k CU headroom below 1.4M. At `L = 6` (`wide_fib_cairo_log5`, real fixture), `FriFirstVerifyAndFold` takes 510,777 CU (`19,808` B heap). |
| `layer_log_size >= 8` (split `FriInnerVerify` + `FriInnerFold`) | `log 14` `inner_6` (`L = 8`, **70 subsets**): verify `458,659` + fold `803,053` | 458,659 / 803,053 | 91,968 / 22,416 | At `L = 8`, 70 distinct cosets fit in 128 cosets; sum of halves is 1,261,712 CU (even minus one ~60k commit replay, right at D9's 1.2M ceiling). Splitting keeps both halves <= 804k CU. |
| `layer_log_size == 7` (1 layer `FriInnerCombined`) | `log 14` `inner_7` (`L = 7`, **64/64 cosets**, 128 leaves, full verify + `fold_line`) | **1,009,456** | 39,904 | Mathematical worst case at `L = 7` (all 64 cosets) fits under 1.2M CU as one combined step (703,711 CU on valid `log 14`). Cannot pair with `L = 6` (`+526,385` CU would exceed 1.4M). |
| `layer_log_size == 6` (1 layer `FriInnerCombined`) | `log 14` `inner_8` (`L = 6`, **32/32 cosets**, 64 leaves, full verify + `fold_line`) | **526,385** | 21,040 | Mathematical worst case at `L = 6` fits with 673k CU headroom below 1.2M (488,417 CU on valid `log 14`). Kept separate from `L = 5..4` for margin under 1.0M. |
| `layer_log_size in 4..=5` (2 layers `FriInnerCombined`) | `log 14` `inner_9..11` (`L = 5, 4`, **16/16 + 8/8 cosets**, 32 + 16 leaves, both pass Merkle + fold) | **409,731** | 14,080 | Mathematical worst case across both layers combined stays under 410k CU (400,843 CU on real `wide_fib_cairo_log5`). |
| `layer_log_size <= 3` (`FriTailAndLast`) | `log 14` `inner_11..13` + `decommit_last_layer` (`L = 3, 2`, **4/4 + 2/2 cosets**, 8 + 4 + 2 leaves) | **303,251** | 9,648 | Mathematical worst case for tail layers plus last-layer check stays under 304k CU (161,464 CU on real `wide_fib_cairo_log5`). |

On real `wide_fib_cairo_log5` (`log_n_rows = 5`, `trace_log_size = 6`, `q = 42` distinct queries, 14 steps), `AnswersBatch(12..+12)` is the largest step at **1,038,286 CU** (`57,728` B heap), steps 9 and 10 (`start >= q` no-op batches) take 10,962 CU (`2,016` B heap), `FriFirstVerifyAndFold` takes 510,777 CU, `FriInnerCombined(0..2)` takes 400,843 CU, and `FriTailAndLast(2..4)` takes 161,464 CU.

## 6. Corpus differential gate (`testkit/tests/split_gate.rs`)

Command: `cargo test --locked --release --test split_gate -j 1 -- --nocapture --test-threads=1` in `testkit/` under `flock` and `prlimit --as=1800000000 --` (69.17 s for the full D8 corpus; zero count drift after Review I fixes).

| Suite | Total mutants | Applicable | N/A | Split accepts | Split panics | Outcome mismatches | Differing error codes |
|---|---:|---:|---:|---:|---:|---:|---:|
| `named` | 12 | 7 | 5 | 0 | 0 | 0 | 0 |
| `corpus` | 10,525 | 10,498 | 27 | 0 | 0 | 0 | 0 |
| `coverage` | 2,585 | 2,567 | 18 | 0 | 0 | 0 | 0 |
| `flips-small` | 46,560 | 46,560 | 0 | 0 | 0 | 0 | 0 |
| `flips-cairo-log5` | 190,304 | 190,304 | 0 | 0 | 0 | 0 | 0 |
| **Total** | **249,986** | **249,936** | **50** | **0** | **0** | **0** | **0** |

In addition, `split_accepts_base_and_over_budget_fixtures` verified that `split` accepts all 3 `BASE` fixtures plus `OVER_BUDGET` (`wide_fib_cairo_log14`, 147,516 B, where one-tx `verify` returns `16 AllocBudgetExceeded`), `false_statement_fixtures_are_rejected_at_oods` passed, `bad_last_layer_fixtures_are_rejected_at_final_comparison` passed, and all 7 tests in `testkit/tests/corpus.rs` passed with zero count drift.

## 7. False-statement fixture (`wide_fib_cairo_log5_false`)

- Generated by `tools/gen-fixture --preset cairo-log5 --name wide_fib_cairo_log5_false --break-constraint` (`tests/fixtures/wide_fib_cairo_log5_false.bincode`, 24,348 B, `log_n_rows = 5`, Cairo-default 96-bit parameters, real transcript binding, real 16-bit OODS PoW and 26-bit FRI PoW grinding).
- Implementation: every field and method used by `stwo::prover::prove_ex` (`vendor/stwo/src/prover/mod.rs:39-135`) is public, so `tools/gen-fixture/src/main.rs` defines `prove_without_self_check` without the prover self-check. `vendor/stwo` remained byte-identical (verified by `scripts/check-upstream-patch.sh`).
- Trace edit: `col[99]` at row 0 incremented by `+1`, breaking only the final recurrence constraint in row 0. Registered in `testkit/src/lib.rs` under `FALSE_STATEMENTS`.

| Verifier | Outcome | Exact check / step |
|---|---|---|
| Raw upstream (`stwo::core::verifier::verify`) | Rejected | `VerificationError::OodsNotMatching` |
| Sound core (`aten_verifier::verify` / `verify_syscall`) | Rejected | `4 Verify(OodsNotMatching)` |
| Split verifier (`aten_verifier::split::step` / `step_syscall`) | Rejected | Step 0 (`WalkAndTranscript`) passes (`Ok(None)`); **Step 1 (`OodsCheck`)** rejects with `4 Verify(OodsNotMatching)` |
| LiteSVM VM (`aten_profile.so` tag 20 & tag 3) | Rejected | Tag 20 Step 0 passes (`Custom(99)`, 406,687 CU, 16,528 B heap); **Tag 20 Step 1 (`OodsCheck`)** rejects with `Custom(4)` (`DEEP-ALI failure`, 520,849 CU, 16,352 B heap); Tag 3 full-proof rejects with `Custom(4)` (`DEEP-ALI failure`, 1,550,845 CU) |

## 8. Bad-last-layer fixture (`wide_fib_cairo_log5_bad_last_layer`, Review I item 3b)

- Generated by `tools/gen-fixture --preset cairo-log5 --name wide_fib_cairo_log5_bad_last_layer --break-last-layer` (`tests/fixtures/wide_fib_cairo_log5_bad_last_layer.bincode`, 24,092 B, `log_n_rows = 5`, Cairo-default 96-bit parameters, real transcript binding, real 16-bit OODS PoW and 26-bit FRI PoW grinding).
- Implementation: `prove_with_bad_last_layer` in `tools/gen-fixture/src/main.rs` uses only public `stwo` prover building blocks (`CommitmentSchemeProver`, `compute_fri_quotients`, `MerkleProverLifted`, `FriOps`, `LineEvaluation`, `GrindOps`, `draw_queries`) with zero edits to `vendor/stwo`. It runs the honest trace, OODS, and FRI first/inner commits, adds `+1` to `last_layer_poly` coeff 0 BEFORE mixing `last_layer_poly` into the channel and grinding FRI PoW, and then decommits every Merkle tree and FRI layer honestly on the resulting queries.
- Registered in `testkit/src/lib.rs` under `BAD_LAST_LAYER`.

| Verifier | Outcome | Exact check / step |
|---|---|---|
| Raw upstream (`stwo::core::verifier::verify`) | Rejected | `VerificationError::Fri(FriVerificationError::LastLayerEvaluationsInvalid)` |
| Sound core (`aten_verifier::verify` / `verify_syscall`) | Rejected | `4 Verify(Fri(LastLayerEvaluationsInvalid))` |
| Split verifier (`aten_verifier::split::step` / `step_syscall`) | Rejected | Steps `0..13` all pass (`Ok(None)`); **Step 13 (`FriTailAndLast`)** rejects with `4 Verify(Fri(LastLayerEvaluationsInvalid))` |
| LiteSVM VM (`aten_profile.so` tag 20, tag 3, and `aten.so` tag 0) | Rejected | Tag 20 steps `0..13` all return `Custom(99)`; **Tag 20 Step 13 (`FriTailAndLast`)** rejects with `Custom(4)` (`evaluations in the last layer are invalid`, 146,325 CU, 5,392 B heap); Tag 3 full-proof rejects with `Custom(4)` (`evaluations in the last layer are invalid`, 5,125,529 CU); `aten.so` tag 0 rejects with `Custom(4)` (4,882,257 CU) |

## 9. Findings against D9

1. **`AnswersBatch` batch size (18 -> 12)**: D9 estimated ~720k CU per 18-row batch (4 batches, 21 steps at log 10, 29 at log 14). On real SBF code, 18 rows took 1,275,824 CU (> 1,200,000 CU ceiling) because each batch pays ~477k CU of fixed setup plus ~44.4k CU/row. Splitting to 12 rows (6 batches, 23 steps at log 10, 31 at log 14) brought peak CU to 1,036,182 (`log 10`) / 1,035,408 (`log 14`) / 1,038,286 (`log 5`) including Review I hardening.
2. **FRI inner layer 6 at `log 14` (`layer_log_size = 8`)**: an adversarial 70-distinct-subset input forces 70 subsets even at `inner_6` (`layer_log_size = 8`), where fold alone takes 803,053 CU and verify takes 458,659 CU (~1.26M combined). Splitting every layer with `layer_log_size >= 8` (including `inner_6` at `log 14`) keeps both halves under 804k CU.
3. **Zero differing error codes on the D8 corpus**: all 249,936 applicable mutants produce identical numeric error codes across `verify` and `split` (only the separate `OVER_BUDGET` fixture `wide_fib_cairo_log14` differs: `16` on `verify`, accepted on `split`).

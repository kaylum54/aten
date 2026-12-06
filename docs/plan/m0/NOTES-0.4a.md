# Notes 0.4a: split-verification measurements and visibility patch

Date: 6 December 2026
Branch: `t3/s-two-vm-spike`
Pinned upstream: `starkware-libs/proving@303c0167b2cfaab57d1e4eb9e22bb76b605a6e28` (`stwo 2.4.0`)

## Part 1: follow-ups from step 0.2

### 1. Statement size (D7)

Lowered `WIDE_FIB_MAX_LOG_N_ROWS` from `20` to `14` in `crates/aten-verifier/src/statement.rs` with a comment referencing `DECISIONS.md` D7. Updated unit test `statement_bounds_enforced` (`14` -> `Ok`, `15` -> `Err(InvalidStatement)`) and VM test `rule_invalid_statement_15` (`Custom(5)`).

Measurement note on D7's one-tx budget: a freshly generated valid `wide_fib_cairo_log14.bincode` (`147,516` bytes, 70 distinct queries, 96-bit security, passes raw upstream `stwo::core::verifier::verify`) has `decode_alloc_bytes = 147,800` B, which is 344 bytes above `MAX_DECODE_ALLOC_BYTES = 147,456` B (`144 KiB`). The one-transaction path (`verify_syscall` and `walk_one_tx`) therefore returns `AllocBudgetExceeded { alloc_bytes: 147800, max: 147456 }` (`Custom(16)`) on this valid `log_n_rows = 14` proof, matching D7's rule ("A valid proof above the budget gets the budget error, natively as well"). The split path performs no full decode and verifies this proof cleanly.

### 2. Proof of a false statement

Added `--break-constraint` to `tools/gen-fixture/src/main.rs`, which adds `1` to `trace[99]` at row 0 so exactly one WideFibonacci recurrence constraint fails in one row while all other rows and columns remain consistent.

Running the unmodified upstream prover (`stwo::prover::prove`) with `--preset small --break-constraint` failed before returning a proof:

- Returned error: `Err(ProvingError::ConstraintsNotSatisfied)`
- Exact upstream location: `crates/stwo/src/prover/mod.rs:123-132` (at commit `303c0167b2cfaab57d1e4eb9e22bb76b605a6e28`), where `prove_ex` compares `proof.extract_composition_oods_eval(oods_point, max_log_degree_bound)` against `components.eval_composition_polynomial_at_point(...)` right before returning `Ok(ExtendedStarkProof)` and aborts with `Err(ProvingError::ConstraintsNotSatisfied)` on mismatch.

Per `BRIEF-0.4a-measure.md`, this item stops here and no existing fixtures were renamed or regenerated.

## Part 2: vendored `stwo` with visibility-only patch (D6)

- Vendored crate: `vendor/stwo/` (exact copy of upstream `crates/stwo`), wired via `[patch."https://github.com/starkware-libs/proving"]` in root `Cargo.toml`, `tests/vm-tests/Cargo.toml`, and `tools/gen-fixture/Cargo.toml`.
- Confirmed via `cargo tree -p aten-verifier -i stwo`: both `aten-verifier` and `stwo-constraint-framework` resolve to the single vendored `vendor/stwo` crate.
- Patch file: `patches/stwo-visibility.patch` (`273` lines total, 3 files changed):
  - `src/core/proof.rs`: **1** visibility line (`pub(crate)` -> `pub` on `StarkProof::extract_composition_oods_eval`, line 27).
  - `src/core/fri.rs`: **32** visibility lines (`pub ` added on `FriVerifier` fields, `FriVerifier::decommit_last_layer`, `FriFirstLayerVerifier` struct/fields/`verify`, `FriInnerLayerVerifier` struct/fields/`verify_and_fold`, `compute_decommitment_positions_and_rebuild_evals`, `build_merkle_verification_inputs`, `InsufficientWitnessError`, and `SparseEvaluation` struct/fields/`new`/`fold_line`/`fold_circle`).
  - `Cargo.toml`: **29** manifest lines resolving upstream `.workspace = true` fields to the exact pinned values from upstream root `Cargo.toml`.
- Total: **33** `.rs` visibility lines and **29** manifest lines (listed in `docs/UPSTREAM-PATCHES.md`).
- Verification script: `scripts/check-upstream-patch.sh`, invoked first from `scripts/ci-program.sh`. Passes against live `https://github.com/starkware-libs/proving` at commit `303c0167b2cfaab57d1e4eb9e22bb76b605a6e28`:
  ```
  OK: vendor/stwo matches pinned upstream (3 files changed: Cargo.toml, src/core/fri.rs, src/core/proof.rs; 33 visibility lines in .rs, 29 lines in Cargo.toml).
  ```

### Bite checks on `scripts/check-upstream-patch.sh`

Each mutation was applied to a temporary copy of `vendor/stwo` AND reflected into a matching temporary patch file (so byte-for-byte equality held, testing the visibility validator itself), plus a fourth test checking unpatched vendor drift:

1. **Change a literal inside an attribute** (`feature = "prover"` -> `feature = "pubprover"` at `src/core/fri.rs:832`, Astra finding 2):
   - Exit code `1`:
     `ERROR: non-visibility change at src/core/fri.rs:832`
2. **Change a body line** (`!=` -> `==` at `src/core/fri.rs:331` inside `decommit_last_layer`):
   - Exit code `1`:
     `ERROR: forbidden change inside function body, attribute, comment, or string at src/core/fri.rs:331`
3. **Add a line** (`// injected line` prepended to `src/core/fri.rs`):
   - Exit code `1`:
     `ERROR: patch adds or deletes lines in src/core/fri.rs (-0/+1); only 1-to-1 visibility edits allowed`
4. **Unpatched drift in `vendor/stwo`** (body edit without updating patch):
   - Exit code `1`:
     `ERROR: byte mismatch between patched upstream and vendor/stwo in src/core/fri.rs`

All existing host tests (`aten-verifier`: 23 unit + 4 compile-fail doctests), SBF builds (`aten.so` 441,360 B, 9 ELF sections; `aten_profile.so`, 9 ELF sections), and all 10 LiteSVM VM tests (including 226/226 differential mutants) passed unchanged on the vendored copy.

## Part 3: split-step profiling in LiteSVM (syscall hasher)

All measurements were collected in LiteSVM (`vm_profile_split_steps_0_4a` in `tests/vm-tests/tests/aten_vm.rs`) using `aten_profile.so` (`625,984` B, 9 ELF sections, `SolanaKeccak256MerkleChannel`, 256 KiB heap frame). Each step ran in its own fresh Solana transaction with zero-copy carried context (`SplitStepCtx`, 0 heap bytes before step start) and read only the proof slice owned by that step. `aten-profile` returns `Custom(99)` (`ERR_PROFILE_ONLY`) on completion and never produces a verdict.

### Three measured inputs

1. **`wide_fib_cairo_defaults`** (`log_n_rows = 10`, valid): `72,220` B, 69 distinct queries, 9 FRI inner layers. Passes `verify_syscall` and `walk_one_tx`.
2. **`wide_fib_cairo_log14`** (`log_n_rows = 14`, valid): `147,516` B, 70 distinct queries, 13 FRI inner layers. Passes upstream `verify` and `walk_split_no_budget`; rejected by `walk_one_tx` with `Custom(16)` (`decode_alloc_bytes = 147,800 > 147,456`).
3. **`malformed_log14_max_witnesses`** (`log_n_rows = 14`, malformed): `644,028` B (`<= max_proof_bytes = 657,664` B). Built from valid `wide_fib_cairo_log14` by keeping valid commitments, PoW nonces, sampled values, queried values, and exact `fri_witness` lengths (so every Merkle tree and FRI layer executes its full witness clone and full Merkle hashing loop before rejecting at `WitnessTooLong` -> `Custom(4)`), while padding every hash witness to the walk's per-layer upper bound:
   - `decommitments[1]` and `[2]`: `70 * 15 = 1,050` hashes (`33,600` B each)
   - `fri_proof.first_layer.decommitment`: `70 * 2 * 15 = 2,100` hashes (`67,200` B -> `134,400` B cloned at `fri.rs:541`)
   - `fri_proof.inner_layers[k].decommitment`: `70 * 2 * (14 - k)` hashes (`1,960` hashes = `62,720` B at `k = 0`, down to `280` hashes at `k = 12`).
   - Also tested `mal_onetx_first` (`110,908` B, `decode_alloc_bytes = 114,984` B <= `147,456` B): only `first_layer` padded to `2,100` hashes (`67,200` B) with other witnesses empty. It is admitted by `walk_one_tx` (`112,734` CU, `Custom(99)`) and produces the exact same `fri_first_layer` peak (`631,672` CU, `peak_bump = 190,272` B, `Custom(4)`).

### Measured compute units and heap peak (all three inputs)

Columns show total transaction compute units (`tx_cu`) and bump-allocator peak bytes (`peak_bump`) in a 256 KiB frame. On malformed Merkle/FRI layers, `outcome` is `Custom(4)` (`VerificationError`); all other rows returned `Custom(99)` except `walk_one_tx` on `log14` (`Custom(16)`).

| Step | `cairo_defaults` (log10) CU | log10 `peak_bump` (B) | `cairo_log14` (valid) CU | log14 `peak_bump` (B) | `malformed_log14` CU | mal `peak_bump` (B) |
|---|---:|---:|---:|---:|---:|---:|
| `walk_one_tx` | 103,438 | 1,360 | 107,047 (C16) | 1,360 | 95,565 (C16) | 1,360 |
| `walk_split_no_budget` | 70,507 | 1,360 | 78,555 | 1,360 | 78,555 | 1,360 |
| `transcript` | 323,582 | 16,752 | 328,420 | 17,136 | 328,420 | 17,136 |
| `oods_check` | 529,272 | 16,224 | 540,078 | 16,224 | 540,078 | 16,224 |
| `merkle_tree_0` | 10,983 | 2,096 | 11,608 | 2,096 | 11,608 | 2,096 |
| `merkle_tree_1` | 822,665 | 85,312 | 922,397 | 95,264 | 934,692 (C4) | 110,752 |
| `merkle_tree_2` | 250,733 | 37,632 | 347,561 | 55,392 | 359,838 (C4) | 70,880 |
| `fri_answers` (1 row) | **1,308,862** | 75,040 | **1,307,704** | 75,040 | **1,307,704** | 75,040 |
| `fri_answers` (10 rows) | **1,685,382** | 78,560 | **1,684,814** | 78,560 | **1,684,814** | 78,560 |
| `fri_answers` (14 rows) | **1,852,327** | 80,320 | **1,852,200** | 80,320 | **1,852,200** | 80,320 |
| `fri_commit_replay` | 34,799 | 7,840 | 38,989 | 8,224 | 38,989 | 8,224 |
| `fri_first_layer` | **1,101,498** | 67,808 | **1,274,652** | 87,616 | 631,672 (C4) | **190,272** |
| `fri_inner_0` | **1,037,455** | 49,184 | **1,250,140** | 83,136 | 604,641 (C4) | 181,312 |
| `fri_inner_1` | 952,312 | 43,776 | **1,197,981** | 74,272 | 568,152 (C4) | 167,840 |
| `fri_inner_2` | 813,401 | 39,968 | **1,183,496** | 69,856 | 553,983 (C4) | 158,880 |
| `fri_inner_3` | 625,668 | 31,328 | **1,133,981** | 69,312 | 518,064 (C4) | 153,664 |
| `fri_inner_4` | 439,601 | 21,824 | **1,091,894** | 64,928 | 482,368 (C4) | 144,672 |
| `fri_inner_5` | 259,920 | 13,568 | 988,129 | 45,248 | 435,748 (C4) | 119,616 |
| `fri_inner_6` | 156,987 | 9,520 | 859,174 | 40,992 | 363,645 (C4) | 109,600 |
| `fri_inner_7` | 97,553 | 7,840 | 665,225 | 32,128 | 292,923 (C4) | 93,728 |
| `fri_inner_8` | 68,728 | 7,840 | 468,102 | 21,664 | 225,594 (C4) | 75,232 |
| `fri_inner_9` | n/a | n/a | 276,808 | 13,024 | 153,815 (C4) | 58,720 |
| `fri_inner_10` | n/a | n/a | 161,032 | 9,312 | 108,218 (C4) | 45,216 |
| `fri_inner_11` | n/a | n/a | 101,950 | 8,224 | 81,596 (C4) | 35,168 |
| `fri_inner_12` | n/a | n/a | 72,695 | 8,224 | 65,549 (C4) | 26,208 |
| `fri_last_layer` | 41,380 | 7,840 | 45,570 | 8,224 | 45,570 | 8,224 |

### Sub-phase breakdown of the steps that exceed 1.0M CU

1. **`fri_answers` (fixed setup = `1,265,821` CU; marginal = `41,883` CU/row):**
   - `after_read`: `56,431` CU (1 row), `80,992` CU (10 rows), `91,908` CU (14 rows) -> `53,700 + 2,729 * rows` CU.
   - `after_mask_points` (`WideFibonacciComponent::new` + `Components::mask_points`): **`634,106` CU** fixed per batch (re-evaluates all 98 AIR constraints twice on every batch even though all 108 WideFibonacci columns sample only `oods_point`).
   - Inside `fri_answers`: `600,111` CU (1 row), `952,640` CU (10 rows), `1,109,110` CU (14 rows) -> **`560,957` CU** fixed setup (`build_samples_with_randomness_and_periodicity` + `ColumnSampleBatch::new_vec` + `quotient_constants`) + **`39,154` CU/row** (`accumulate_row_quotients`).
   - Transaction + `SplitStepCtx` overhead: `~17,056` CU.
2. **`fri_first_layer` (`1,274,652` CU on valid `log14`; `1,101,498` CU on valid `log10`):**
   - `replay_fri_commit` (including reading `first_layer` witnesses): `53,943` CU (`log14`) / `39,166` CU (`log10`) / `113,291` CU (`malformed_log14`, 2,100 hashes).
   - `first_layer.verify` (rebuild + Merkle verification): **`502,480` CU** (`log14`) / `402,124` CU (`log10`) / `~509K` CU (`malformed_log14`, fails at `WitnessTooLong` after full Merkle hashing; total tx `631,672` CU).
   - `fold_circle` + `queries.fold`: **`708,897` CU** (`log14`) / `651,508` CU (`log10`).
3. **`fri_inner_0..=4` (`1,091,894` to `1,250,140` CU on valid `log14`; `fri_inner_0 = 1,037,455` CU on valid `log10`):**
   - Same split as `fri_first_layer`: `verify_and_fold` runs both Merkle verification (`~450K-550K` CU, confirmed by `malformed_log14` where `fri_inner_0` runs full Merkle hashing and stops before folding at `604,641` CU) and `fold_line` (`~650K-700K` CU).

## Steps that do NOT fit under 1.0M CU as designed in `DESIGN-0.4-split.md`, and what must change

Four assumptions in `DESIGN-0.4-split.md` do not fit under 1.0M CU on SBF:

1. **Combined `S3 Merkle (trees 0, 1, 2)` (`1,084K` CU at `log10`, `1,282K` CU at `log14`):** exceeds `1.0M` CU in one transaction.
   - **Required change:** split into two steps: `merkle_tree_1` alone (`934,692` CU worst-case max) and `merkle_tree_0 + merkle_tree_2` (`~360K` CU worst-case max). No Merkle level split is needed for any trace tree at `log_n_rows <= 14`.
2. **`fri_answers` calling `components.mask_points` + `fri_answers` per batch (`1,307,704` CU for 1 row, `1,852,200` CU for 14 rows):** cannot fit under `1.0M` CU at any batch size (and 14 rows exceeds Solana's `1.4M` CU hard limit).
   - **Required change (two options, both zero upstream patches):**
     - **Option A (preferred, fewer transactions; +5.2 KiB in state account):** call upstream's already-public `build_samples_with_randomness_and_periodicity`, `ColumnSampleBatch::new_vec`, and `quotient_constants` once in a dedicated setup step (building `sample_points` directly from the statement's mask offsets instead of re-running `FrameworkComponent::new` + `mask_points`), storing the `108` precomputed `(a, b, c)` `QM31` line-coefficient triples (`108 * 48 = 5,184` B) in the state account (`~10 KiB` total). Each row batch then calls upstream's already-public `accumulate_row_quotients` at `~41.9K` CU/row (`18` rows = `~810K` CU, 4 batches for 70 rows -> 5 steps total). Estimated from the measured `39,154` + `2,729` CU/row slope; UNVERIFIED until profiled in isolation.
     - **Option B (no extra state bytes):** drop `FrameworkComponent::new` + `mask_points` (`634K` CU) in answers batches while still calling `fri_answers` directly. Setup drops to `~615K` CU, allowing **8 rows per batch** (`~950K` CU, 9 batches for 70 rows). Estimated from measured sub-phase subtraction; UNVERIFIED until profiled in isolation.
3. **Top FRI layers running Merkle verification and folding in one transaction (`fri_first_layer` = `1,274,652` CU, `fri_inner_0..=4` = `1,091,894..1,250,140` CU, and `fri_inner_5` = `988,129` CU with minimal headroom at `log14`):** exceed `1.0M` CU (though all stay under Solana's `1.4M` hard cap).
   - **Required change (no Merkle level split and no new upstream patches):** split each heavy layer (`first_layer` and `inner_0..=5` at `log14`; `first_layer` and `inner_0..=1` at `log10`) into two steps using the already-vendored public functions in `vendor/stwo/src/core/fri.rs`:
     - **Verify step:** `replay_fri_commit` + `compute_decommitment_positions_and_rebuild_evals` + witness-exhaustion check + `build_merkle_verification_inputs` + `MerkleVerifierLifted::verify` (or `first_layer.verify` for layer 0). Measured worst case: `631,672` CU (`first_layer` malformed max witness) and `604,641` CU (`inner_0` malformed max witness).
     - **Fold step:** `replay_fri_commit` (commitments only, `39K` CU) + read that layer's `fri_witness` (`<= 70` QM31s) + `compute_decommitment_positions_and_rebuild_evals` + `SparseEvaluation::fold_circle` / `fold_line` + `Queries::fold`. Measured fold portion: `708,897` CU (`first_layer`), `~650K-700K` CU (`inner_0..=5`), so total step is `~750K-800K` CU (`< 1.0M` CU) with zero extra state-account fields.
     - Note: splitting inside `MerkleVerifierLifted::verify` (`b1`/`b2` in Design §2) is NOT required at `log_n_rows <= 14`: the worst-case Merkle verification for any single tree or FRI layer is `934,692` CU (`merkle_tree_1`) and `631,672` CU (`fri_first_layer`).
4. **One-tx `MAX_DECODE_ALLOC_BYTES` (`147,456` B) vs `log_n_rows = 14`:** the fresh valid `wide_fib_cairo_log14` proof needs `147,800` B decoded (344 B over `144 KiB`), so `log_n_rows = 13` is the largest size guaranteed to pass the one-tx path at 70 queries, while `log_n_rows = 14` passes the split path.

## Proposed split schedule (every step < 1.0M CU)

The schedule is a pure function of `(statement, config)` fixed at build time. Numbers below are for the largest supported statement (`log_n_rows = 14`, 70 queries, 13 inner layers) under **Option A** for `fri_answers` (`quotient_constants` stored once in the state account) and verify/fold separation on heavy FRI layers (`first_layer`, `inner_0..=5`). Steps marked `[est]` are arithmetic combinations of measured sub-phases and remain UNVERIFIED until Step 0.4 runs them in LiteSVM.

| Step | Work | `log10` CU | `log14` worst-case CU | Justification |
|---|---|---:|---:|---|
| S0 | `walk_split` + `transcript` (P1, P2, P3, P5, P6, exact `q` check) | ~394K [est] | ~407K [est] | `78,555 + 328,420 = 406,975` |
| S1 | `oods_check` (P4) | 529,272 | 540,078 | Measured directly |
| S2 | `merkle_tree_1` (trace tree, 100 cols) | 822,665 | 934,692 | Measured directly (malformed max = 1,050 hashes) |
| S3 | `merkle_tree_0` + `merkle_tree_2` (preprocessed + composition) | ~262K [est] | ~371K [est] | `11,608 + 359,838 = 371,446` (malformed max) |
| S4 | `quotient_constants` setup (store 108 line-coeff triples) | ~630K [est] | ~630K [est] | `560,957` setup + `~56K` read + `~13K` overhead (no `mask_points`) |
| S5..S8 | 4 x `accumulate_row_quotients` (up to 18 rows/batch, covers 70 rows) | ~810K/step [est] | ~810K/step [est] | `~56K` read/overhead + `18 * 41,883 = 753,894` |
| S9 | `fri_first_layer` verify (Merkle only) | 441,290 | 631,672 | Measured directly (`502,480 + 53,943` valid; `631,672` mal max) |
| S10 | `fri_first_layer` fold (`fold_circle` + `queries.fold`) | ~700K [est] | ~765K [est] | `38,989` replay + `~17K` rebuild + `708,897` fold |
| S11..S22 | `fri_inner_0..=5`: 6 x (verify step + fold step) | n/a (only `inner_0..1` at `log10`) | <= 605K verify / <= 760K fold [est] | Measured `inner_0` mal verify `604,641`; fold `~700K` |
| S23 | `fri_inner_6` (combined `verify_and_fold`) | (in tail) | 859,174 | Measured directly (`363,645` mal) |
| S24 | `fri_inner_7` (combined `verify_and_fold`) | (in tail) | 665,225 | Measured directly (`292,923` mal) |
| S25 | `fri_inner_8` (combined `verify_and_fold`) | (in tail) | 468,102 | Measured directly (`225,594` mal) |
| S26 | `fri_inner_9` + `fri_inner_10` (one replay + 2 layers) | (in tail) | ~400K [est] | `276,808 + 161,032 - 38,989 = 398,851` |
| S27 | `fri_inner_11` + `fri_inner_12` + `fri_last_layer` (final step -> Accepted) | ~260K [est] | ~143K [est] | `101,950 + 72,695 + 45,570 - 2*38,989 = 142,237` |

Total verification steps under `1.0M` CU:
- `log_n_rows = 14`: **28 steps** (max step `934,692` CU on `merkle_tree_1`, all other steps `<= 859K` CU). Under Option B (no state-account expansion for `quotient_constants`, 8-row `fri_answers` batches without `mask_points`), add 4 steps -> **32 steps** (max `~950K` CU).
- `log_n_rows = 10` (`wide_fib_cairo_defaults`): **19 steps** under Option A (`S0..S10`, `inner_0` split into 2, `inner_1` split into 2 or single `952K`, `inner_2` `813K`, `inner_3` `626K`, `inner_4 + 5` `~665K`, `inner_6 + 7 + 8 + last` `~260K`).

## Common heap frame size

- Largest measured `peak_bump` across all steps and all three inputs: **`190,272` B** (`peak_live = 181,008` B) on `malformed_log14` `fri_first_layer` (`2,100` hashes = `67,200` B, cloned at `fri.rs:541` to `134,400` B).
- Largest valid `peak_bump`: `95,264` B (`merkle_tree_1` at `log_n_rows = 14`), `85,312` B (`merkle_tree_1` at `log_n_rows = 10`).
- **Selected common heap frame:** **`224 KiB` (`229,376` B)** (`190,272 + 39,104` B headroom, satisfying Design §6's rule of largest measured peak plus 32 KiB: `190,272 + 32,768 = 223,040 <= 229,376`). Every step on all three inputs, including malformed max-witness `log_n_rows = 14`, fits inside `224 KiB` without exhausting the heap. (A `256 KiB` frame remains available as Solana's maximum if extra margin is desired.)

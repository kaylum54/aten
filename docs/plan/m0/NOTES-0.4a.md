# Notes 0.4a: split-verification measurements and visibility patch

Date: 6-7 December 2026
Branch: `t3/s-two-vm-spike`
Pinned upstream: `starkware-libs/proving@303c0167b2cfaab57d1e4eb9e22bb76b605a6e28` (`stwo 2.4.0`)

## Part 1: follow-ups from step 0.2

### 1. Statement size (D7)

Lowered `WIDE_FIB_MAX_LOG_N_ROWS` from `20` to `14` in `crates/aten-verifier/src/statement.rs` with a comment matching `DECISIONS.md` D7 (14 is the largest size the split path is measured for; the one-transaction path takes every proof measured so far up to 13 and only some at 14). Updated unit test `statement_bounds_enforced` (`14` -> `Ok`, `15` -> `Err(InvalidStatement)`) and VM test `rule_invalid_statement_15` (`Custom(5)`).

Measurement note on D7's one-tx budget: a freshly generated valid `wide_fib_cairo_log14.bincode` (`147,516` bytes, 70 distinct queries, 96-bit security, passes raw upstream `stwo::core::verifier::verify`) has `decode_alloc_bytes = 147,800` B, which is 344 bytes above `MAX_DECODE_ALLOC_BYTES = 147,456` B (`144 KiB`). The one-transaction path (`verify_syscall` and `walk_one_tx`) therefore returns `AllocBudgetExceeded { alloc_bytes: 147800, max: 147456 }` (`Custom(16)`) on this valid `log_n_rows = 14` proof, matching D7. The split path performs no full decode and verifies this proof cleanly.

### 2. Proof of a false statement

Added `--break-constraint` to `tools/gen-fixture/src/main.rs`, which adds `1` to `trace[99]` at row 0 so exactly one WideFibonacci recurrence constraint fails in one row while all other rows and columns remain consistent.

Running the unmodified upstream prover (`stwo::prover::prove`) with `--preset small --break-constraint` failed before returning a proof:

- Returned error: `Err(ProvingError::ConstraintsNotSatisfied)`
- Exact upstream location: `crates/stwo/src/prover/mod.rs:123-132` (at commit `303c0167b2cfaab57d1e4eb9e22bb76b605a6e28`), where `prove_ex` compares `proof.extract_composition_oods_eval(oods_point, max_log_degree_bound)` against `components.eval_composition_polynomial_at_point(...)` right before returning `Ok(ExtendedStarkProof)` and aborts with `Err(ProvingError::ConstraintsNotSatisfied)` on mismatch.

Per `BRIEF-0.4a-measure.md`, this item stops here and no existing fixtures were renamed or regenerated.

## Part 2: vendored `stwo` with visibility-only patch (D6)

- Vendored crate: `vendor/stwo/` (exact copy of upstream `crates/stwo`), wired via `[patch."https://github.com/starkware-libs/proving"]` in root `Cargo.toml`, `tests/vm-tests/Cargo.toml`, `tools/gen-fixture/Cargo.toml`, `testkit/Cargo.toml`, and `testkit/fuzz/Cargo.toml`.
- Confirmed via `cargo tree -i stwo` in root, `tests/vm-tests`, `testkit`, and `testkit/fuzz`: every workspace resolves a single `stwo v2.4.0` pointing at `vendor/stwo` and `stwo-constraint-framework` shares it.
- `testkit` release gate (`cargo test --locked --release --no-fail-fast`) passed on vendored `stwo` with identical D8 counts: `corpus` 10,525 (27 n/a), `named` 12 (5 n/a), `coverage` 2,585 (18 n/a), `flips-cairo-log5` 190,304 (0 n/a), `flips-small` 46,560 (0 n/a), 0 sound-core gate failures. Note: moved `wide_fib_cairo_log14.{bincode,json}` to `tests/fixtures/profile/` because `testkit/src/lib.rs:274` asserts top-level `tests/fixtures/` holds exactly the 10 `BASE` + `NAMED_REJECTS` fixtures.
- Lockfile `hashbrown` audit: root `Cargo.lock` keeps `stwo -> hashbrown 0.17.2` unchanged (only the `source = "git+..."` line moved). In `tests/vm-tests/Cargo.lock`, patching `stwo` initially let Cargo pick `hashbrown 0.15.5` (already present for `litesvm` and matching `>=0.15.2`); `tests/vm-tests/Cargo.lock` has been restored to `stwo -> hashbrown 0.17.2` and verified with `--locked`.
- Item 3 bite check (`vm_profile_split_steps_0_4a`): forcing malformed `merkle_tree_1` to return `Ok` (`succeeded = true, err = None`) panicked at `tests/aten_vm.rs:148:5`: `3. malformed_log14_max_witnesses/merkle_tree_1: expected Custom(4), but transaction succeeded (cu=894760)` (exit 101).
- Patch file: `patches/stwo-visibility.patch` (`273` lines total, 3 files changed; SHA-256 `c89c4c1e35739f451b2bf3de6ce1a4f235ef2258d49119e5f544659721c5c05d`):
  - `src/core/proof.rs`: **1** visibility line (`pub(crate)` -> `pub` on `StarkProof::extract_composition_oods_eval`, line 27).
  - `src/core/fri.rs`: **32** visibility lines (`pub ` added on `FriVerifier` fields, `FriVerifier::decommit_last_layer`, `FriFirstLayerVerifier` struct/fields/`verify`, `FriInnerLayerVerifier` struct/fields/`verify_and_fold`, `compute_decommitment_positions_and_rebuild_evals`, `build_merkle_verification_inputs`, `InsufficientWitnessError`, and `SparseEvaluation` struct/fields/`new`/`fold_line`/`fold_circle`).
  - `Cargo.toml`: **29** manifest lines resolving upstream `.workspace = true` fields to the exact pinned values from upstream root `Cargo.toml`.
- Verification script: `scripts/check-upstream-patch.sh`, invoked first from `scripts/ci-program.sh`. Pins the expected SHA-256 of `patches/stwo-visibility.patch` as a constant, verifies `docs/UPSTREAM-PATCHES.md` records the identical SHA-256, rejects every symlink under `vendor/stwo` (files and directories), requires byte-for-byte equality between patched upstream and `vendor/stwo`, and runs the per-line `.rs` visibility validator.

### Bite checks on `scripts/check-upstream-patch.sh`

1. **Attribute literal** (`feature = "prover"` -> `feature = "pubprover"` at `src/core/fri.rs:832`, Astra finding 2): `ERROR: non-visibility change at src/core/fri.rs:832` (exit 1).
2. **Body line** (`!=` -> `==` at `src/core/fri.rs:331`): `ERROR: forbidden change inside function body, attribute, comment, or string at src/core/fri.rs:331` (exit 1).
3. **Added line** (`// injected line` at top of `src/core/fri.rs`): `ERROR: patch adds or deletes lines in src/core/fri.rs (-0/+1); only 1-to-1 visibility edits allowed` (exit 1).
4. **Unpatched drift in `vendor/stwo`**: `ERROR: byte mismatch between patched upstream and vendor/stwo in src/core/fri.rs` (exit 1).
5. **Manifest change in both vendor and patch** (Review G finding 1: adding `[lib] path = "evil.rs"` to both `vendor/stwo/Cargo.toml` and the patch): `ERROR: patch SHA-256 mismatch` (`expected: c89c4c1e...`, `actual: 2bb4e478...`, exit 1).
6. **Directory symlink under `vendor/stwo`** (Review G finding 1: `src/symlinked_dir` pointing to a directory): `ERROR: unexpected directory symlink in .../v2: .../v2/src/symlinked_dir` (exit 1).
7. **Doc hash disagreement** (`docs/UPSTREAM-PATCHES.md` altered): `ERROR: docs/UPSTREAM-PATCHES.md Patch SHA-256 disagrees with scripts/check-upstream-patch.sh` (exit 1).

## Part 3: split-step profiling in LiteSVM (syscall hasher)

### Build identity and CI vs WSL CU variance explanation

All tables below come from a single identified build:

- **Program binary:** `target/deploy/aten_profile.so` (`596,272` bytes, 9 ELF sections, SHA-256 `696390395d5ad9ae8b63ad2bb0126b1781ab8d29815404fc77b2ab1b52d873b2`)
- **Build command:** `cargo-build-sbf --manifest-path programs/aten-profile/Cargo.toml --sbf-out-dir target/deploy -- -j 1` with `CARGO_PROFILE_RELEASE_CODEGEN_UNITS` **unset** (Cargo release default `codegen-units = 16`, identical to `scripts/ci-program.sh` and GitHub Actions CI run `47689253115`).

Why earlier notes differed from CI run `47689253115` by several percent in both directions: the earlier local WSL build exported `CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4`, which produced a different SBF binary (`625,984` bytes vs `596,272` bytes) with different inlining and stack frame layouts (higher CU on `merkle_tree_1`, lower CU on `fri_first_layer`). Rebuilding in WSL with default `codegen-units = 16` reproduced CI run `47689253115`'s four reference counts to the exact single compute unit (`log10 merkle_tree_1 = 777,784`, `log14 fri_first_layer = 1,360,183`, `log14 fri_inner_0 = 1,276,828`, `malformed merkle_tree_1 = 894,760`). `scripts/ci-program.sh` now prints `sha256sum` for both `.so` binaries on every run.

### Three measured inputs

1. **`wide_fib_cairo_defaults`** (`log_n_rows = 10`, valid): `72,220` B, 69 distinct queries, 9 FRI inner layers. Passes `verify_syscall` and `walk_one_tx`.
2. **`wide_fib_cairo_log14`** (`log_n_rows = 14`, valid): `147,516` B, 70 distinct queries, 13 FRI inner layers. Passes upstream `verify` and `walk_split_no_budget`; rejected by `walk_one_tx` with `Custom(16)` (`decode_alloc_bytes = 147,800 > 147,456`).
3. **`malformed_log14_max_witnesses`** (`log_n_rows = 14`, malformed): `644,028` B (`<= max_proof_bytes = 657,664` B). Built from valid `wide_fib_cairo_log14` keeping valid commitments, PoW nonces, sampled values, queried values, and exact `fri_witness` lengths (so every Merkle tree and FRI layer executes its full witness clone and full Merkle hashing loop before rejecting at `WitnessTooLong` -> `Custom(4)`), while padding every hash witness to the walk's per-layer upper bound:
   - `decommitments[1]` and `[2]`: `70 * 15 = 1,050` hashes (`33,600` B each)
   - `fri_proof.first_layer.decommitment`: `70 * 2 * 15 = 2,100` hashes (`67,200` B -> `134,400` B cloned at `fri.rs:541`)
   - `fri_proof.inner_layers[k].decommitment`: `70 * 2 * (14 - k)` hashes (`1,960` hashes = `62,720` B at `k = 0`, down to `280` hashes at `k = 12`).
   - Also tested `mal_onetx_first` (`110,908` B, `decode_alloc_bytes = 114,984` B <= `147,456` B): only `first_layer` padded to `2,100` hashes (`67,200` B) with other witnesses empty. Admitted by `walk_one_tx` (`113,340` CU, `Custom(99)`) and produces the exact same `fri_first_layer` peak (`631,254` CU, `peak_bump = 190,272` B, `Custom(4)`).

### Measured compute units and heap peak (`aten_profile.so` 596,272 B, SHA-256 `69639039...`)

Columns show total transaction compute units (`tx_cu`) and bump-allocator peak bytes (`peak_bump`) in a 256 KiB frame. Every step asserts its exact exit code (`Custom(99)` on completion, `Custom(16)` on `walk_one_tx` budget exceed, `Custom(4)` on malformed Merkle/FRI) and non-zero heap stats.

| Step | `cairo_defaults` (log10) CU | log10 `peak_bump` (B) | `cairo_log14` (valid) CU | log14 `peak_bump` (B) | `malformed_log14` CU | mal `peak_bump` (B) |
|---|---:|---:|---:|---:|---:|---:|
| `walk_one_tx` | 104,032 | 1,360 | 107,632 (C16) | 1,360 | 96,131 (C16) | 1,360 |
| `walk_split_no_budget` | 70,245 | 1,360 | 78,297 | 1,360 | 78,297 | 1,360 |
| `transcript` | 328,191 | 16,752 | 332,382 | 17,136 | 332,382 | 17,136 |
| `oods_check` | 529,429 | 16,224 | 539,915 | 16,224 | 539,915 | 16,224 |
| `merkle_tree_0` | 10,990 | 2,096 | 11,615 | 2,096 | 11,615 | 2,096 |
| `merkle_tree_1` | 777,784 | 85,312 | 882,451 | 95,264 | 894,760 (C4) | 110,752 |
| `merkle_tree_2` | 251,454 | 37,632 | 353,861 | 55,392 | 366,152 (C4) | 70,880 |
| `fri_answers` (1 row) | **1,288,930** | 75,040 | **1,286,989** | 75,040 | **1,286,989** | 75,040 |
| `fri_answers` (10 rows) | **1,666,164** | 78,560 | **1,664,946** | 78,560 | **1,664,946** | 78,560 |
| `fri_answers` (14 rows) | **1,833,424** | 80,320 | **1,832,696** | 80,320 | **1,832,696** | 80,320 |
| `fri_commit_replay` | 38,110 | 7,840 | 41,648 | 8,224 | 41,648 | 8,224 |
| `fri_first_layer` | **1,174,431** | 67,808 | **1,360,183** | 87,616 | 631,254 (C4) | **190,272** |
| `fri_inner_0` | **1,058,415** | 49,184 | **1,276,828** | 83,136 | 605,416 (C4) | 181,312 |
| `fri_inner_1` | 970,181 | 43,776 | **1,224,668** | 74,272 | 569,694 (C4) | 167,840 |
| `fri_inner_2` | 830,951 | 39,968 | **1,202,929** | 69,856 | 548,637 (C4) | 158,880 |
| `fri_inner_3` | 639,205 | 31,328 | **1,156,459** | 69,312 | 516,497 (C4) | 153,664 |
| `fri_inner_4` | 449,358 | 21,824 | **1,117,479** | 64,928 | 484,426 (C4) | 144,672 |
| `fri_inner_5` | 266,622 | 13,568 | **1,005,495** | 45,248 | 431,624 (C4) | 119,616 |
| `fri_inner_6` | 162,014 | 9,520 | 876,440 | 40,992 | 361,478 (C4) | 109,600 |
| `fri_inner_7` | 101,523 | 7,840 | 677,877 | 32,128 | 290,238 (C4) | 93,728 |
| `fri_inner_8` | 72,171 | 7,840 | 476,536 | 21,664 | 223,017 (C4) | 75,232 |
| `fri_inner_9` | n/a | n/a | 283,055 | 13,024 | 153,093 (C4) | 58,720 |
| `fri_inner_10` | n/a | n/a | 165,352 | 9,312 | 108,282 (C4) | 45,216 |
| `fri_inner_11` | n/a | n/a | 105,225 | 8,224 | 82,237 (C4) | 35,168 |
| `fri_inner_12` | n/a | n/a | 75,442 | 8,224 | 66,753 (C4) | 26,208 |
| `fri_last_layer` | 46,325 | 7,840 | 49,863 | 8,224 | 49,863 | 8,224 |

### Sub-phase breakdown of steps exceeding 1.0M CU

1. **`fri_answers` (fixed setup = `1,245,013` CU; marginal = `41,976` CU/row on `log14`):**
   - `after_read`: `55,130` CU (1 row), `77,747` CU (10 rows), `87,799` CU (14 rows) -> `52,617 + 2,513 * rows` CU.
   - `after_mask_points` (`WideFibonacciComponent::new` + `Components::mask_points`): **`627,060` CU** fixed per batch (re-evaluates all 98 AIR constraints twice on every batch even though all 108 WideFibonacci columns sample only `oods_point`).
   - Inside `fri_answers`: `587,746` CU (1 row), `943,066` CU (10 rows), `1,100,764` CU (14 rows) -> **`548,283` CU** fixed setup (`build_samples_with_randomness_and_periodicity` + `ColumnSampleBatch::new_vec` + `quotient_constants`) + **`39,463` CU/row** (`accumulate_row_quotients`).
   - Transaction + `SplitStepCtx` overhead: `~17,053` CU.
2. **`fri_first_layer` (`1,360,183` CU on valid `log14`; `1,174,431` CU on valid `log10`):**
   - `replay_fri_commit` (including reading `first_layer` witnesses): `54,470` CU (`log14`) / `41,541` CU (`log10`) / `107,402` CU (`malformed_log14`, 2,100 hashes).
   - `first_layer.verify` (rebuild + Merkle verification): **`507,936` CU** (`log14`) / `399,664` CU (`log10`) / `~514K` CU (`malformed_log14`, fails at `WitnessTooLong` after full Merkle hashing; total tx `631,254` CU).
   - `fold_circle` + `queries.fold`: **`788,443` CU** (`log14`) / `724,524` CU (`log10`).
3. **`fri_inner_0..=5` (`1,005,495` to `1,276,828` CU on valid `log14`; `fri_inner_0 = 1,058,415` CU on valid `log10`):**
   - Same split as `fri_first_layer`: `verify_and_fold` runs both Merkle verification (`~430K-550K` CU, confirmed by `malformed_log14` where `fri_inner_0` runs full Merkle hashing and stops before folding at `605,416` CU) and `fold_line` (`~570K-730K` CU).

## Steps that do NOT fit under 1.0M CU as designed in `DESIGN-0.4-split.md`, and what must change

1. **Combined `S3 Merkle (trees 0, 1, 2)` (`1,040K` CU at `log10`, `1,248K` CU at `log14`):** exceeds `1.0M` CU in one transaction.
   - **Required change:** split into `merkle_tree_1` alone (`894,760` CU on malformed fixture) and `merkle_tree_0 + merkle_tree_2` (`~378K` CU).
2. **`fri_answers` calling `components.mask_points` + `fri_answers` per batch (`1,286,989` CU for 1 row, `1,832,696` CU for 14 rows):** cannot fit under `1.0M` CU at any batch size (and 14 rows exceeds Solana's `1.4M` CU hard limit).
   - **Required change (two options, both zero upstream patches):**
     - **Option A (preferred, +5.2 KiB in state account):** call upstream's public `build_samples_with_randomness_and_periodicity`, `ColumnSampleBatch::new_vec`, and `quotient_constants` once in a dedicated setup step (building `sample_points` directly from the statement's mask offsets instead of `FrameworkComponent::new` + `mask_points`), storing the `108` `(a, b, c)` `QM31` triples (`5,184` B) in the state account. Each row batch calls upstream's public `accumulate_row_quotients` at `~42.0K` CU/row (`18` rows = `~810K` CU, 4 batches for 70 rows -> 5 steps total; UNVERIFIED until profiled in isolation).
     - **Option B (no extra state bytes):** drop `FrameworkComponent::new` + `mask_points` (`627K` CU) in answers batches while still calling `fri_answers`. Setup drops to `~603K` CU -> 8 rows per batch `~940K` CU (9 batches for 70 rows; UNVERIFIED until profiled in isolation).
3. **Top FRI layers running Merkle verification and folding in one transaction (`fri_first_layer` = `1,360,183` CU, `fri_inner_0..=5` = `1,005,495..1,276,828` CU at `log14`; `fri_first_layer` and `fri_inner_0` at `log10`):** exceed `1.0M` CU.
   - **Required change (no Merkle level split and no new upstream patches):** split each heavy layer into a **verify step** (`<= 631,254` CU measured on `malformed_log14`) and a **fold step** (`~830K` CU on `first_layer`, `~760K` CU on `inner_0..=5`) using the vendored public items in `vendor/stwo/src/core/fri.rs`. Note per Review G finding 3: `fri_inner_6` (`876,440` CU on the fixture) folded fewer than 70 subsets; under an adversarial 70-subset query distribution `fri_inner_6` may also cross `1.0M` CU, so Step 0.4 should either split `fri_inner_6` as well or measure adversarial 70-subset query distributions directly (DECISIONS.md D9).
4. **One-tx `MAX_DECODE_ALLOC_BYTES` (`147,456` B) vs `log_n_rows = 14`:** valid `wide_fib_cairo_log14` needs `147,800` B decoded (344 B over `144 KiB`), so the one-tx path is reliable up to 13 as measured and only accepts some proofs at 14, while the split path handles 14.

## Proposed split schedule (every step < 1.0M CU)

Fixture-measured and subphase-derived schedule for `log_n_rows = 14` (70 queries, 13 inner layers) under Option A for `fri_answers` and verify/fold separation on `first_layer` and `inner_0..=5` (add `inner_6` split if adversarial 70-subset testing in Step 0.4 exceeds 1.0M CU). Entries marked `[est]` are arithmetic combinations of measured sub-phases and remain UNVERIFIED until Step 0.4 measures the real combined steps on adversarial query distributions.

| Step | Work | `log10` CU | `log14` fixture/mal CU | Basis |
|---|---|---:|---:|---|
| S0 | `walk_split` + `transcript` (P1, P2, P3, P5, P6, exact `q` check) | ~398K [est] | ~411K [est] | `78,297 + 332,382 = 410,679` |
| S1 | `oods_check` (P4) | 529,429 | 539,915 | Measured directly |
| S2 | `merkle_tree_1` (trace tree, 100 cols) | 777,784 | 894,760 | Measured directly (malformed max = 1,050 hashes) |
| S3 | `merkle_tree_0` + `merkle_tree_2` (preprocessed + composition) | ~262K [est] | ~378K [est] | `11,615 + 366,152 = 377,767` (malformed max) |
| S4 | `quotient_constants` setup (store 108 line-coeff triples) | ~618K [est] | ~618K [est] | `548,283` setup + `~53K` read + `~17K` overhead (no `mask_points`) |
| S5..S8 | 4 x `accumulate_row_quotients` (up to 18 rows/batch, covers 70 rows) | ~810K/step [est] | ~810K/step [est] | `~55K` read/overhead + `18 * 41,976 = 755,568` |
| S9 | `fri_first_layer` verify (Merkle only) | 441,205 | 631,254 | Measured directly (`507,936 + 54,470` valid; `631,254` mal max) |
| S10 | `fri_first_layer` fold (`fold_circle` + `queries.fold`) | ~780K [est] | ~847K [est] | `41,648` replay + `~17K` rebuild + `788,443` fold |
| S11..S22 | `fri_inner_0..=5`: 6 x (verify step + fold step) | (only `inner_0..1` at `log10`) | <= 605K verify / <= 790K fold [est] | Measured `inner_0` mal verify `605,416`; fold `~730K` |
| S23 | `fri_inner_6` (combined `verify_and_fold`; split if 70-subset > 1.0M) | (in tail) | 876,440 | Measured on fixture (`361,478` mal; 70-subset bound UNVERIFIED) |
| S24 | `fri_inner_7` (combined `verify_and_fold`) | (in tail) | 677,877 | Measured on fixture (`290,238` mal) |
| S25 | `fri_inner_8` (combined `verify_and_fold`) | (in tail) | 476,536 | Measured on fixture (`223,017` mal) |
| S26 | `fri_inner_9` + `fri_inner_10` (one replay + 2 layers) | (in tail) | ~407K [est] | `283,055 + 165,352 - 41,648 = 406,759` |
| S27 | `fri_inner_11` + `fri_inner_12` + `fri_last_layer` (final step -> Accepted) | ~268K [est] | ~147K [est] | `105,225 + 75,442 + 49,863 - 2*41,648 = 147,234` |

Total verification steps under `1.0M` CU: **28 steps** at `log14` (29 if `fri_inner_6` is split for 70-subset headroom; 32 under Option B without stored `quotient_constants`) and **19 steps** at `log10`.

## Common heap frame size

- Largest measured `peak_bump` across all steps and all three inputs: **`190,272` B** (`peak_live = 181,008` B) on `malformed_log14` `fri_first_layer` (`2,100` hashes = `67,200` B, cloned at `fri.rs:541` to `134,400` B). Identical under both `codegen-units = 4` and `codegen-units = 16`.
- Largest valid `peak_bump`: `95,264` B (`merkle_tree_1` at `log_n_rows = 14`), `85,312` B (`merkle_tree_1` at `log_n_rows = 10`).
- **Selected common heap frame:** **`224 KiB` (`229,376` B)** (`190,272 + 39,104` B headroom, satisfying Design §6's rule `190,272 + 32,768 = 223,040 <= 229,376`). Adversarial 70-subset query distributions and state-account serialization overhead remain UNVERIFIED until Step 0.4 runs the real step instructions.

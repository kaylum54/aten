# Milestone 0, Step 0.2 sound core notes

Date: 6 December 2026
Branch: `t3/s-two-vm-spike`
Upstream pin: `starkware-libs/proving@303c0167b2cfaab57d1e4eb9e22bb76b605a6e28` (0 lines edited in upstream `stwo` or `stwo-constraint-framework`)

## Summary of implementation

1. **Pinned security configurations (`crates/aten-verifier/src/config.rs`):**
   - `SecurityConfig` has private fields and no public constructor.
   - `SECURITY_CAIRO_DEFAULT` pins Cairo prover defaults (`pow_bits = 26`, `log_last_layer_degree_bound = 0`, `log_blowup_factor = 1`, `n_queries = 70`, `fold_step = 1`; 96-bit conjectured soundness).
   - `SECURITY_TEST_SMALL` (`pow_bits = 10`, `n_queries = 3`, `log_blowup_factor = 1`, 13-bit test config) exists only under `#[cfg(any(test, feature = "test-params"))]`. `programs/aten/Cargo.toml` never enables `test-params`.
   - Compile-time `const _: ()` assertions enforce `n_queries > 0`, `log_blowup_factor in 1..=16`, `log_last_layer_degree_bound <= 10`, `fold_step >= 1`, `security_bits() >= 96` (`MIN_PRODUCTION_SECURITY_BITS`), and `OODS_POW_BITS >= 16`.
   - `config_id(PcsConfig) -> [u8; 32]` hashes a domain tag (`"aten:config:v1"`), every field of `PcsConfig`, and `OODS_POW_BITS` with Keccak-256.
2. **Extensible `Statement` abstraction (`crates/aten-verifier/src/statement.rs`):**
   - `Statement` trait defines `id() -> [u8; 32]`, `component()`, `lifting_log_sizes(log_blowup_factor)`, `trace_log_degree_bounds()`, and `sampled_values_lens()`. Adding another AIR requires implementing `Statement` without editing `verify`.
   - `WideFibonacciStatement` enforces `4 <= log_n_rows <= 20` and computes `id()` via Keccak-256 over `"aten:statement:v1"`, `"wide_fibonacci"`, `FIB_SEQUENCE_LENGTH = 100u64`, and `n_rows = 1u64 << log_n_rows`.
   - `ProofShape` has private fields and derives exact tree counts, mask sample counts, queried column counts, preprocessed-empty flag, FRI inner layer count, last-layer polynomial `log_size` and length, and a per-statement `max_proof_bytes` cap.
3. **Transcript binding (`crates/aten-verifier/src/transcript.rs`):**
   - `bind_transcript(channel, statement_id, config)` mixes `TRANSCRIPT_DOMAIN_WORDS` (`"aten:transcript:v1\0\0"`), `config.fri_params.mix_into(channel)`, `[config.trace_lifting_log_size, config.preprocessed_lifting_log_size]`, and `statement_id` as eight big-endian `u32` words into a fresh channel before the first commitment.
   - `tools/gen-fixture` calls `bind_transcript` on both prover and verifier sides and regenerated all fixtures in `tests/fixtures/` (`wide_fib_small`, `wide_fib_cairo_log5`, `wide_fib_cairo_defaults`, plus 7 binding-negative fixtures).
4. **Strict checked decoding (`crates/aten-verifier/src/decode.rs`):**
   - `decode_checked(bytes, shape)` enforces 11 rules with distinct `VerifierError` variants and stable on-chain custom codes (`1..=15`):
     - `ProofTooLarge` (`6`): rejects `bytes.len() > shape.max_proof_bytes`.
     - `Decode` (`1`): zero-allocation `prevalidate_bincode_bounds` length-prefix check plus strict bincode 1.x (`with_fixint_encoding`, `with_limit(bytes.len())`, `reject_trailing_bytes`).
     - `ConfigMismatch` (`2`): requires `proof.config == shape.pcs_config`.
     - `CommitmentCountMismatch` (`3`): requires `proof.commitments.len() == shape.n_trees`.
     - `SampledValuesShapeMismatch` (`7`): exact tree, column, and mask-point counts.
     - `DecommitmentShapeMismatch` (`8`): exact decommitment tree count (`pcs/verifier.rs` `zip_eq` guard).
     - `PreprocessedNotEmpty` (`10`): requires empty `decommitments[0].hash_witness` and `queried_values[0]` when tree 0 is empty.
     - `QueriedValuesShapeMismatch` (`9`): exact tree count, column counts, and uniform query length across columns.
     - `QueryDependentLengthExceeded` (`13`): bounds `decommitments` witness, `queried_values` length (`1..=n_queries`), and FRI first/inner layer witnesses and Merkle hashes.
     - `FriInnerLayerCountMismatch` (`11`): exact FRI inner layer count.
     - `LastLayerPolyShapeMismatch` (`12`): exact `coeffs.len()` and private `log_size` without calling `LinePoly::len()` (`poly/line.rs:146` guard).
     - `NonCanonicalFieldElement` (`14`): every `M31 < 2^31 - 1` across `sampled_values`, `queried_values`, `fri_proof.first_layer.fri_witness`, `fri_proof.inner_layers[*].fri_witness`, and `fri_proof.last_layer_poly` (`m31.rs:82,98` guard).
5. **Sealed verification API and Solana programs (`crates/aten-verifier/src/lib.rs`, `programs/aten/`, `programs/aten-profile/`):**
   - `Verdict { proof_hash, statement_id, config_id }` has private fields, getters only, and no public constructor.
   - `verify(bytes, statement)` (software Keccak) and `verify_syscall(bytes, statement)` (`sol_keccak256` on SBF, `sha3` on host) are pinned to `SECURITY_CAIRO_DEFAULT`, run `decode_checked`, run post-sampling exact queried-value length validation (`check_exact_queried_value_counts`, returning `QueriedValuesCountMismatch` code `15` to prevent `vcs_lifted/verifier.rs:119` panics), run `bind_transcript`, and call full upstream `stwo::core::verifier::verify`.
   - Old `verify_wide_fibonacci*` and `StatementConfig` are deleted.
   - Three `compile_fail` doctests in `crates/aten-verifier/src/lib.rs` assert that `Verdict`, `SecurityConfig` (including `pow_bits = 0`), and `ProofShape` cannot be constructed through the public API.
   - `programs/aten-spike` is replaced by `programs/aten` (single instruction calling `verify_syscall`, logging `proof_hash`, `statement_id`, `config_id`, and heap stats, returning `ProgramError::Custom(err.error_code())`).
   - `programs/aten-profile` is updated to the new API, logs separate `after_raw_bincode` and `after_decode_checked` phase markers plus heap stats, and always returns `ProgramError::Custom(99)` (`ERR_PROFILE_ONLY`, never a verdict).

## Solana-specific bug caught by the differential VM suite

The first run of `native_and_vm_agree_on_220_mutants` failed on `byte_flip_001_off_148` (a single-bit flip in byte 4 of `sampled_values[0].len()`, turning `0` into `2^32`):
- Native returned `VerifierError::Decode` (`Custom(1)`).
- In-VM `aten.so` panicked with `Program log: Error: memory allocation failed, out of memory` (`ProgramFailedToComplete`, 7,239 CU).

Cause: `serde`'s `Vec::deserialize` caps pre-allocation via `cautious_size_hint` at 1 MiB. On host, a 1 MiB temporary allocation succeeds before `bincode` hits EOF; on Solana's 256 KiB SBF heap, it immediately OOM-aborts.

Fix: added zero-allocation `prevalidate_bincode_bounds` in `crates/aten-verifier/src/decode.rs` ahead of `bincode::deserialize`, walking the exact fixint layout of `StarkProof<H>` and rejecting any `Vec` length whose minimum byte footprint exceeds the remaining buffer with `VerifierError::Decode` (`Custom(1)`). After this fix, all 221/221 mutants returned matching custom error codes natively and in LiteSVM with 0 OOMs and 0 panics.

## Audit against `DECISIONS.md` (D1, D2, D5)

Every item in D1, D2, and D5 is implemented as written:
- **D1 row 1 (`proof.config` equality, constant config only):** enforced in `config.rs` and `decode.rs` (`ConfigMismatch`, code `2`); no public verifier takes a configuration.
- **D1 row 2 (full config mixed into channel):** enforced by `bind_transcript` in `transcript.rs` on both prover (`gen-fixture`) and verifier (`verify_inner`).
- **D1 row 3 (exact commitment count and vector shapes):** enforced in `decode.rs` (`CommitmentCountMismatch`, `SampledValuesShapeMismatch`, `DecommitmentShapeMismatch`, `QueriedValuesShapeMismatch`, `PreprocessedNotEmpty`, `FriInnerLayerCountMismatch`, `LastLayerPolyShapeMismatch`, `QueryDependentLengthExceeded`).
- **D1 row 4 (strict decode, no trailing bytes, canonical encoding):** enforced in `decode.rs` (`prevalidate_bincode_bounds` + `with_fixint_encoding` + `with_limit` + `reject_trailing_bytes`).
- **D1 row 5 (no reachable upstream panics, canonical M31, `overflow-checks = true`):** `overflow-checks = true` in all three workspace release profiles; all five recorded upstream panic sites (`m31.rs:82`, `m31.rs:98`, `vcs_lifted/verifier.rs:119`, `poly/line.rs:146`, `pcs/verifier.rs` `zip_eq`) now return ordinary errors (`14`, `14`, `15`, `12`, `8`).
- **D1 row 6 (`n_queries > 0` and >= 96-bit security compile-time assertions):** enforced in `config.rs` `const _: ()`.
- **D2 (bound verdict):** `Verdict { proof_hash, statement_id, config_id }` logged on chain and returned only by `verify*`.
- **D5 (exhaustive single-bit flips on small fixture):** `exhaustive_single_bit_flips_on_small_fixture_all_rejected` flips all `5,820 * 8 = 46,560` bits of `wide_fib_small.bincode` and asserts 0 acceptances and 0 panics.

## Bite record (every rule broken, shown to fail, and restored)

Every break below was applied to a clean working tree (`e62d25b`), run under `flock -w 7200 ~/.cache/aten/build.lock`, `-j 1`, and `prlimit --as=1800000000 --`, then restored and confirmed clean via `git status -s`.

| # | Rule / D1 row | Temporary break | Command | Observed failing output |
|---|---|---|---|---|
| 1 | `ProofTooLarge` (`decode.rs`) | `if false && bytes.len() > shape.max_proof_bytes` | `cargo test --release -p aten-verifier -j 1 decode::tests::rejects_proof_too_large` | `exit 101`: panicked at `crates/aten-verifier/src/decode.rs:434:9`: `assertion failed: matches!(decode_checked::<Keccak256MerkleHasher>(&oversized, &shape), ...)` |
| 2 | Trailing bytes (D1 row 4, `decode.rs`) | `.reject_trailing_bytes()` -> `.allow_trailing_bytes()` | `... decode::tests::rejects_trailing_bytes_and_truncation` | `exit 101`: panicked at `crates/aten-verifier/src/decode.rs:445:9`: `assertion failed: matches!(decode_checked::<Keccak256MerkleHasher>(&with_trailing, &shape), ...)` |
| 3 | `ConfigMismatch` (D1 row 1, `decode.rs`) | `if false && proof.config != shape.pcs_config` | `... decode::tests::rejects_config_mismatch` | `exit 101`: panicked at `crates/aten-verifier/src/decode.rs:474:13`: `assertion failed: matches!(decode_checked::<Keccak256MerkleHasher>(&bytes, &shape), ...)` |
| 4 | `CommitmentCountMismatch` (D1 row 3, `decode.rs`) | `if false && proof.commitments.len() != shape.n_trees` | `... decode::tests::rejects_commitment_count_mismatch` | `exit 101`: panicked at `crates/aten-verifier/src/decode.rs:488:9`: `assertion failed: matches!(decode_checked::<Keccak256MerkleHasher>(&serialize(&extra), &shape), ...)` |
| 5 | `SampledValuesShapeMismatch` (D1 row 3, `decode.rs`) | `if false && col_samples.len() != expected_len` | `... decode::tests::rejects_sampled_values_shape_mismatch` | `exit 101`: panicked at `crates/aten-verifier/src/decode.rs:528:9`: `assertion failed: matches!(decode_checked::<Keccak256MerkleHasher>(&serialize(&extra_sample), ...)` |
| 6 | `DecommitmentShapeMismatch` (`pcs/verifier.rs` `zip_eq`, `decode.rs`) | `if false && proof.decommitments.len() != shape.n_trees` | `... tests::no_upstream_panic_on_known_reproducers` | `exit 101`: panicked at `itertools-0.12.1/src/zip_eq_impl.rs:50:17` (reached upstream `zip_eq` panic) |
| 7 | `PreprocessedNotEmpty` (Astra 2, `decode.rs`) | `if false && shape.preprocessed_empty && !proof.decommitments[0].hash_witness.is_empty()` | `... decode::tests::rejects_decommitment_shape_and_nonempty_preprocessed` | `exit 101`: panicked at `crates/aten-verifier/src/decode.rs:560:9`: `assertion failed: matches!(decode_checked::<Keccak256MerkleHasher>(&serialize(&junk_pp), ...)` |
| 8 | `QueriedValuesShapeMismatch` (`decode.rs`) | `if false && tree_vals.len() != expected_cols` | `... decode::tests::rejects_queried_values_shape_and_bounds` | `exit 101`: panicked at `crates/aten-verifier/src/decode.rs:581:9`: `assertion failed: matches!(decode_checked::<Keccak256MerkleHasher>(&serialize(&missing_col), ...)` |
| 9 | `QueryDependentLengthExceeded` (`decode.rs`) | `if false && (col_vals.is_empty() \|\| col_vals.len() > n_queries)` | `... decode::tests::rejects_queried_values_shape_and_bounds` | `exit 101`: panicked at `crates/aten-verifier/src/decode.rs:601:9`: `assertion failed: matches!(decode_checked::<Keccak256MerkleHasher>(&serialize(&too_many_q), ...)` |
| 10 | `FriInnerLayerCountMismatch` (`decode.rs`) | `if false && proof.fri_proof.inner_layers.len() != shape.n_fri_inner_layers` | `... decode::tests::rejects_fri_inner_layer_count_and_last_layer_log_size_panic` | `exit 101`: panicked at `crates/aten-verifier/src/decode.rs:622:9`: `assertion failed: matches!(decode_checked::<Keccak256MerkleHasher>(&serialize(&fewer_layers), ...)` |
| 11 | `LastLayerPolyShapeMismatch` (`poly/line.rs:146`, `decode.rs`) | Skipped `check_last_layer_poly(...)` | `... tests::no_upstream_panic_on_known_reproducers` | `exit 101`: panicked at `stwo/src/core/poly/line.rs:147:9` (reached upstream `LinePoly::len` shift overflow panic) |
| 12 | `NonCanonicalFieldElement` (D1 row 5, `m31.rs:82,98`, `decode.rs`) | `if false && v.0 >= P` in `check_m31` | `... tests::no_upstream_panic_on_known_reproducers` | `exit 101`: panicked at `crates/aten-verifier/src/lib.rs:464:9`: `assertion failed: matches!(verify_test_small(&serialize(&p_m31_add), &s4), ...)` |
| 13 | `QueriedValuesCountMismatch` (D1 row 5, `vcs_lifted/verifier.rs:119`, `lib.rs`) | Commented out `check_exact_queried_value_counts` | `... tests::no_upstream_panic_on_known_reproducers` | `exit 101`: panicked at `stwo/src/core/vcs_lifted/verifier.rs:119:13`: `assertion 'left == right' failed` (reached upstream panic) |
| 14 | Transcript binding (D1 row 2, D2, D5, `transcript.rs`) | Made `bind_transcript` a no-op | `... tests::binding_rejects_unbound_wrong_statement_and_altered_configs` | `exit 101`: panicked at `crates/aten-verifier/src/lib.rs:381:9`: `assertion failed: matches!(verify_test_small(unbound, &s4), Err(VerifierError::Verify(_)))` (unbound proof was accepted) |
| 15a | Compile-time security >= 96 bits (D1 row 6, `config.rs`) | Set `SECURITY_CAIRO_DEFAULT` `pow_bits` to `0` | `cargo test --release --no-run -p aten-verifier -j 1` | `exit 101`: `error[E0080]: evaluation panicked: assertion failed: SECURITY_CAIRO_DEFAULT.security_bits() >= MIN_PRODUCTION_SECURITY_BITS` |
| 15b | Compile-time `n_queries > 0` (D1 row 6, `config.rs`) | Set `SECURITY_CAIRO_DEFAULT` `n_queries` to `0` | `cargo test --release --no-run -p aten-verifier -j 1` | `exit 101`: `error[E0080]: evaluation panicked: assertion failed: SECURITY_CAIRO_DEFAULT.n_queries > 0` |
| 16 | In-VM reject suite (Astra 5, `programs/aten/src/lib.rs`) | Returned `Ok(())` when `err.error_code() == 4`, rebuilt `aten.so` | `cargo test --release -j 1 vm_rejects_every_rule_with_exact_error_code` | `exit 101`: panicked at `tests/aten_vm.rs:146:5`: `rule_verify_oods_pow: expected Custom(4), but transaction succeeded (cu=259906)` |

## Measurements (bound + checked verification with `sol_keccak256` syscall)

### Program and regenerated bound fixture sizes

| Artifact | Size (bytes) | Notes |
|---|---:|---|
| `aten.so` | 443,504 | Production verifier (`verify_syscall`, `SECURITY_CAIRO_DEFAULT` only, no `test-params`, 9 ELF sections, zero `.data.*`/`.bss.*`). Down from 497,784 B in 0.1. |
| `aten_profile.so` | 543,280 | Measurement-only phase profiler (always returns `Custom(99)`, 9 ELF sections, zero `.data.*`/`.bss.*`). |
| `tests/fixtures/wide_fib_small.bincode` | 5,820 | Bound, `log_n_rows=4`, `SECURITY_TEST_SMALL` (3 queries, 10 PoW bits, 13-bit test config), 3 distinct queries, 70 total hashes. |
| `tests/fixtures/wide_fib_cairo_log5.bincode` | 23,788 | Bound, `log_n_rows=5`, `SECURITY_CAIRO_DEFAULT` (70 queries, 26 PoW bits, 96-bit), 42 distinct queries, 480 total hashes. |
| `tests/fixtures/wide_fib_cairo_defaults.bincode` | 72,220 | Bound, `log_n_rows=10`, `SECURITY_CAIRO_DEFAULT` (70 queries, 26 PoW bits, 96-bit), 69 distinct queries, 2,721 total hashes. |

### Production VM execution (`aten.so`, LiteSVM 0.18.3, `sol_keccak256` syscall)

Heap frame sizes are upper bounds measured in 32 KiB steps (`vm_rejects_too_small_heap_frame` confirms every smaller 32 KiB step fails closed with `ProgramFailedToComplete`).

| Fixture | Proof (B) | Program CU | Tx CU | vs 1.4M CU | Heap frame (32 KiB upper bound) | Peak bump (B) | Peak live (B) | Total alloc (B) | Allocs |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `wide_fib_cairo_log5` | 23,788 | 4,814,945 | 4,815,001 | 3.44x | 128 KiB | 102,240 | 99,040 | 464,448 | 2,852 |
| `wide_fib_cairo_defaults` | 72,220 | 11,507,701 | 11,507,757 | 8.22x | 192 KiB | 182,176 | 176,560 | 1,172,400 | 5,030 |

Comparison to Step 0.1 spike on `wide_fib_cairo_defaults` (`sol_keccak256`):
- Program CU moved from `10,782,633` to `11,507,701` (`+725,068 CU`, `+6.7%`). Contributing factors: the bound fixture drew 69 distinct queries instead of 67 (`72,220` B vs `70,076` B, `2,721` hashes vs `2,633`), `decode_checked` adds `60,984 CU`, and `bind_transcript` + `check_exact_queried_value_counts` + verdict Keccak hash + hex logging add the remainder (~198K CU).
- Peak heap bump moved from `175,424` B to `182,176` B (`+6,752` B), remaining inside the same 192 KiB heap frame upper bound.

### `decode_checked` CU cost and per-phase breakdown (`aten_profile.so`, syscall hasher)

`aten_profile.so` executes raw strict `bincode` deserialization (dropping the temporary proof) followed by `decode_checked`, isolating the exact overhead added by `decode_checked` (`prevalidate_bincode_bounds`, config equality, all shape checks, query bounds, `LinePoly::log_size`, and canonical `M31` scan).

| Fixture | Proof (B) | Raw bincode CU | `decode_checked` CU | `decode_checked` overhead | Sum of checked phases CU | Profile peak bump (B) | Profile peak live (B) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `wide_fib_small` | 5,820 | 100,109 | 120,236 | **+20,127 CU** (+1.03% of total) | 1,962,755 | 77,616 | 75,760 |
| `wide_fib_cairo_log5` | 23,788 | 196,485 | 238,605 | **+42,120 CU** (+0.89% of total) | 4,706,228 | 100,064 | 97,200 |
| `wide_fib_cairo_defaults` | 72,220 | 1,219,124 | 1,280,108 | **+60,984 CU** (+0.53% of total) | 11,455,193 | 179,776 | 174,752 |

Per-phase syscall CU (`aten_profile.so`):

| Phase | `wide_fib_small` | `wide_fib_cairo_log5` | `wide_fib_cairo_defaults` |
|---|---:|---:|---:|
| `after_raw_bincode` (baseline only) | 100,109 | 196,485 | 1,219,124 |
| `after_decode_checked` | 120,236 | 238,605 | 1,280,108 |
| `after_commit_trees` (includes `bind_transcript`) | 391,090 | 391,087 | 391,090 |
| `after_oods_check` | 526,092 | 528,481 | 540,909 |
| `after_fri_commit_and_pow` | 65,975 | 86,797 | 93,459 |
| `after_merkle_tree_0` | 21,693 | 33,430 | 37,983 |
| `after_merkle_tree_1` | 31,031 | 225,830 | 438,689 |
| `after_merkle_tree_2` | 11,809 | 89,049 | 216,354 |
| `after_fri_answers` | 696,182 | 2,217,176 | 3,312,281 |
| `after_fri_decommit` | 98,647 | 895,773 | 5,144,320 |

## Differential and exhaustive rejection results

- **Exhaustive single-bit flips (`aten-verifier` host release test):** all `46,560` single-bit flips on `wide_fib_small.bincode` (`5,820 * 8`) rejected with an ordinary error (`0` accepted, `0` panics).
- **In-VM per-rule rejection (`vm_rejects_every_rule_with_exact_error_code`):** all 33 negative test cases across every custom error code `Custom(1)` through `Custom(15)` on `aten.so` under `500,000,000` CU / `256 KiB` (same budget valid fixtures pass under) returned the exact expected custom error code matching native `verify_syscall`.
- **Native vs in-VM differential suite (`native_and_vm_agree_on_220_mutants`):** `221` mutants on `wide_fib_cairo_log5.bincode` (180 deterministic single-byte flips spanning the entire proof + 29 structural/field/config/panic-reproducer mutants + 12 truncation cuts):
  - `accepted = 0`, `panics = 0`, `exact_code_matches = 221 / 221`.
  - Breakdown by custom error code: `Custom(1): 26`, `Custom(2): 3`, `Custom(3): 1`, `Custom(4): 167`, `Custom(6): 1`, `Custom(7): 2`, `Custom(8): 1`, `Custom(9): 2`, `Custom(10): 2`, `Custom(11): 1`, `Custom(12): 2`, `Custom(13): 3`, `Custom(14): 9`, `Custom(15): 1`.

## Commands to reproduce

Clean Ubuntu runner (CI):

```bash
bash scripts/ci-program.sh
```

WSL Ubuntu (4 GB RAM, serialized build lock, 1.8 GB test cap):

```bash
export CARGO_TARGET_DIR="$HOME/.cache/aten/target-s-two-vm-spike"
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="prlimit --as=1800000000 --"

flock -w 7200 ~/.cache/aten/build.lock cargo test --release -p aten-verifier -j 1
flock -w 7200 ~/.cache/aten/build.lock cargo-build-sbf --manifest-path programs/aten/Cargo.toml --sbf-out-dir "$CARGO_TARGET_DIR/deploy" -- -j 1
flock -w 7200 ~/.cache/aten/build.lock cargo-build-sbf --manifest-path programs/aten-profile/Cargo.toml --sbf-out-dir "$CARGO_TARGET_DIR/deploy" -- -j 1

export ATEN_SO="$CARGO_TARGET_DIR/deploy/aten.so"
export ATEN_PROFILE_SO="$CARGO_TARGET_DIR/deploy/aten_profile.so"
export CARGO_TARGET_DIR="$HOME/.cache/aten/target-vm-tests"
(cd tests/vm-tests && flock -w 7200 ~/.cache/aten/build.lock cargo test --release -j 1 -- --nocapture --test-threads=1)
```

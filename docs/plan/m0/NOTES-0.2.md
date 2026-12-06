# Milestone 0, Step 0.2 sound core notes

Date: 6 December 2026
Branch: `t3/s-two-vm-spike`
Upstream pin: `starkware-libs/proving@303c0167b2cfaab57d1e4eb9e22bb76b605a6e28` (0 lines edited in upstream `stwo` or `stwo-constraint-framework`)

## Summary of implementation

1. **Pinned security configurations (`crates/aten-verifier/src/config.rs`):**
   - `SecurityConfig` has private fields and no public constructor.
   - `SECURITY_CAIRO_DEFAULT` pins Cairo prover defaults (`pow_bits = 26`, `log_last_layer_degree_bound = 0`, `log_blowup_factor = 1`, `n_queries = 70`, `fold_step = 1`; 96-bit conjectured soundness).
   - `SECURITY_TEST_SMALL` (`pow_bits = 10`, `n_queries = 3`, `log_blowup_factor = 1`, 13-bit test config) exists only under `#[cfg(any(test, feature = "test-params"))]`. `programs/aten` enforces `const _: () = assert!(!aten_verifier::TEST_PARAMS_ENABLED)` at compile time so Cargo feature unification cannot pull `test-params` into `aten`.
   - Compile-time `const _: ()` assertions enforce `n_queries > 0`, `log_blowup_factor in 1..=16`, `log_last_layer_degree_bound <= 10`, `fold_step >= 1`, `security_bits() >= 96` (`MIN_PRODUCTION_SECURITY_BITS`), and `OODS_POW_BITS >= 16`.
   - `config_id(PcsConfig) -> [u8; 32]` hashes a domain tag (`"aten:config:v1"`), every field of `PcsConfig`, and `OODS_POW_BITS` with Keccak-256.
2. **Sealed `Statement` abstraction (`crates/aten-verifier/src/statement.rs`):**
   - `Statement` extends a private `sealed::Sealed` supertrait so external crates cannot implement `Statement` or spoof another statement's `id()` with weaker constraints (Review E finding 1). All internal AIR hooks (`component`, `lifting_log_sizes`, `trace_log_degree_bounds`, `sampled_values_lens`) live on `sealed::Sealed`; `WideFibonacciEval` and `WideFibonacciComponent` live inside private `mod statement` and are unreachable from outside the crate.
   - `WideFibonacciStatement` enforces `4 <= log_n_rows <= 20` and computes `id()` inside the crate via Keccak-256 over `"aten:statement:v1"`, `"wide_fibonacci"`, `FIB_SEQUENCE_LENGTH = 100u64`, and `n_rows = 1u64 << log_n_rows`.
   - `ProofShape` has private fields and derives exact tree counts, mask sample counts, queried column counts, preprocessed-empty flag, FRI inner layer count, last-layer polynomial `log_size` and length, and a per-statement `max_proof_bytes` cap.
3. **Transcript binding (`crates/aten-verifier/src/transcript.rs`):**
   - `bind_transcript(channel, statement_id, config)` mixes `TRANSCRIPT_DOMAIN_WORDS` (`"aten:transcript:v1\0\0"`), `config.fri_params.mix_into(channel)`, `[config.trace_lifting_log_size, config.preprocessed_lifting_log_size]`, and `statement_id` as eight big-endian `u32` words into a fresh channel before the first commitment.
   - `tools/gen-fixture` calls `bind_transcript` on both prover and verifier sides and regenerated all fixtures in `tests/fixtures/` (`wide_fib_small`, `wide_fib_cairo_log5`, `wide_fib_cairo_defaults`, plus 7 binding-negative fixtures).
4. **Zero-allocation upfront validation and strict decoding (`crates/aten-verifier/src/decode.rs`):**
   - `validate_proof_bytes_zero_alloc(bytes, shape, hash_bytes) -> Result<ProofRegionOffsets, VerifierError>` walks raw bincode fixint bytes once without allocating and enforces every `decode_checked` rule before `bincode::deserialize` ever allocates a single byte (Review E finding 2, D6 foundation for Step 0.4):
     - `ProofTooLarge` (`6`): rejects `bytes.len() > shape.max_proof_bytes`.
     - `ConfigMismatch` (`2`): parses the 32-byte `PcsConfig` header directly and requires exact equality with `shape.pcs_config`.
     - `CommitmentCountMismatch` (`3`): requires exact `shape.n_trees`.
     - `SampledValuesShapeMismatch` (`7`): exact tree, column, and mask-point counts before any allocation.
     - `DecommitmentShapeMismatch` (`8`): exact decommitment tree count (`pcs/verifier.rs` `zip_eq` guard).
     - `PreprocessedNotEmpty` (`10`): requires empty `decommitments[0].hash_witness` and `queried_values[0]` when tree 0 is empty.
     - `QueriedValuesShapeMismatch` (`9`): exact tree count, column counts, and uniform query length across columns.
     - `QueryDependentLengthExceeded` (`13`): bounds `decommitments` witness, `queried_values` length (`1..=n_queries`), and FRI first/inner layer value witnesses and Merkle hash witnesses.
     - `FriInnerLayerCountMismatch` (`11`): exact FRI inner layer count.
     - `LastLayerPolyShapeMismatch` (`12`): exact `coeffs.len()` and private `log_size` read directly from raw bytes without calling `LinePoly::len()` (`poly/line.rs:146` guard).
     - `NonCanonicalFieldElement` (`14`): every `M31 < 2^31 - 1` across `sampled_values`, `queried_values`, `fri_proof.first_layer.fri_witness`, `fri_proof.inner_layers[*].fri_witness`, and `fri_proof.last_layer_poly` (`m31.rs:82,98` guard).
     - `Decode` (`1`): rejects truncated streams and trailing bytes (`cur.pos != bytes.len()` plus bincode `with_fixint_encoding`, `with_limit(bytes.len())`, `reject_trailing_bytes`).
5. **Sealed verification API and Solana programs (`crates/aten-verifier/src/lib.rs`, `programs/aten/`, `programs/aten-profile/`):**
   - `Verdict { proof_hash, statement_id, config_id }` has private fields, getters only, and no public constructor.
   - `verify(bytes, statement)` (software Keccak) and `verify_syscall(bytes, statement)` (`sol_keccak256` on SBF, `sha3` on host) are pinned to `SECURITY_CAIRO_DEFAULT`, run `decode_checked`, run shared `check_exact_queried_value_counts` (returning `QueriedValuesCountMismatch` code `15` to prevent `vcs_lifted/verifier.rs:119` panics), run `bind_transcript`, and call full upstream `stwo::core::verifier::verify`.
   - Old `verify_wide_fibonacci*` and `StatementConfig` are deleted.
   - Four `compile_fail` doctests assert that external crates cannot implement `Statement`, construct `Verdict`, construct `SecurityConfig` (e.g. `pow_bits = 0`), or construct `WideFibonacciStatement` directly.
   - `programs/aten-spike` is replaced by `programs/aten` (single instruction calling `verify_syscall`, logging `proof_hash`, `statement_id`, `config_id`, and heap stats, returning `ProgramError::Custom(err.error_code())`).
   - `programs/aten-profile` calls the shared `check_exact_queried_value_counts` (Review E finding 3), logs separate `after_raw_bincode`, `after_decode_checked`, and `after_query_count_check` phase markers plus heap stats, and always returns `ProgramError::Custom(99)` (`ERR_PROFILE_ONLY`, never a verdict).

## Public surface of `crates/aten-verifier` (Review E finding 1)

Internal modules `config`, `decode`, `statement`, `transcript` (and `syscall_keccak` in default builds) are private (`mod`). Nothing exposed below lets a caller influence constraints, shape, configuration, or any of the three identifiers in a `Verdict`.

### Production public surface (default features; used by `programs/aten` and `tools/gen-fixture`)

- `pub const TEST_PARAMS_ENABLED: bool`: compile-time flag checked by `programs/aten` (`assert!(!TEST_PARAMS_ENABLED)`) to block `test-params` feature unification.
- `pub const MIN_PRODUCTION_SECURITY_BITS: u32`: read-only constant (`96`); cannot alter verifier parameters.
- `pub const SECURITY_CAIRO_DEFAULT: SecurityConfig`: read-only pinned 96-bit configuration constant.
- `pub struct SecurityConfig`: private fields, read-only getters (`pow_bits`, `log_blowup_factor`, `log_last_layer_degree_bound`, `n_queries`, `fold_step`, `security_bits`), no public constructor.
- `pub fn config_id(config: PcsConfig) -> [u8; 32]`: pure Keccak hash helper for fixture metadata; never feeds into verification or `Verdict` construction.
- `pub const FIB_SEQUENCE_LENGTH: usize`: read-only AIR constant (`100`) shared with `tools/gen-fixture`.
- `pub const WIDE_FIB_MIN_LOG_N_ROWS: u32`: read-only statement lower bound (`4`).
- `pub const WIDE_FIB_MAX_LOG_N_ROWS: u32`: read-only statement upper bound (`20`).
- `pub trait Statement`: sealed via private `sealed::Sealed` with read-only `id(&self) -> [u8; 32]` only; cannot be implemented outside `aten-verifier`.
- `pub struct WideFibonacciStatement`: private `log_n_rows`, validated constructor `new(log_n_rows)`, read-only getters (`log_n_rows`, `sequence_length`, `n_rows`, `pcs_config_default`); constraints and `id()` are fixed inside the crate.
- `pub fn bind_transcript<C: Channel>(channel, statement_id, config)`: pure Fiat-Shamir channel mixer required by `tools/gen-fixture` prover; cannot construct a `Verdict`.
- `pub struct Verdict`: private fields, read-only getters (`proof_hash`, `statement_id`, `config_id`), no public constructor; returned only after full upstream verification succeeds.
- `pub enum VerifierError`: error enum with read-only `error_code(&self) -> u32`; represents rejection only.
- `pub fn verify<S: Statement>(bytes, statement) -> Result<Verdict, VerifierError>`: pinned to `SECURITY_CAIRO_DEFAULT` and sealed `Statement`; runs full checked verification with software Keccak.
- `pub fn verify_syscall<S: Statement>(bytes, statement) -> Result<Verdict, VerifierError>`: pinned to `SECURITY_CAIRO_DEFAULT` and sealed `Statement`; runs full checked verification with `sol_keccak256` syscall hasher.

### Test/profiling-only public surface (`#[cfg(any(test, feature = "test-params"))]`, prohibited from `programs/aten` at compile time)

- `pub const SECURITY_TEST_SMALL: SecurityConfig`: read-only 13-bit test configuration constant for fast small-fixture tests and profiling.
- `pub struct ProofShape`: private fields, read-only getters, constructors `for_default` / `for_test_small` only over sealed `Statement`.
- `pub struct ProofRegionOffsets`: plain `usize` byte offsets returned by `validate_proof_bytes_zero_alloc`.
- `pub fn validate_proof_bytes_zero_alloc(bytes, shape, hash_bytes) -> Result<ProofRegionOffsets, VerifierError>`: pure zero-alloc validator returning offsets; cannot produce a `Verdict`.
- `pub fn decode_checked<H>(bytes, shape) -> Result<StarkProof<H>, VerifierError>`: pure decoder used by `aten-profile` and VM tests; cannot produce a `Verdict`.
- `pub fn check_exact_queried_value_counts<MC>(proof, statement_id, config, shape) -> Result<(), VerifierError>`: shared post-sampling validator called by both `verify_inner` and `aten-profile`; cannot produce a `Verdict`.
- `pub fn verify_test_small<S: Statement>(bytes, statement) -> Result<Verdict, VerifierError>`: small-config verifier for host unit tests only (unreachable from `programs/aten`).
- `pub fn verify_syscall_test_small<S: Statement>(bytes, statement) -> Result<Verdict, VerifierError>`: small-config syscall verifier for host unit tests only (unreachable from `programs/aten`).
- `WideFibonacciStatement::{pcs_config_test_small, profile_component, profile_trace_log_degree_bounds}`: read-only accessors for `aten-profile` and host tests; cannot alter constraints or `id()`.
- `pub mod syscall_keccak`: `SolanaKeccak256Hasher`, `SolanaKeccak256Channel`, `SolanaKeccak256MerkleChannel`, `keccak256v` exposed for `aten-profile` and byte-equivalence tests; cannot mint a `Verdict`.

## Solana heap OOM bugs caught and fixed

1. **Corrupted `u64` length prefix (`byte_flip_001_off_148`):** during the initial 220-mutant differential VM run, a single-bit flip turned a zero `Vec` length into `2^32`. `serde`'s `cautious_size_hint` attempted a 1 MiB pre-allocation, which succeeded on host (hitting EOF) but OOM-aborted on Solana's 256 KiB heap.
2. **Valid-footprint inflated shape count (Review E finding 2):** in `wide_fib_cairo_log5`, replacing the zero `u64` column count at byte 152 with `12,000` and inserting `12,000` empty vectors (`119,788` bytes <= `162,304` cap) passed a shape-blind footprint walk, causing `bincode` to request `288,000` bytes (> 256 KiB heap) before shape checks ran.

Fix: `validate_proof_bytes_zero_alloc` now checks every fixed length prefix for exact equality and every query-dependent length prefix against its upper bound (plus config, canonical `M31`, `LinePoly::log_size`, and EOF) before `bincode::deserialize` allocates a single byte. Astra's `119,788`-byte case now returns `SampledValuesShapeMismatch` (`Custom(7)`) in `7,267` CU inside `wide_fib_cairo_log5`'s own `128 KiB` heap frame with zero heap allocation.

## Audit against `DECISIONS.md` (D1, D2, D5, D6)

Every item in D1, D2, and D5 is implemented as written, and the standalone zero-allocation walk matches D6's format requirement for Step 0.4:
- **D1 row 1 (`proof.config` equality, constant config only):** enforced in `config.rs` and `decode.rs` (`ConfigMismatch`, code `2`); no public verifier takes a configuration.
- **D1 row 2 (full config mixed into channel):** enforced by `bind_transcript` in `transcript.rs` on both prover (`gen-fixture`) and verifier (`verify_inner`).
- **D1 row 3 (exact commitment count and vector shapes):** enforced zero-alloc in `decode.rs` (`CommitmentCountMismatch`, `SampledValuesShapeMismatch`, `DecommitmentShapeMismatch`, `QueriedValuesShapeMismatch`, `PreprocessedNotEmpty`, `FriInnerLayerCountMismatch`, `LastLayerPolyShapeMismatch`, `QueryDependentLengthExceeded`).
- **D1 row 4 (strict decode, no trailing bytes, canonical encoding):** enforced in `decode.rs` (`validate_proof_bytes_zero_alloc` + `with_fixint_encoding` + `with_limit` + `reject_trailing_bytes`).
- **D1 row 5 (no reachable upstream panics, canonical M31, `overflow-checks = true`):** `overflow-checks = true` in all three workspace release profiles; all five recorded upstream panic sites (`m31.rs:82`, `m31.rs:98`, `vcs_lifted/verifier.rs:119`, `poly/line.rs:146`, `pcs/verifier.rs` `zip_eq`) return ordinary errors (`14`, `14`, `15`, `12`, `8`) on both production and profiling paths.
- **D1 row 6 (`n_queries > 0` and >= 96-bit security compile-time assertions):** enforced in `config.rs` `const _: ()`, plus `TEST_PARAMS_ENABLED` compile-time prohibition in `programs/aten/src/lib.rs`.
- **D2 (bound verdict):** `Verdict { proof_hash, statement_id, config_id }` logged on chain and returned only by `verify*` for sealed `Statement` implementations.
- **D5 (exhaustive single-bit flips on small fixture):** `exhaustive_single_bit_flips_on_small_fixture_all_rejected` flips all `5,820 * 8 = 46,560` bits of `wide_fib_small.bincode` and asserts 0 acceptances and 0 panics.
- **D6 (shared zero-alloc walk):** `validate_proof_bytes_zero_alloc` is a standalone function over `&[u8]` and `&ProofShape` returning `ProofRegionOffsets`, ready for Step 0.4 without building the full offset table yet.

## Bite record (every rule broken, shown to fail, and restored)

### Core sound-core rules (Step 0.2 initial pass, commit `e62d25b`)

| # | Rule / D1 row | Temporary break | Command | Observed failing output |
|---|---|---|---|---|
| 1 | `ProofTooLarge` (`decode.rs`) | `if false && bytes.len() > shape.max_proof_bytes` | `cargo test --release -p aten-verifier -j 1 decode::tests::rejects_proof_too_large` | `exit 101`: panicked at `decode.rs:434:9`: `assertion failed: matches!(decode_checked::<Keccak256MerkleHasher>(&oversized, &shape), ...)` |
| 2 | Trailing bytes (D1 row 4, `decode.rs`) | `.reject_trailing_bytes()` -> `.allow_trailing_bytes()` | `... decode::tests::rejects_trailing_bytes_and_truncation` | `exit 101`: panicked at `decode.rs:445:9`: `assertion failed: matches!(decode_checked::<Keccak256MerkleHasher>(&with_trailing, &shape), ...)` |
| 3 | `ConfigMismatch` (D1 row 1, `decode.rs`) | `if false && proof.config != shape.pcs_config` | `... decode::tests::rejects_config_mismatch` | `exit 101`: panicked at `decode.rs:474:13`: `assertion failed: matches!(decode_checked::<Keccak256MerkleHasher>(&bytes, &shape), ...)` |
| 4 | `CommitmentCountMismatch` (D1 row 3, `decode.rs`) | `if false && proof.commitments.len() != shape.n_trees` | `... decode::tests::rejects_commitment_count_mismatch` | `exit 101`: panicked at `decode.rs:488:9`: `assertion failed: matches!(decode_checked::<Keccak256MerkleHasher>(&serialize(&extra), &shape), ...)` |
| 5 | `SampledValuesShapeMismatch` (D1 row 3, `decode.rs`) | `if false && col_samples.len() != expected_len` | `... decode::tests::rejects_sampled_values_shape_mismatch` | `exit 101`: panicked at `decode.rs:528:9`: `assertion failed: matches!(decode_checked::<Keccak256MerkleHasher>(&serialize(&extra_sample), ...)` |
| 6 | `DecommitmentShapeMismatch` (`pcs/verifier.rs` `zip_eq`, `decode.rs`) | `if false && proof.decommitments.len() != shape.n_trees` | `... tests::no_upstream_panic_on_known_reproducers` | `exit 101`: panicked at `itertools-0.12.1/src/zip_eq_impl.rs:50:17` |
| 7 | `PreprocessedNotEmpty` (Review A finding 2, `decode.rs`) | `if false && shape.preprocessed_empty && !proof.decommitments[0].hash_witness.is_empty()` | `... decode::tests::rejects_decommitment_shape_and_nonempty_preprocessed` | `exit 101`: panicked at `decode.rs:560:9`: `assertion failed: matches!(decode_checked::<Keccak256MerkleHasher>(&serialize(&junk_pp), ...)` |
| 8 | `QueriedValuesShapeMismatch` (`decode.rs`) | `if false && tree_vals.len() != expected_cols` | `... decode::tests::rejects_queried_values_shape_and_bounds` | `exit 101`: panicked at `decode.rs:581:9`: `assertion failed: matches!(decode_checked::<Keccak256MerkleHasher>(&serialize(&missing_col), ...)` |
| 9 | `QueryDependentLengthExceeded` (`decode.rs`) | `if false && (col_vals.is_empty() \|\| col_vals.len() > n_queries)` | `... decode::tests::rejects_queried_values_shape_and_bounds` | `exit 101`: panicked at `decode.rs:601:9`: `assertion failed: matches!(decode_checked::<Keccak256MerkleHasher>(&serialize(&too_many_q), ...)` |
| 10 | `FriInnerLayerCountMismatch` (`decode.rs`) | `if false && proof.fri_proof.inner_layers.len() != shape.n_fri_inner_layers` | `... decode::tests::rejects_fri_inner_layer_count_and_last_layer_log_size_panic` | `exit 101`: panicked at `decode.rs:622:9`: `assertion failed: matches!(decode_checked::<Keccak256MerkleHasher>(&serialize(&fewer_layers), ...)` |
| 11 | `LastLayerPolyShapeMismatch` (`poly/line.rs:146`, `decode.rs`) | Skipped `check_last_layer_poly(...)` | `... tests::no_upstream_panic_on_known_reproducers` | `exit 101`: panicked at `stwo/src/core/poly/line.rs:147:9` |
| 12 | `NonCanonicalFieldElement` (D1 row 5, `m31.rs:82,98`, `decode.rs`) | `if false && v.0 >= P` in `check_m31` | `... tests::no_upstream_panic_on_known_reproducers` | `exit 101`: panicked at `lib.rs:464:9`: `assertion failed: matches!(verify_test_small(&serialize(&p_m31_add), &s4), ...)` |
| 13 | `QueriedValuesCountMismatch` (D1 row 5, `vcs_lifted/verifier.rs:119`, `lib.rs`) | Commented out `check_exact_queried_value_counts` | `... tests::no_upstream_panic_on_known_reproducers` | `exit 101`: panicked at `stwo/src/core/vcs_lifted/verifier.rs:119:13`: `assertion 'left == right' failed` |
| 14 | Transcript binding (D1 row 2, D2, D5, `transcript.rs`) | Made `bind_transcript` a no-op | `... tests::binding_rejects_unbound_wrong_statement_and_altered_configs` | `exit 101`: panicked at `lib.rs:381:9`: `assertion failed: matches!(verify_test_small(unbound, &s4), Err(VerifierError::Verify(_)))` |
| 15a | Compile-time security >= 96 bits (D1 row 6, `config.rs`) | Set `SECURITY_CAIRO_DEFAULT` `pow_bits` to `0` | `cargo test --release --no-run -p aten-verifier -j 1` | `exit 101`: `error[E0080]: evaluation panicked: assertion failed: SECURITY_CAIRO_DEFAULT.security_bits() >= MIN_PRODUCTION_SECURITY_BITS` |
| 15b | Compile-time `n_queries > 0` (D1 row 6, `config.rs`) | Set `SECURITY_CAIRO_DEFAULT` `n_queries` to `0` | `cargo test --release --no-run -p aten-verifier -j 1` | `exit 101`: `error[E0080]: evaluation panicked: assertion failed: SECURITY_CAIRO_DEFAULT.n_queries > 0` |
| 16 | In-VM reject suite (Review A finding 5, `programs/aten/src/lib.rs`) | Returned `Ok(())` when `err.error_code() == 4`, rebuilt `aten.so` | `cargo test --release -j 1 vm_rejects_every_rule_with_exact_error_code` | `exit 101`: panicked at `tests/aten_vm.rs:146:5`: `rule_verify_oods_pow: expected Custom(4), but transaction succeeded (cu=259906)` |

### Review E fix-round bite checks (commit `9ad2471`)

| # | Finding / bound | Temporary break | Command | Observed failing output |
|---|---|---|---|---|
| F2 | Zero-alloc `sampled_values` exact-shape walk (`decode.rs`) | Replaced exact-shape loop with shape-blind walk | `cargo test --release -p aten-verifier -j 1 decode::tests::rejects_sampled_values_shape_mismatch_and_astra_12000_cols_case` | `exit 101`: panicked at `decode.rs:549:9`: `assertion failed: matches!(decode_checked::<Keccak256MerkleHasher>(&serialize(&extra_tree), ...)` |
| F3 | `aten-profile` shared `check_exact_queried_value_counts` (`profile.rs`) | Commented out `check_exact_queried_value_counts` call | `cd tests/vm-tests && cargo test --release -j 1 vm_profile_rejects_shortened_queried_values_without_panic` | `exit 101`: panicked at `stwo/src/core/vcs_lifted/verifier.rs:119:13`: `assertion 'left == right' failed (left: 41, right: 42)` |
| F4 | `TEST_PARAMS_ENABLED` prohibition (`programs/aten/src/lib.rs`) | Built `programs/aten` with `--features aten-verifier/test-params` | `cargo-build-sbf --manifest-path programs/aten/Cargo.toml -- --features aten-verifier/test-params -j 1` | `exit 1`: `error[E0080]: evaluation panicked: programs/aten must never be built with aten-verifier/test-params enabled` |
| F5a | Trace Merkle witness upper bound (`decode.rs`) | `if false && n_hashes > max_trace_witness as u64` | `cargo test --release -p aten-verifier -j 1 decode::tests::rejects_oversized_trace_and_fri_witness_containers` | `exit 101`: panicked at `decode.rs:704:9`: `assertion failed: matches!(decode_checked::<Keccak256MerkleHasher>(&serialize(&over_trace_hw), ...)` |
| F5b | FRI first-layer value-witness bound (`decode.rs`) | `if false && first_fw > max_fri_witness as u64` | `... decode::tests::rejects_oversized_trace_and_fri_witness_containers` | `exit 101`: panicked at `decode.rs:714:9`: `assertion failed: matches!(decode_checked::<Keccak256MerkleHasher>(&serialize(&over_first_fw), ...)` |
| F5c | FRI first-layer hash-witness bound (`decode.rs`) | `if false && first_hw > max_first_layer_hashes as u64` | `... decode::tests::rejects_oversized_trace_and_fri_witness_containers` | `exit 101`: panicked at `decode.rs:724:9`: `assertion failed: matches!(decode_checked::<Keccak256MerkleHasher>(&serialize(&over_first_hw), ...)` |
| F5d | FRI inner-layer value-witness bound (`decode.rs`) | `if false && fw > max_fri_witness as u64` | `... decode::tests::rejects_oversized_trace_and_fri_witness_containers` | `exit 101`: panicked at `decode.rs:733:9`: `assertion failed: matches!(decode_checked::<Keccak256MerkleHasher>(&serialize(&over_inner_fw), ...)` |
| F5e | FRI inner-layer hash-witness bound (`decode.rs`) | `if false && hw > max_layer_hashes as u64` | `... decode::tests::rejects_oversized_trace_and_fri_witness_containers` | `exit 101`: panicked at `decode.rs:745:9`: `assertion failed: matches!(decode_checked::<Keccak256MerkleHasher>(&serialize(&over_inner_hw), ...)` |

## Measurements (bound + checked verification with `sol_keccak256` syscall, after Review E fix round)

### Program and regenerated bound fixture sizes

| Artifact | Size (bytes) | Notes |
|---|---:|---|
| `aten.so` | 438,896 | Production verifier (`verify_syscall`, `SECURITY_CAIRO_DEFAULT` only, `TEST_PARAMS_ENABLED == false`, 9 ELF sections, zero `.data.*`/`.bss.*`). Down from 497,784 B in 0.1 and 443,504 B before the single-pass walk. |
| `aten_profile.so` | 544,552 | Measurement-only phase profiler (calls shared `check_exact_queried_value_counts`, always returns `Custom(99)` on valid proofs, 9 ELF sections, zero `.data.*`/`.bss.*`). |
| `tests/fixtures/wide_fib_small.bincode` | 5,820 | Bound, `log_n_rows=4`, `SECURITY_TEST_SMALL` (3 queries, 10 PoW bits, 13-bit test config), 3 distinct queries. |
| `tests/fixtures/wide_fib_cairo_log5.bincode` | 23,788 | Bound, `log_n_rows=5`, `SECURITY_CAIRO_DEFAULT` (70 queries, 26 PoW bits, 96-bit), 42 distinct queries. |
| `tests/fixtures/wide_fib_cairo_defaults.bincode` | 72,220 | Bound, `log_n_rows=10`, `SECURITY_CAIRO_DEFAULT` (70 queries, 26 PoW bits, 96-bit), 69 distinct queries. |

### Production VM execution (`aten.so`, LiteSVM 0.18.3, `sol_keccak256` syscall)

Heap frame sizes are upper bounds measured in 32 KiB steps (`vm_rejects_too_small_heap_frame` confirms every smaller 32 KiB step fails closed with `ProgramFailedToComplete`).

| Fixture | Proof (B) | Program CU | Tx CU | vs 1.4M CU | Heap frame (32 KiB upper bound) | Peak bump (B) | Peak live (B) | Total alloc (B) | Allocs |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `wide_fib_cairo_log5` | 23,788 | 4,796,679 | 4,796,735 | 3.43x | 128 KiB | 102,240 | 99,040 | 464,400 | 2,851 |
| `wide_fib_cairo_defaults` | 72,220 | 11,485,380 | 11,485,436 | 8.20x | 192 KiB | 182,176 | 176,560 | 1,172,352 | 5,029 |

Comparison to Step 0.1 spike on `wide_fib_cairo_defaults` (`sol_keccak256`):
- Program CU moved from `10,782,633` to `11,485,380` (`+702,747 CU`, `+6.5%`). The bound fixture drew 69 distinct queries instead of 67 (`72,220` B vs `70,076` B, `2,721` verification hashes vs `2,633`), `decode_checked` adds `50,781 CU` over raw strict bincode, `check_exact_queried_value_counts` adds `82,794 CU`, and `bind_transcript` + verdict hash + logging add the remainder (~103K CU).
- Peak heap bump moved from `175,424` B to `182,176` B (`+6,752` B), remaining inside the same 192 KiB heap frame upper bound.

### `decode_checked` CU cost and per-phase breakdown (`aten_profile.so`, syscall hasher)

`aten_profile.so` executes raw strict `bincode` deserialization (dropping the temporary proof) followed by `decode_checked` (`validate_proof_bytes_zero_alloc` + `bincode::deserialize`) and `check_exact_queried_value_counts`. Folding all shape, config, bound, `LinePoly`, and `M31` checks into the single zero-allocation walk reduced `decode_checked` overhead by ~10K to ~12K CU across all three fixtures compared to the post-decode pass.

| Fixture | Proof (B) | Raw bincode CU | `decode_checked` CU | `decode_checked` overhead | `check_exact_queried_value_counts` CU | Profile peak bump (B) | Profile peak live (B) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `wide_fib_small` | 5,820 | 97,649 | 105,915 | **+8,266 CU** (+0.41% of total) | 56,342 | 77,616 | 75,760 |
| `wide_fib_cairo_log5` | 23,788 | 193,555 | 223,845 | **+30,290 CU** (+0.64% of total) | 76,840 | 100,064 | 97,200 |
| `wide_fib_cairo_defaults` | 72,220 | 1,209,450 | 1,260,231 | **+50,781 CU** (+0.44% of total) | 82,794 | 179,776 | 174,752 |

Per-phase syscall CU (`aten_profile.so`):

| Phase | `wide_fib_small` | `wide_fib_cairo_log5` | `wide_fib_cairo_defaults` |
|---|---:|---:|---:|
| `after_raw_bincode` (baseline only) | 97,649 | 193,555 | 1,209,450 |
| `after_decode_checked` | 105,915 | 223,845 | 1,260,231 |
| `after_query_count_check` | 56,342 | 76,840 | 82,794 |
| `after_commit_trees` (includes `bind_transcript`) | 390,687 | 390,684 | 390,687 |
| `after_oods_check` | 526,816 | 529,205 | 541,633 |
| `after_fri_commit_and_pow` | 65,771 | 86,509 | 93,171 |
| `after_merkle_tree_0` | 21,693 | 33,430 | 37,983 |
| `after_merkle_tree_1` | 31,027 | 225,829 | 438,688 |
| `after_merkle_tree_2` | 11,820 | 89,063 | 216,368 |
| `after_fri_answers` | 696,185 | 2,217,179 | 3,312,284 |
| `after_fri_decommit` | 98,217 | 890,463 | 5,114,455 |

## Differential, profiler, and exhaustive rejection results

- **Exhaustive single-bit flips (`aten-verifier` host release test):** all `46,560` single-bit flips on `wide_fib_small.bincode` (`5,820 * 8`) rejected with an ordinary error (`0` accepted, `0` panics).
- **In-VM per-rule rejection (`vm_rejects_every_rule_with_exact_error_code`):** all 38 negative test cases across every custom error code `Custom(1)` through `Custom(15)` on `aten.so` (including Astra's 12,000-column case at `7,299` CU and all five trace/FRI witness-bound cases) under `500,000,000` CU / `256 KiB` returned the exact expected custom error code matching native `verify_syscall`.
- **Astra 12,000-column case in valid proof's heap (`vm_rejects_too_small_heap_frame`):** `119,788`-byte proof rejected with `Custom(7)` in `7,267` CU inside the `128 KiB` heap frame valid `wide_fib_cairo_log5` passes under.
- **Profiler query-count guard (`vm_profile_rejects_shortened_queried_values_without_panic`):** shortened `queried_values` on `wide_fib_cairo_log5` rejected with `Custom(15)` both natively and in `aten_profile.so` (`513,221` CU, 0 panics).
- **Native vs in-VM differential suite (`native_and_vm_agree_on_220_mutants`):** `226` mutants on `wide_fib_cairo_log5.bincode` (180 deterministic single-byte flips + 34 structural/field/config/witness-bound/panic-reproducer mutants + 12 truncation cuts):
  - `accepted = 0`, `panics = 0`, `exact_code_matches = 226 / 226`.
  - Breakdown by custom error code: `Custom(1): 14`, `Custom(2): 3`, `Custom(3): 1`, `Custom(4): 167`, `Custom(6): 1`, `Custom(7): 11`, `Custom(8): 1`, `Custom(9): 3`, `Custom(10): 2`, `Custom(11): 1`, `Custom(12): 2`, `Custom(13): 10`, `Custom(14): 9`, `Custom(15): 1`.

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

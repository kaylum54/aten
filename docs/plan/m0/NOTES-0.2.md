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
     - `AllocBudgetExceeded` (`16`): sums `len * size_of::<Elem>()` for every `Vec` inside `StarkProof<H>` and rejects when the combined decoded allocation exceeds `MAX_DECODE_ALLOC_BYTES = 147_456` (`144 KiB`), preventing combined witness allocations from exhausting Solana's 256 KiB heap (Re-review E2 finding 1).
     - `Decode` (`1`): rejects truncated streams and trailing bytes (`cur.pos != bytes.len()` plus bincode `with_fixint_encoding`, `with_limit(bytes.len())`, `reject_trailing_bytes`).
   - `decode_checked<H>` is constrained to `MerkleHasherLifted<Hash = Keccak256Hash>` with compile-time `const _: ()` assertions tying `size_of::<Keccak256Hash>()`, `<Keccak256MerkleHasher as Hasher>::Hash`, `<SolanaKeccak256Hasher as Hasher>::Hash`, `MerkleDecommitmentLifted`, and `FriLayerProof` to `KECCAK_HASH_BYTES = 32` (Re-review E2 finding 4).
5. **Sealed verification API and Solana programs (`crates/aten-verifier/src/lib.rs`, `programs/aten/`, `programs/aten-profile/`):**
   - `Verdict { proof_hash, statement_id, config_id }` has private fields, getters only, and no public constructor.
   - `verify(bytes, statement)` (software Keccak) and `verify_syscall(bytes, statement)` (`sol_keccak256` on SBF, `sha3` on host) are pinned to `SECURITY_CAIRO_DEFAULT`, run `decode_checked`, run shared `check_exact_queried_value_counts` (returning `QueriedValuesCountMismatch` code `15` to prevent `vcs_lifted/verifier.rs:119` panics, and returning `CommitmentCountMismatch` / `QueriedValuesShapeMismatch` / `PreprocessedNotEmpty` instead of panicking if called directly on an unchecked struct per Re-review E2 finding 3), run `bind_transcript`, and call full upstream `stwo::core::verifier::verify`.
   - Old `verify_wide_fibonacci*` and `StatementConfig` are deleted.
   - Four `compile_fail` doctests assert that external crates cannot implement `Statement`, construct `Verdict`, construct `SecurityConfig` (e.g. `pow_bits = 0`), or construct `WideFibonacciStatement` directly.
   - `programs/aten-spike` is replaced by `programs/aten` (single instruction calling `verify_syscall`, logging `proof_hash`, `statement_id`, `config_id`, and heap stats, returning `ProgramError::Custom(err.error_code())`).
   - `programs/aten-profile` runs `validate_proof_bytes_zero_alloc` before raw bincode deserialization (Re-review E2 finding 2), calls shared `check_exact_queried_value_counts` (Review E finding 3), logs `after_zero_alloc_walk`, `after_raw_bincode`, `after_decode_checked`, and `after_query_count_check` markers plus heap stats, and always returns `ProgramError::Custom(99)` (`ERR_PROFILE_ONLY`, never a verdict).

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

- `pub const KECCAK_HASH_BYTES: usize`: read-only constant (`32`) verified at compile time against `Keccak256Hash` and both concrete hashers.
- `pub const MAX_DECODE_ALLOC_BYTES: usize`: read-only measured one-transaction decode allocation ceiling (`147_456` B = `144 KiB`).
- `pub const SECURITY_TEST_SMALL: SecurityConfig`: read-only 13-bit test configuration constant for fast small-fixture tests and profiling.
- `pub struct ProofShape`: private fields, read-only getters, constructors `for_default` / `for_test_small` only over sealed `Statement`.
- `pub struct ProofRegionOffsets`: plain `usize` byte offsets plus `decode_alloc_bytes` returned by `validate_proof_bytes_zero_alloc`.
- `pub fn validate_proof_bytes_zero_alloc(bytes, shape, hash_bytes) -> Result<ProofRegionOffsets, VerifierError>`: pure zero-alloc validator returning offsets and decoded allocation total; cannot produce a `Verdict`.
- `pub fn decode_checked<H>(bytes, shape) -> Result<StarkProof<H>, VerifierError>`: pure decoder constrained to `H::Hash = Keccak256Hash`; cannot produce a `Verdict`.
- `pub fn check_exact_queried_value_counts<MC>(proof, statement_id, config, shape) -> Result<(), VerifierError>`: shared post-sampling validator that checks commitment/queried-value tree counts and returns ordinary errors rather than panicking on unchecked structs; cannot produce a `Verdict`.
- `pub fn verify_test_small<S: Statement>(bytes, statement) -> Result<Verdict, VerifierError>`: small-config verifier for host unit tests only (unreachable from `programs/aten`).
- `pub fn verify_syscall_test_small<S: Statement>(bytes, statement) -> Result<Verdict, VerifierError>`: small-config syscall verifier for host unit tests only (unreachable from `programs/aten`).
- `WideFibonacciStatement::{pcs_config_test_small, profile_component, profile_trace_log_degree_bounds}`: read-only accessors for `aten-profile` and host tests; cannot alter constraints or `id()`.
- `pub mod syscall_keccak`: `SolanaKeccak256Hasher`, `SolanaKeccak256Channel`, `SolanaKeccak256MerkleChannel`, `keccak256v` exposed for `aten-profile` and byte-equivalence tests; cannot mint a `Verdict`.

## Solana heap OOM bugs caught and fixed

1. **Corrupted `u64` length prefix (`byte_flip_001_off_148`):** during the initial 220-mutant differential VM run, a single-bit flip turned a zero `Vec` length into `2^32`. `serde`'s `cautious_size_hint` attempted a 1 MiB pre-allocation, which succeeded on host (hitting EOF) but OOM-aborted on Solana's 256 KiB heap.
2. **Valid-footprint inflated shape count (Review E finding 2):** in `wide_fib_cairo_log5`, replacing the zero `u64` column count at byte 152 with `12,000` and inserting `12,000` empty vectors (`119,788` bytes <= `162,304` cap) passed a shape-blind footprint walk, causing `bincode` to request `288,000` bytes (> 256 KiB heap) before shape checks ran.
3. **Combined individually-bounded witnesses (Re-review E2 finding 1):** in `wide_fib_cairo_defaults`, setting the first FRI hash witness to `1,540` zero hashes and each inner layer `i` to `140 * (10 - i)` zero hashes produces a `346,908`-byte proof (under the `392,704`-byte cap) where every witness passes its own bound while combined decoded vectors exceed `256 KiB`.

### Measuring `MAX_DECODE_ALLOC_BYTES = 147_456` (`144 KiB`)

To pick the budget by measurement rather than guesswork, four worst-case padded-witness families built on top of valid `wide_fib_cairo_defaults` (preserving valid OODS PoW, FRI PoW, commitments, and trace Merkle paths so `merkle_tree`, `fri_answers`, and `fri_decommit` all execute) were swept in `4,096`-byte steps inside LiteSVM's `256 KiB` (`262,144` B) heap frame:
- **Family A (`fri_first_then_inner`):** maximizes `first_layer.decommitment.hash_witness` (`1,540` hashes = `49,280` B, triggering upstream's `self.proof.decommitment.clone()` at `core/fri.rs:541`), then fills `inner_layers[*].decommitment.hash_witness`.
- **Family B (`fri_inner_only`):** preserves valid `first_layer` and pads `inner_layers[*].decommitment.hash_witness` (reaching `core/fri.rs:618`).
- **Family C (`trace_decomm`):** pads `decommitments[1..2].hash_witness` (live simultaneously with `proof.queried_values.clone()` at `core/pcs/verifier.rs:100`).
- **Family D (`fri_val_then_first_hw`):** fills `fri_witness` value vectors (`16` B steps) then FRI hash witnesses.

Observed relationship across all four families on `wide_fib_cairo_defaults` (`decode_alloc_bytes = 76,104` B, `peak_bump = 182,176` B):
- Exact linear scaling: `peak_bump = decode_alloc_bytes + 106,072` B.
- Last passing sweep point: `decode_alloc_bytes = 153,320` B (`153,336` B for Family D) -> `peak_bump = 259,392` B, returned `Custom(4)` (`Verify`).
- First OOM sweep point: `decode_alloc_bytes = 157,416` B -> `ProgramFailedToComplete` (hard OOM cliff `262,144 - 106,072 = 156,072` B).
- Chosen constant: **`MAX_DECODE_ALLOC_BYTES = 147_456` (`144 * 1024`)**. At the budget (`147,432` B for Family A and `147,448` B for Family D), `aten.so` records `peak_bump = 253,504` B (`8,640` B headroom below `262,144` B to cover 70 distinct queries vs 69 and extra FRI inner-layer verifiers up to `log_n_rows = 20`) and returns `Custom(4)` cleanly.
- Astra's `346,908`-byte combined-witness case (`decode_alloc_bytes` crosses `147,456` B mid-walk, reaching `288,008` B without cap) is rejected zero-alloc with `AllocBudgetExceeded` (`Custom(16)`) in `95,382` CU.

### Largest `log_n_rows` fitting under `MAX_DECODE_ALLOC_BYTES` in the one-transaction path

Measured `decode_alloc_bytes` of valid 70-query proofs (`n_queries = 70`, `log_blowup = 1`, `log_last_layer = 0`, `fold_step = 1`, generated with `gen-fixture` into `/tmp`):

| `log_n_rows` | Proof bytes | `decode_alloc_bytes` | Fits under `147,456` B (`144 KiB`)? |
|---:|---:|---:|---|
| 5 (`wide_fib_cairo_log5`, `q=42`) | 23,788 | 27,432 | Yes |
| 10 (`wide_fib_cairo_defaults`, `q=69`) | 72,220 | 76,104 | Yes (70-query `pow=10` sample: 77,992 B) |
| 11 | 87,084 | 90,856 | Yes |
| 12 | 107,916 | 111,720 | Yes |
| 13 | 126,684 | 130,520 | Yes |
| **14** | **140,156** | **144,024** | **Yes (largest `log_n_rows` fitting in one-tx full-decode path)** |
| 15 | 168,508 | 172,408 | No (exceeds both `147,456` B budget and `156,072` B physical 256 KiB heap cliff; requires Step 0.4 split verification) |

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

### Re-review E2 fix-round bite checks (commit `987ec73`)

| # | Finding | Temporary break | Command | Observed failing output |
|---|---|---|---|---|
| E2-1 | Decode allocation budget (`decode.rs`, `add_alloc`) | `if false && next > MAX_DECODE_ALLOC_BYTES` | `cargo test --release -p aten-verifier -j 1 decode::tests::rejects_combined_witness_alloc_budget_and_checks_hash_wire_width` | `exit 101`: panicked at `decode.rs:1001:9`: `assertion failed: matches!(validate_proof_bytes_zero_alloc(&astra_bytes, &shape10, ...)` |
| E2-2 | `aten-profile` walk before raw bincode (`profile.rs`) | Commented out `validate_proof_bytes_zero_alloc` before raw decode, rebuilt `aten_profile.so` | `cd tests/vm-tests && cargo test --release -j 1 vm_profile_rejects_malformed_before_raw_decode` | `exit 101`: `aten_profile.so` aborted with `Error: memory allocation failed, out of memory` (`ProgramFailedToComplete`, `cu=8961`) instead of `Custom(7)` |
| E2-3 | Public `check_exact_queried_value_counts` guard (`lib.rs`) | Disabled `if shape.n_trees < 2 \|\| proof.commitments.0.len() != shape.n_trees` | `cargo test --release -p aten-verifier -j 1 tests::check_exact_queried_value_counts_returns_error_on_unchecked_structure` | `exit 101`: panicked at `lib.rs:210:43`: `range end index 2 out of range for slice of length 0` |

## Measurements (bound + checked verification with `sol_keccak256` syscall, after Re-review E2 fix round)

### Program and regenerated bound fixture sizes

| Artifact | Size (bytes) | Notes |
|---|---:|---|
| `aten.so` | 441,120 | Production verifier (`verify_syscall`, `SECURITY_CAIRO_DEFAULT` only, `TEST_PARAMS_ENABLED == false`, `MAX_DECODE_ALLOC_BYTES = 147_456`, 9 ELF sections, zero `.data.*`/`.bss.*`). Down from 497,784 B in 0.1. |
| `aten_profile.so` | 547,256 | Measurement-only phase profiler (runs zero-alloc walk first, calls shared `check_exact_queried_value_counts`, always returns `Custom(99)` on valid proofs, 9 ELF sections, zero `.data.*`/`.bss.*`). |
| `tests/fixtures/wide_fib_small.bincode` | 5,820 | Bound, `log_n_rows=4`, `SECURITY_TEST_SMALL` (3 queries, 10 PoW bits, 13-bit test config), 3 distinct queries, `decode_alloc_bytes = 9,416` B. |
| `tests/fixtures/wide_fib_cairo_log5.bincode` | 23,788 | Bound, `log_n_rows=5`, `SECURITY_CAIRO_DEFAULT` (70 queries, 26 PoW bits, 96-bit), 42 distinct queries, `decode_alloc_bytes = 27,432` B. |
| `tests/fixtures/wide_fib_cairo_defaults.bincode` | 72,220 | Bound, `log_n_rows=10`, `SECURITY_CAIRO_DEFAULT` (70 queries, 26 PoW bits, 96-bit), 69 distinct queries, `decode_alloc_bytes = 76,104` B. |

### Production VM execution (`aten.so`, LiteSVM 0.18.3, `sol_keccak256` syscall)

Heap frame sizes are upper bounds measured in 32 KiB steps (`vm_rejects_too_small_heap_frame` confirms every smaller 32 KiB step fails closed with `ProgramFailedToComplete`).

| Fixture | Proof (B) | Program CU | Tx CU | vs 1.4M CU | Heap frame (32 KiB upper bound) | Peak bump (B) | Peak live (B) | Total alloc (B) | Allocs |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `wide_fib_cairo_log5` | 23,788 | 4,821,742 | 4,821,798 | 3.44x | 128 KiB | 102,240 | 99,040 | 464,400 | 2,851 |
| `wide_fib_cairo_defaults` | 72,220 | 11,511,608 | 11,511,664 | 8.22x | 192 KiB | 182,176 | 176,560 | 1,172,352 | 5,029 |

Comparison to Step 0.1 spike on `wide_fib_cairo_defaults` (`sol_keccak256`):
- Program CU moved from `10,782,633` to `11,511,608` (`+728,975 CU`, `+6.8%`). The bound fixture drew 69 distinct queries instead of 67 (`72,220` B vs `70,076` B, `2,721` verification hashes vs `2,633`), `validate_proof_bytes_zero_alloc` takes `96,032 CU` (`decode_checked` overhead `+76,811 CU` over raw strict bincode), `check_exact_queried_value_counts` takes `82,876 CU`, and `bind_transcript` + verdict hash + logging add the remainder.
- Peak heap bump moved from `175,424` B to `182,176` B (`+6,752` B), remaining inside the same 192 KiB heap frame upper bound.

### `decode_checked` CU cost and per-phase breakdown (`aten_profile.so`, syscall hasher)

`aten_profile.so` executes `validate_proof_bytes_zero_alloc` first, then raw strict `bincode` deserialization (dropping the temporary proof), followed by `decode_checked` and `check_exact_queried_value_counts`.

| Fixture | Proof (B) | Zero-alloc walk CU | Raw bincode CU | `decode_checked` CU | `decode_checked` overhead | `check_exact_queried_value_counts` CU | Profile peak bump (B) | Profile peak live (B) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `wide_fib_small` | 5,820 | 51,654 | 102,329 | 135,359 | **+33,030 CU** | 56,340 | 77,616 | 75,760 |
| `wide_fib_cairo_log5` | 23,788 | 73,617 | 199,041 | 254,306 | **+55,265 CU** | 76,922 | 100,064 | 97,200 |
| `wide_fib_cairo_defaults` | 72,220 | 96,032 | 1,226,702 | 1,303,513 | **+76,811 CU** | 82,876 | 179,776 | 174,752 |

Per-phase syscall CU (`aten_profile.so`):

| Phase | `wide_fib_small` | `wide_fib_cairo_log5` | `wide_fib_cairo_defaults` |
|---|---:|---:|---:|
| `after_zero_alloc_walk` | 51,654 | 73,617 | 96,032 |
| `after_raw_bincode` (baseline only) | 102,329 | 199,041 | 1,226,702 |
| `after_decode_checked` | 135,359 | 254,306 | 1,303,513 |
| `after_query_count_check` | 56,340 | 76,922 | 82,876 |
| `after_commit_trees` (includes `bind_transcript`) | 390,468 | 390,465 | 390,468 |
| `after_oods_check` | 526,812 | 529,201 | 541,629 |
| `after_fri_commit_and_pow` | 65,757 | 86,579 | 93,241 |
| `after_merkle_tree_0` | 21,691 | 33,428 | 37,981 |
| `after_merkle_tree_1` | 31,038 | 225,901 | 438,819 |
| `after_merkle_tree_2` | 11,833 | 89,137 | 216,501 |
| `after_fri_answers` | 696,182 | 2,217,176 | 3,312,281 |
| `after_fri_decommit` | 98,259 | 890,823 | 5,115,756 |

## Differential, profiler, and exhaustive rejection results

- **Exhaustive single-bit flips (`aten-verifier` host release test):** all `46,560` single-bit flips on `wide_fib_small.bincode` (`5,820 * 8`) rejected with an ordinary error (`0` accepted, `0` panics).
- **In-VM per-rule rejection (`vm_rejects_every_rule_with_exact_error_code`):** all 38 negative test cases across `Custom(1)` through `Custom(15)` on `aten.so` under `500,000,000` CU / `256 KiB` returned the exact expected custom error code matching native `verify_syscall`.
- **Decode allocation budget (`vm_enforces_decode_alloc_budget_for_astra_and_at_budget_proofs`):** Astra's `346,908`-byte combined-witness case returned `Custom(16)` (`95,382` CU); proofs padded right under `147,456` B (`147,432` B FRI hash witness and `147,448` B FRI val+hash witness) both returned `Custom(4)` with `peak_bump = 253,504` B inside the `256 KiB` heap frame.
- **Astra 12,000-column case in valid proof's heap (`vm_rejects_too_small_heap_frame`):** `119,788`-byte proof rejected with `Custom(7)` in `7,478` CU inside the `128 KiB` heap frame valid `wide_fib_cairo_log5` passes under.
- **Profiler guards (`vm_profile_rejects_malformed_before_raw_decode`, `vm_profile_rejects_shortened_queried_values_without_panic`):** in `aten_profile.so`, Astra's 12,000-column case returns `Custom(7)` (`8,054` CU), Astra's combined-witness case returns `Custom(16)` (`95,926` CU), and shortened `queried_values` returns `Custom(15)` (`622,327` CU, 0 panics).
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

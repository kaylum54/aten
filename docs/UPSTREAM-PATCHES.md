# Upstream patches

## S-two (`starkware-libs/proving`)

Pinned commit: `303c0167b2cfaab57d1e4eb9e22bb76b605a6e28` (workspace version `2.4.0`).

- `stwo-constraint-framework`: **none (0 lines changed)**, consumed directly from Git at the pinned commit.
- `stwo`: vendored copy at `vendor/stwo/`, wired via `[patch."https://github.com/starkware-libs/proving"]` in root `Cargo.toml`, `tests/vm-tests/Cargo.toml`, `tools/gen-fixture/Cargo.toml`, `testkit/Cargo.toml`, and `testkit/fuzz/Cargo.toml` so `stwo-constraint-framework` and all workspace crates resolve to the same copy. The full diff is recorded in `patches/stwo-visibility.patch` and enforced in CI by `scripts/check-upstream-patch.sh` (DECISIONS.md D6).
- Patch SHA-256 (`patches/stwo-visibility.patch`): `c89c4c1e35739f451b2bf3de6ce1a4f235ef2258d49119e5f544659721c5c05d`
- `stwo-constraint-framework` in the milestone 1 VM spike: `spikes/m1-vm/patches/constraint-framework-draw-inline-never.patch` adds `#[inline(never)]` to `LookupElements::draw` in `crates/constraint-framework/src/logup.rs`, because inlined into `CommonLookupElements::draw` its 2,048-byte powers array and 2,080-byte result overran SBPF v3's 4,096-byte frame by 128 bytes (run 47771116882); a codegen hint only, the same values in the same order.

### Reason

Split verification (Step 0.4, `docs/plan/m0/DESIGN-0.4-split.md`, `DECISIONS.md` D6) must call upstream `stwo`'s own per-layer FRI verification and folding functions and `StarkProof::extract_composition_oods_eval` directly without copying verifier logic. No verifier logic is altered: only visibility tokens in two `.rs` files (`33` lines) and workspace-inheritance resolution in `vendor/stwo/Cargo.toml` (`29` lines).

### Visibility-only source changes (33 lines across 2 `.rs` files)

1. `vendor/stwo/src/core/proof.rs` (1 line):
   - Line 27: `pub(crate) fn extract_composition_oods_eval(` -> `pub fn extract_composition_oods_eval(`
2. `vendor/stwo/src/core/fri.rs` (32 lines):
   - Lines 134, 139, 140, 141, 142, 143, 146 (`FriVerifier` fields): added `pub ` to `params`, `first_layer`, `inner_layers`, `last_layer_domain`, `last_layer_poly`, `proof_of_work`, `queries`.
   - Line 321 (`FriVerifier::decommit_last_layer`): `fn decommit_last_layer(` -> `pub fn decommit_last_layer(`.
   - Lines 473, 475-479, 497 (`FriFirstLayerVerifier`): added `pub ` to struct, fields (`column_commitment_domain`, `folding_alpha`, `proof`, `fold_step`, `pack_leaves`), and `fn verify(`.
   - Lines 549-555, 572 (`FriInnerLayerVerifier`): added `pub ` to struct, fields (`domain`, `folding_alpha`, `layer_index`, `proof`, `fold_step`, `pack_leaves`), and `fn verify_and_fold(`.
   - Lines 639, 681, 704 (FRI decommitment helpers): added `pub ` to `fn compute_decommitment_positions_and_rebuild_evals(`, `fn build_merkle_verification_inputs(`, and `struct InsufficientWitnessError;` (return error type of `compute_decommitment_positions_and_rebuild_evals`).
   - Lines 709, 711-712, 720, 730, 745 (`SparseEvaluation`): added `pub ` to struct, fields (`subset_evals`, `subset_domain_initial_indexes`), and methods (`fn new(`, `fn fold_line(`, `fn fold_circle(`).

### Manifest changes in `vendor/stwo/Cargo.toml` (29 lines)

Replaced upstream `.workspace = true` inheritance with the exact pinned values from upstream root `Cargo.toml` at commit `303c0167b2cfaab57d1e4eb9e22bb76b605a6e28` so `vendor/stwo` builds outside upstream's workspace:

- Package metadata (lines 3-5): `version = "2.4.0"`, `edition = "2024"`, `license = "Apache-2.0"`.
- `[dependencies]` (lines 32-43, 51-58): `blake2`, `blake3`, `sha3`, `bytemuck`, `cfg-if`, `educe`, `hex`, `indexmap`, `fnv`, `itertools`, `num-traits`, `rand`, `thiserror`, `tracing`, `rayon`, `serde`, `tracing-subscriber`, `hashbrown`, `stwo-std-shims`, `dashmap`.
- `[dev-dependencies]` and target-specific dev-dependencies (lines 61-63, 70, 73, 78): `aligned`, `keccak`, `test-log`, `wasm-bindgen-test`, `criterion` (non-wasm32 and wasm32).

## Transitive dependency patch: `foldhash 0.2.0`

Location: `crates/foldhash-patch` (applied via `[patch.crates-io]` in root `Cargo.toml`).

### Reason

`stwo` and `stwo-constraint-framework` depend on `hashbrown >=0.15.2` (resolved to `0.17.2`) and `indexmap 2.14.2`, whose default hasher is `foldhash 0.2.0`. On `target_os = "solana"`, `target_has_atomic = "8"` is true, so `foldhash` emits two mutable static symbols into `.bss.*` sections:

- `.bss._ZN8foldhash4seed19gen_per_hasher_seed25PER_HASHER_NONDETERMINISM...` (`AtomicUsize`)
- `.bss._ZN8foldhash4seed6global19GLOBAL_SEED_STORAGE...` (`AtomicU8` + `UnsafeCell<SharedSeed>`)

Solana's SBF ELF loader forbids writable static `.data`/`.bss` sections and rejects the compiled `.so` with `Section or symbol name ... is longer than 16 bytes` (because `sbf.ld` does not merge `.data.*`/`.bss.*` sections). `foldhash 0.2.0` already contains a zero-static fallback (`mod global` returning `&FIXED_GLOBAL_SEED` from `.rodata`) gated on `#[cfg(not(target_has_atomic = "8"))]`.

### Changed lines

Only `crates/foldhash-patch/src/seed.rs` is modified relative to crates.io `foldhash 0.2.0`:

1. Line 33 (`gen_per_hasher_seed`, `std` branch):
   - Before: `#[cfg(feature = "std")]`
   - After: `#[cfg(all(feature = "std", not(target_os = "solana")))]`
   - Effect: skips `thread_local! static PER_HASHER_NONDETERMINISM` on SBF.
2. Line 59 (`gen_per_hasher_seed`, `not(std)` branch):
   - Before: `#[cfg(not(feature = "std"))]`
   - After: `#[cfg(all(not(feature = "std"), not(target_os = "solana")))]`
   - Effect: skips `static PER_HASHER_NONDETERMINISM: AtomicUsize` on SBF; seed still mixes the stack pointer with `ARBITRARY2`.
3. Line 134 (`mod global`, atomic branch):
   - Before: `#[cfg(target_has_atomic = "8")]`
   - After: `#[cfg(all(target_has_atomic = "8", not(target_os = "solana")))]`
   - Effect: omits `static GLOBAL_SEED_STORAGE` on SBF.
4. Line 261 (`mod global`, const fallback branch):
   - Before: `#[cfg(not(target_has_atomic = "8"))]`
   - After: `#[cfg(any(not(target_has_atomic = "8"), target_os = "solana"))]`
   - Effect: selects `foldhash`'s existing `&FIXED_GLOBAL_SEED` fallback on SBF.

On non-Solana targets (host Linux/Windows/macOS), all four `cfg` predicates evaluate identically to upstream `foldhash 0.2.0`.

## Cargo feature unification (no patch)

`stwo` emits three `tracing::info!` callsites in `verify_ex` (`crates/stwo/src/core/verifier.rs`), which create mutable `.data.*` and `.bss.*` statics in `stwo` and `tracing_core`. Adding `tracing = { version = "0.1", default-features = false, features = ["max_level_off", "release_max_level_off"] }` in `programs/aten/Cargo.toml` and `programs/aten-profile/Cargo.toml` compiles out all callsites via Cargo feature unification without patching `stwo` or `tracing`.

# Upstream patches

## S-two (`starkware-libs/proving`)

Pinned commit: `303c0167b2cfaab57d1e4eb9e22bb76b605a6e28` (workspace version `2.4.0`).

Changes to upstream `stwo` and `stwo-constraint-framework`: **none (0 lines changed)**. Both crates are consumed directly from Git with `default-features = false`.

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

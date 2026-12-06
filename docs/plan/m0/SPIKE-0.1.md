# Milestone 0, Step 0.1 spike report

Date: 6 December 2026
Branch: `t3/s-two-vm-spike`
Upstream pin: `starkware-libs/proving@303c0167b2cfaab57d1e4eb9e22bb76b605a6e28` (`stwo 2.4.0`, `stwo-constraint-framework 2.4.0`)

## Build and test on clean Ubuntu (CI commands)

Requires Ubuntu with Solana CLI 3.1.10 (`cargo-build-sbf` / platform-tools v1.52) and host Rust stable (`>= 1.97.1` for `litesvm 0.18.3`). Run from the repository root (or via `bash scripts/ci-program.sh`):

```bash
# 1. Build the Solana SBF programs into target/deploy/ (aten_spike.so and aten_profile.so)
cargo-build-sbf --manifest-path programs/aten-spike/Cargo.toml --sbf-out-dir target/deploy && \
  cargo-build-sbf --manifest-path programs/aten-profile/Cargo.toml --sbf-out-dir target/deploy

# 2. Run host verifier checks and the LiteSVM VM test and measurement suite
cargo test --release -p aten-verifier && (cd tests/vm-tests && cargo test --release -- --nocapture --test-threads=1)
```

## Verdict and recommendation

**Recommendation: use upstream `stwo` with the minimal dependency patch and Cargo configuration listed in `docs/UPSTREAM-PATCHES.md`.**

Upstream `stwo` (`default-features = false`) and `stwo-constraint-framework` (`default-features = false`) compile cleanly for Solana SBF (`cargo-build-sbf 3.1.10`, platform-tools v1.52, rustc 1.89.0) with zero edits to upstream verifier code. Full verification of both a small test proof and a 96-bit Cairo-defaults proof succeeds inside LiteSVM and matches the native verifier on both valid and mutated proofs.

Full verification exceeds the 1,400,000 CU single-transaction limit even with `sol_keccak256` (1.84M CU for the smallest upstream test proof, 10.78M CU for Cairo defaults), so Step 0.4 (split verification across transactions) is required. Peak heap stays within Solana's 256 KiB maximum heap frame for both proofs once a custom freeing allocator replaces Solana's default 32 KiB `BumpAllocator`.

## What had to change to build and load on SBF

1. **Zero changes to `stwo` or `stwo-constraint-framework`.** Both are imported from Git at commit `303c0167b2cfaab57d1e4eb9e22bb76b605a6e28` with `default-features = false`.
2. **Disable `tracing` callsites via Cargo features.** Upstream `verify_ex` contains three `tracing::info!` calls that emit writable `.data.*` and `.bss.*` sections (`__CALLSITE`, `MAX_LEVEL`, `GLOBAL_DISPATCH`, `CALLSITES`, `GLOBAL_INIT`), which Solana's SBF ELF loader rejects. Adding `tracing = { version = "0.1", default-features = false, features = ["max_level_off", "release_max_level_off"] }` in `programs/aten-spike/Cargo.toml` removes all seven sections without patching upstream.
3. **Patch `foldhash 0.2.0` via `[patch.crates-io]` (`crates/foldhash-patch`).** `hashbrown 0.17.2` pulls in `foldhash 0.2.0`, which emits `.bss.*` statics (`PER_HASHER_NONDETERMINISM`, `GLOBAL_SEED_STORAGE`) because `target_has_atomic = "8"` is true on SBF. Four `#[cfg(...)]` edits in `crates/foldhash-patch/src/seed.rs` route `target_os = "solana"` to `foldhash`'s existing `const FIXED_GLOBAL_SEED` fallback in `.rodata`. Every changed line is listed in `docs/UPSTREAM-PATCHES.md`.
4. **Custom freeing heap allocator (`programs/aten-spike/src/heap.rs`).** Solana's default `BumpAllocator` hardcodes `HEAP_LENGTH = 32 KiB` and never frees memory, causing OOM at 141,943 CU even when a transaction calls `ComputeBudgetInstruction::request_heap_frame(256 * 1024)`. A zero-static upward bump plus coalescing free-list allocator stored at `HEAP_START_ADDRESS` (enabled via `custom-heap`) lets the program use up to 256 KiB and reclaim freed `Vec`/`HashMap` buffers. Because SBF programs cannot query the transaction's requested heap frame size at runtime, the allocator checks bounds against the fixed 256 KiB ceiling and callers must request a fixed heap frame large enough for the workload; a smaller heap frame causes a VM access violation and aborts the transaction (fails closed). `vm_rejects_too_small_heap_frame` confirms this behavior.

After these changes, `readelf -S -W` shows 9 standard ELF sections (`.text`, `.rodata`, `.data.rel.ro`, `.dynamic`, `.dynsym`, `.dynstr`, `.rel.dyn`, `.shstrtab`) and zero `.data.*`/`.bss.*` sections.

## Program and proof sizes

| Artifact | Size (bytes) | Notes |
|---|---:|---|
| `aten_spike.so` (software Keccak only, default bump heap) | 416,480 | Initial single-channel build, before custom heap |
| `aten_spike.so` (software Keccak only, custom freeing heap) | 422,064 | Single channel (`Keccak256MerkleChannel`) |
| `aten_spike.so` (verifier program: software + syscall paths only) | 497,784 | Only calls upstream `stwo::core::verifier::verify` (no profiling code) |
| `aten_profile.so` (separate measurement-only profiling program) | 487,480 | Logs per-phase CU and always returns `Custom(99)` (no verdict) |
| `tests/fixtures/wide_fib_small.bincode` | 6,412 | `WideFibonacci<100>`, `log_n_instances=4`, `FriParams::test_params()` (`n_queries=3`, `pow_bits=10`, `log_blowup=1`, `security_bits=13`) |
| `tests/fixtures/wide_fib_cairo_defaults.bincode` | 70,076 | `WideFibonacci<100>`, `log_n_instances=10`, Cairo prover defaults (`n_queries=70`, `pow_bits=26`, `log_blowup=1`, `security_bits=96`) |

`wide_fib_small` uses `log_n_instances = 4` and `FriParams::test_params()` because that is the smallest configuration in upstream `test_wide_fib_prove_with_blake`. `wide_fib_cairo_defaults` uses `log_n_instances = 10` (extended domain size `2^11 = 2048`) so 70 sampled queries yield 67 distinct positions rather than saturating a 32-point domain.

## End-to-end VM measurements (LiteSVM 0.18.3, Agave 4.3.2 runtime)

LiteSVM was chosen over Mollusk because LiteSVM runs full Solana transactions (including `ComputeBudgetInstruction::set_compute_unit_limit` and `request_heap_frame`), supports direct account injection via `set_account`, and allows raising `ComputeBudget::compute_unit_limit` above 1,400,000 to measure the exact full-verification CU cost without modifying verifier logic.

Heap frame figures below (96 KiB for `small`, 192 KiB for `cairo-defaults`) are upper bounds measured in 32 KiB steps (not exact 1 KiB minima).

| Fixture | Hasher | Program CU | Tx CU | vs 1.4M CU | Heap frame (32 KiB upper bound) | Peak bump (B) | Peak live (B) | Total alloc (B) | Allocs |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `wide_fib_small` | Software `sha3` | 4,785,406 | 4,785,462 | 3.42x | 96 KiB | 77,968 | 76,240 | 209,120 | 1,573 |
| `wide_fib_small` | Syscall `sol_keccak256` | 1,840,737 | 1,840,793 | 1.31x | 96 KiB | 77,968 | 76,240 | 209,824 | 1,578 |
| `wide_fib_cairo_defaults` | Software `sha3` | 76,909,591 | 76,909,647 | 54.94x | 192 KiB | 175,424 | 169,248 | 1,015,088 | 3,662 |
| `wide_fib_cairo_defaults` | Syscall `sol_keccak256` | 10,782,633 | 10,782,689 | 7.70x | 192 KiB | 175,424 | 169,664 | 1,084,320 | 4,395 |

### Compute units saved by `sol_keccak256`

- `wide_fib_small`: **2,944,669 CU saved** (-61.5%, 2.60x faster).
- `wide_fib_cairo_defaults`: **66,126,958 CU saved** (-86.0%, 7.13x faster).

`SolanaKeccak256MerkleChannel` (`crates/aten-verifier/src/syscall_keccak.rs`) implements upstream's public `Hasher`, `MerkleHasherLifted`, `Channel`, and `MerkleChannel` traits using `solana_keccak_hasher::hashv` on SBF and `sha3` on host. Unit tests confirm byte-identical digests, channel draws, PoW checks, and full-proof verdicts against upstream `Keccak256MerkleChannel` on both fixtures and four mutation classes.

## Per-phase breakdown (hashes and VM compute units)

Measured with the separate measurement-only crate `programs/aten-profile` (`profile_wide_fibonacci_phases`), which mirrors upstream's verification phases to log per-phase compute units via `sol_log_compute_units_` and always returns `ProgramError::Custom(99)` ("profile only, no verdict"). It is not a verifier and cannot return a passing verdict; `programs/aten-spike` calls only upstream `stwo::core::verifier::verify`. Native hash counts come from `CountingKeccakMerkleChannel`.

### `wide_fib_small` (6,412 B, 3 distinct queries, 3 FRI inner layers, 105 total Keccak hashes / 7,920 bytes hashed)

| Phase | Hashes (ch / pow / leaf / node) | Bytes hashed | Software CU | Syscall CU | Syscall speedup |
|---|---:|---:|---:|---:|---:|
| `decode` (`bincode` + config check) | 0 | 0 | 94,347 | 94,347 | 1.0x |
| `commit_trees` (trees 0, 1, 2) | 4 (4 / 0 / 0 / 0) | 229 | 288,959 | 193,060 | 1.5x |
| `oods_check` (OODS PoW + DEEP-ALI) | 4 (2 / 2 / 0 / 0) | 169 | 623,151 | 527,239 | 1.2x |
| `fri_commit_and_pow` | 15 (13 / 2 / 0 / 0) | 2,418 | 724,259 | 65,723 | 11.0x |
| `merkle_tree_0` (preprocessed, empty) | 0 | 0 | 21,693 | 21,693 | 1.0x |
| `merkle_tree_1` (main trace, 100 cols) | 15 (0 / 0 / 3 / 12) | 1,968 | 538,504 | 32,680 | 16.5x |
| `merkle_tree_2` (composition, 8 cols) | 15 (0 / 0 / 3 / 12) | 864 | 368,793 | 12,381 | 29.8x |
| `fri_answers` (DEEP quotients) | 0 | 0 | 684,564 | 684,564 | 1.0x |
| `fri_decommit` (3 inner layers + last poly) | 52 (0 / 0 / 22 / 30) | 2,272 | 1,414,438 | 182,651 | 7.7x |
| **Sum of phases** | **105 (19 / 4 / 28 / 54)** | **7,920** | **4,758,708** | **1,814,338** | **2.6x** |

### `wide_fib_cairo_defaults` (70,076 B, 67 distinct queries, 9 FRI inner layers, 2,633 total Keccak hashes / 158,358 bytes hashed)

| Phase | Hashes (ch / pow / leaf / node) | Bytes hashed | Software CU | Syscall CU | Syscall % of total |
|---|---:|---:|---:|---:|---:|
| `decode` (`bincode` + config check) | 0 | 0 | 1,151,415 | 1,151,415 | 10.7% |
| `commit_trees` (trees 0, 1, 2) | 4 (4 / 0 / 0 / 0) | 229 | 288,959 | 193,061 | 1.8% |
| `oods_check` (OODS PoW + DEEP-ALI) | 4 (2 / 2 / 0 / 0) | 169 | 637,825 | 541,912 | 5.0% |
| `fri_commit_and_pow` | 35 (33 / 2 / 0 / 0) | 3,320 | 1,235,967 | 93,390 | 0.9% |
| `merkle_tree_0` (preprocessed, empty) | 0 | 0 | 37,998 | 37,998 | 0.4% |
| `merkle_tree_1` (main trace, 100 cols) | 396 (0 / 0 / 67 / 329) | 47,856 | 13,163,613 | 422,868 | 3.9% |
| `merkle_tree_2` (composition, 8 cols) | 396 (0 / 0 / 67 / 329) | 23,200 | 9,622,760 | 211,688 | 2.0% |
| `fri_answers` (DEEP quotients) | 0 | 0 | 3,203,903 | 3,203,903 | 29.7% |
| `fri_decommit` (9 inner layers + last poly) | 1,798 (0 / 0 / 656 / 1,142) | 83,584 | 47,571,540 | 4,948,726 | 45.8% |
| **Sum of phases** | **2,633 (39 / 4 / 790 / 1,800)** | **158,358** | **76,913,980** | **10,804,961** | **100.0%** |

Implications for Step 0.4 (split verification):
- With `sol_keccak256`, all three Merkle tree decommitments combined take 672,554 CU (half a single transaction), and channel + OODS + FRI commit + PoW combined take 828,100 CU.
- The two phases that must be split across transactions are `fri_answers` (3.20M CU, parallel across queries) and `fri_decommit` (4.95M CU, parallel across FRI layers or query batches).
- `bincode` decoding alone costs 1.15M CU and allocates ~87 KiB of heap on `cairo-defaults`; replacing full-proof `bincode` deserialization with a zero-copy or per-phase slice layout in Steps 0.3 and 0.4 will save both CU and heap.

## Stack errors

Zero stack errors occurred in any executed code path (Keccak channel, `MerkleVerifierLifted`, `FriVerifier`, `fri_answers`, `WideFibonacciEval`, `bincode`, or `aten-spike`).

LLVM emitted non-fatal SBF stack-offset warnings (> 4,096 B) during compilation of unused upstream functions that are stripped at link time when only Keccak is used:
- `lambdaworks-math 0.13.0` (pulled in by `starknet-types-core 0.2.4`): 13 functions in BLS12-381, BN254, and BLS12-377 pairings and projective group ops (frame sizes 4,160 to 7,680 B).
- `lambdaworks-crypto 0.13.0`: `pedersen::constants::points_p1` and `points_p3` (frame size 96,704 B).
- `stwo 2.4.0`: `stwo::core::vcs::blake3_hash::Blake3Hasher::{hash, concat_and_hash}` (stack offset 4,104 B, 8 B over 4,096 B; frame size 4,160 B). Relevant if Blake3 is ever evaluated on SBF.

## Agreement on valid and mutated proofs

Native (`aten_verifier::verify_wide_fibonacci` and `verify_wide_fibonacci_syscall`) and in-VM (`aten_spike.so` in LiteSVM) agree on:
- Valid `wide_fib_small`: accept (native and VM, both software and syscall).
- Valid `wide_fib_cairo_defaults`: accept (native and VM, both software and syscall).
- Mutated `wide_fib_small` (commitment root bit flip, OODS PoW nonce bit flip, FRI PoW nonce bit flip, Merkle witness bit flip): reject with `Custom(4)` (`VerificationError`) in VM and `Err(VerifierError::Verify(_))` natively on both software and syscall paths.
- Mutated `wide_fib_cairo_defaults` (Merkle witness bit flip): reject with `Custom(4)` in VM (2,680,835 CU on syscall) and `Err` natively.

Both native and in-VM reject tests were shown to fail when the verifier check was deliberately skipped; full outputs are recorded in `docs/plan/m0/NOTES-0.1.md`.

## Alignment with `DECISIONS.md` Table D1

`docs/plan/m0/DECISIONS.md` (D1) lists six bindings upstream `verify` leaves to the caller. Status in `crates/aten-verifier` as of this 0.1 spike:

| D1 requirement | Status in `crates/aten-verifier` (0.1 spike) |
|---|---|
| Take configuration from program constants and reject `proof.config` mismatch | **Done in program.** `aten-spike` tags select fixed `StatementConfig` constants (`small()`, `cairo_defaults()`); `CommitmentSchemeVerifier::new` uses the constant config and rejects `proof.config != statement.pcs_config` (`Custom(2)`). |
| Mix full configuration into the channel (`FriParams::mix_into`, `core/fri.rs:75`) on prover and verifier | **Not done in 0.1.** Follows upstream `test_wide_fib_prove_with_blake`, which does not call `mix_into`. Scheduled for Step 0.5 alongside D2 statement binding (both `gen-fixture` and `aten-verifier`). |
| Require exact commitment root count (`core/verifier.rs:75`) and exact vector shapes | **Partially done.** Rejects `proof.commitments.len() != 3` (`Custom(3)`). Full upfront shape checks for `sampled_values`, `decommitments`, `queried_values`, and `fri_proof` are deferred to Step 0.5. |
| Decode strictly: reject trailing bytes and non-canonical encodings | **Trailing bytes done.** `decode_proof` uses `bincode::DefaultOptions::new().with_fixint_encoding().reject_trailing_bytes()`. Non-canonical `M31` field-range checks (`< 2^31 - 1`) and custom wire layout are deferred to Steps 0.3 to 0.5. |
| Guard against upstream panics on malformed inputs (`m31.rs:82,98`, `vcs_lifted/verifier.rs:119`) and build with `overflow-checks = true` | **Overflow checks done across all three workspaces** (root `Cargo.toml`, `tests/vm-tests`, `tools/gen-fixture`). Upfront shape and field-range checks so multi-tx verification cannot wedge are deferred to Steps 0.4 and 0.5. |
| Compile-time assertion that `n_queries > 0` and security meets pinned level (`core/queries.rs:11`) | **Not done in 0.1.** Current presets use `n_queries = 3` (`small`) and `n_queries = 70` (`cairo_defaults`); compile-time security assertions are deferred to Step 0.5. |

## Audit of `docs/plan/m0/FACTS.md`

- **Confirmed:** All non-optional dependencies of `stwo` (`default-features = false`) compile for SBF on platform-tools v1.52 (rustc 1.89.0).
- **Confirmed:** Custom `MerkleHasherLifted`, `MerkleChannel`, and `Channel` implementations backed by `sol_keccak256` produce byte-identical outputs to upstream `Keccak256MerkleChannel`.
- **Confirmed:** Agave execution limits checked in `solana-program-runtime 4.3.2` (`src/execution_budget.rs`): `MAX_COMPUTE_UNIT_LIMIT = 1_400_000`, `MIN_HEAP_FRAME_BYTES = 32 * 1024`, `MAX_HEAP_FRAME_BYTES = 256 * 1024`, `stack_frame_size = 4096`, `MAX_CALL_DEPTH = 64`.
- **Nuance not in `FACTS.md`:** Although `stwo` compiles for SBF with zero edits, loading the `.so` in the Solana VM requires disabling `tracing` callsites via Cargo features and patching `foldhash 0.2.0` to omit writable `.bss` statics, and using more than 32 KiB heap requires replacing `solana-program-entrypoint`'s default `BumpAllocator`.
- **Still UNVERIFIED:** Whether Solana's `sol_blake3` syscall is enabled on mainnet today was not checked in this spike (out of scope for Keccak).

## Commands to reproduce every measurement

Run inside WSL Ubuntu from the repository root (`REPO`), using a target directory on WSL's native filesystem:

```bash
# 1. Generate Keccak fixtures and verify them natively (nightly-2026-01-15)
export CARGO_TARGET_DIR="$HOME/.cache/aten/target-gen-fixture"
(cd tools/gen-fixture && flock -w 7200 ~/.cache/aten/build.lock cargo build --release -j 2)
"$CARGO_TARGET_DIR/release/gen-fixture" --preset small --out-dir tests/fixtures
"$CARGO_TARGET_DIR/release/gen-fixture" --preset cairo-defaults --out-dir tests/fixtures

# 2. Build and test host verifier (stable rustc 1.98.1)
export CARGO_TARGET_DIR="$HOME/.cache/aten/target-s-two-vm-spike"
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4
flock -w 7200 ~/.cache/aten/build.lock cargo test --release -p aten-verifier -j 1

# 3. Build Solana SBF programs (platform-tools v1.52, rustc 1.89.0) and inspect ELF
mkdir -p "$CARGO_TARGET_DIR/deploy"
flock -w 7200 ~/.cache/aten/build.lock cargo-build-sbf \
  --manifest-path programs/aten-spike/Cargo.toml \
  --sbf-out-dir "$CARGO_TARGET_DIR/deploy" \
  -- -j 1
flock -w 7200 ~/.cache/aten/build.lock cargo-build-sbf \
  --manifest-path programs/aten-profile/Cargo.toml \
  --sbf-out-dir "$CARGO_TARGET_DIR/deploy" \
  -- -j 1
ls -la "$CARGO_TARGET_DIR/deploy/aten_spike.so" "$CARGO_TARGET_DIR/deploy/aten_profile.so"
readelf -S -W "$CARGO_TARGET_DIR/deploy/aten_spike.so"
readelf -S -W "$CARGO_TARGET_DIR/deploy/aten_profile.so"

# 4. Run native equivalence, hash counter, and LiteSVM VM measurement tests (with 1.8 GB AS cap on test binaries)
export ATEN_SPIKE_SO="$HOME/.cache/aten/target-s-two-vm-spike/deploy/aten_spike.so"
export ATEN_PROFILE_SO="$HOME/.cache/aten/target-s-two-vm-spike/deploy/aten_profile.so"
export CARGO_TARGET_DIR="$HOME/.cache/aten/target-vm-tests"
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="prlimit --as=1800000000 --"
(cd tests/vm-tests && flock -w 7200 ~/.cache/aten/build.lock cargo test --release -j 1 -- --nocapture --test-threads=1)
```

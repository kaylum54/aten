# Milestone 0, Step 0.1 spike notes

Date: 6 December 2026
Branch: `t3/s-two-vm-spike`

## Chronology of technical findings

### 1. Fixture generation (`tools/gen-fixture`)

- Built in its own Cargo workspace with `rust-toolchain.toml` pinned to `nightly-2026-01-15` (already installed in WSL).
- Reuses upstream `stwo-examples::wide_fibonacci` (`WideFibonacciEval<100>`, `generate_trace`) with `Keccak256Channel` and `Keccak256MerkleChannel` at commit `303c0167b2cfaab57d1e4eb9e22bb76b605a6e28`.
- Generated two fixtures into `tests/fixtures/` (leaving top-level `fixtures/` untouched):
  - `wide_fib_small.bincode`: `log_n_instances = 4`, `FriParams::test_params()` (`pow_bits = 10`, `n_queries = 3`, `log_blowup_factor = 1`, `log_last_layer_degree_bound = 0`, `fold_step = 1`, `security_bits = 13`), 6,412 bytes. Proved in 13.92 ms, verified natively in 238.61 us.
  - `wide_fib_cairo_defaults.bincode`: `log_n_instances = 10`, Cairo prover defaults from `crates/prover/src/prover.rs` (`pow_bits = 26`, `n_queries = 70`, `log_blowup_factor = 1`, `log_last_layer_degree_bound = 0`, `fold_step = 1`, `security_bits = 96`), 70,076 bytes. Proved in 41.19 s (upstream `SimdBackend::grind` for `Keccak256Channel` is single-threaded), verified natively in 1.40 ms.
  - Reason for `log_n_instances = 10` on `cairo-defaults`: with `log_blowup_factor = 1`, the extended domain has `2^11 = 2048` points, so 70 sampled queries yield 67 distinct query positions. Using `log_n_instances = 4` (domain size 32) would deduplicate 70 queries down to at most 32 and under-measure real 70-query cost.

### 2. SBF compilation and ELF loader blockers

- `stwo v2.4.0` (`default-features = false`) and `stwo-constraint-framework v2.4.0` (`default-features = false`) compiled on the first attempt with `cargo-build-sbf 3.1.10` (platform-tools v1.52, rustc 1.89.0) and zero patches to `stwo`.
- All dependencies in `crates/stwo/Cargo.toml` (`blake2`, `blake3`, `sha3`, `bytemuck`, `educe`, `hex`, `indexmap`, `fnv`, `itertools`, `num-traits`, `rand`, `starknet-crypto`, `starknet-types-core`, `thiserror`, `tracing`, `tracing-subscriber`, `serde`, `hashbrown`, `stwo-std-shims`, `dashmap`) compiled for SBF.
- Loading the initial `.so` in LiteSVM failed with:
  `ProgramLoad("Failed to parse ELF file: Section or symbol name `.data._ZN4stwo4c` is longer than `16` bytes")`
- `readelf -S -W` showed 9 writable static sections:
  - 3x `.data._ZN4stwo4core8verifier9verify_ex10__CALLSITE...` (`tracing::info!` callsites)
  - 4x `tracing_core` `.data.*`/`.bss.*` (`MAX_LEVEL`, `GLOBAL_DISPATCH`, `CALLSITES`, `GLOBAL_INIT`)
  - 2x `foldhash` `.bss.*` (`PER_HASHER_NONDETERMINISM`, `GLOBAL_SEED_STORAGE`)
- Fix:
  1. Enabled `tracing` features `max_level_off` and `release_max_level_off` in `programs/aten-spike/Cargo.toml` (pure feature unification, removed all 7 `tracing` sections).
  2. Added `[patch.crates-io]` `foldhash = { path = "crates/foldhash-patch" }` with 4 `cfg` line changes in `src/seed.rs` (documented in `docs/UPSTREAM-PATCHES.md`), removing both `foldhash` `.bss.*` sections.
- After those two fixes, `readelf -S -W` showed 9 standard sections (`.text`, `.rodata`, `.data.rel.ro`, `.dynamic`, `.dynsym`, `.dynstr`, `.rel.dyn`, `.shstrtab`) and LiteSVM loaded the program cleanly.

### 3. Solana default BumpAllocator heap trap

- Even with `ComputeBudgetInstruction::request_heap_frame(256 * 1024)`, the first VM runs failed at 141,943 CU on `small` with `Error: memory allocation failed, out of memory`.
- Inspecting `solana-program-entrypoint-3.1.1/src/lib.rs` confirmed that `custom_heap_default!` instantiates `BumpAllocator::with_fixed_address_range(HEAP_START_ADDRESS, HEAP_LENGTH)` with `HEAP_LENGTH = 32 * 1024` hardcoded and a no-op `dealloc`. Requesting more heap via compute budget does nothing unless the program supplies a custom allocator.
- Implemented a zero-static upward bump + coalescing free-list allocator in `programs/aten-spike/src/heap.rs` (header stored at `HEAP_START_ADDRESS`, enabled via the `custom-heap` feature). Both `small` (77,968 B peak bump; 209,120 B cumulative) and `cairo-defaults` (175,424 B peak bump; 1,015,088 B cumulative) then ran to completion inside Solana's 256 KiB max heap frame.

### 4. WSL 4 GB RAM build behavior

- Compiling `lambdaworks-math` and `litesvm` in release mode with default `codegen-units = 16` caused transient `Wsl/Service/E_UNEXPECTED` disconnects under memory pressure when another builder was also active in WSL.
- Using `CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4`, `-j 1`, and `flock -w 7200 ~/.cache/aten/build.lock` made every build deterministic and repeatable.

### 5. Agave / Solana runtime limits confirmed

Checked directly in `solana-program-runtime-4.3.2/src/execution_budget.rs`:
- `MAX_COMPUTE_UNIT_LIMIT = 1_400_000`
- `MIN_HEAP_FRAME_BYTES = HEAP_LENGTH = 32 * 1024` (32 KiB)
- `MAX_HEAP_FRAME_BYTES = 256 * 1024` (256 KiB)
- `MAX_CALL_DEPTH = 64`
- `stack_frame_size = 4096` (4 KiB)

## Reject tests shown to bite

Per `AGENTS.md` and `BRIEF-0.1-spike.md`, both native and in-VM reject tests were verified against deliberately broken verifiers, then the code was restored.

### Control 1: skip `stwo::core::verifier::verify` in `crates/aten-verifier/src/lib.rs`

Temporarily replaced `verify(&[&component], &mut channel, &mut commitment_scheme, proof)?;` with `Ok(())` and ran the SBF rebuild and `cargo test --release -j 1 -- --nocapture --test-threads=1` in `tests/vm-tests`.

Observed failing output:

```text
test syscall_hasher_byte_identical_to_upstream ... FAILED
thread 'syscall_hasher_byte_identical_to_upstream' (1169) panicked at tests/spike_vm.rs:473:9:
assertion failed: verify_wide_fibonacci(&mut_pow, cfg).is_err()

test vm_measure_cairo_defaults_software_and_syscall ... FAILED
thread 'vm_measure_cairo_defaults_software_and_syscall' (1170) panicked at tests/spike_vm.rs:716:5:
assertion failed: verify_wide_fibonacci_syscall(&mut_merkle, StatementConfig::cairo_defaults()).is_err()

test vm_measure_small_software_and_syscall ... FAILED
thread 'vm_measure_small_software_and_syscall' (1171) panicked at tests/spike_vm.rs:633:9:
assertion failed: verify_wide_fibonacci(&mutated, StatementConfig::small()).is_err()

test result: FAILED. 1 passed; 3 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.29s
```

Restored `crates/aten-verifier/src/lib.rs`.

### Control 2: skip verification inside `programs/aten-spike/src/lib.rs` only

With `crates/aten-verifier/src/lib.rs` restored (so native checks still rejected mutants), temporarily changed instruction tags `0` and `2` in `programs/aten-spike/src/lib.rs` to return `Ok(())`, rebuilt `aten_spike.so`, and reran `tests/vm-tests`.

Observed failing output:

```text
thread 'vm_measure_small_software_and_syscall' (1197) panicked at tests/spike_vm.rs:642:9:
VM software must reject mutated_commitment_root
  [small reject mutated_commitment_root] soft_err=None (cu=2176), sys_err=None (cu=2476)
FAILED

test result: FAILED. 3 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.49s
```

Restored `programs/aten-spike/src/lib.rs`, rebuilt `aten_spike.so`, and re-verified that all host and LiteSVM tests pass.

### Control 3 (review fix round, Astra 5): make tag 2 verify the original valid fixture instead of the mutant

Under the initial 1.4M CU cap, a broken tag-2 path that verified the valid fixture instead of the mutant would have run out of compute and falsely satisfied a generic failure assertion. After hardening every reject test to run under the same 500M CU passing budget and assert exact `InstructionError::Custom(4)` (`ERR_VERIFY`), temporarily changed only tag `2` in `programs/aten-spike/src/lib.rs` to verify `include_bytes!("../../../tests/fixtures/wide_fib_small.bincode")` instead of `&proof_bytes` (leaving native checks unchanged), rebuilt `aten_spike.so`, and ran `vm_measure_small_software_and_syscall` under `flock` and `prlimit --as=1800000000 --`.

Observed failing output:

```text
  [small reject mutated_commitment_root] soft_err=Some(InstructionError(0, Custom(4))) (cu=460394), sys_err=None (cu=1840791)

thread 'vm_measure_small_software_and_syscall' (1096) panicked at tests/spike_vm.rs:108:5:
small syscall reject mutated_commitment_root: expected Custom(4), but transaction succeeded (cu=1840791)
FAILED

test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 4 filtered out; finished in 0.11s
```

Restored `programs/aten-spike/src/lib.rs`, rebuilt `aten_spike.so`, and re-verified all 5 tests pass.

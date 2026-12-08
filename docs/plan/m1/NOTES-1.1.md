# Notes for brief 1.1 (Cairo verification inside the VM)

Every figure names the workflow run it came from. Runs use `.github/workflows/m1-spike.yml` with `ref=t3/m1-vm` and the step named below; `spikes/m1-keccak/ci.sh` hands `vm-*` steps to `spikes/m1-vm/steps.sh`. Upstream is `starkware-libs/proving` at `303c0167b2cfaab57d1e4eb9e22bb76b605a6e28`.

## Step 1: compile for SBF (`step=vm-compile`)

Setup:

- Program: `spikes/m1-vm/program`, its own Cargo workspace (excluded in the root `Cargo.toml`). It decodes a `CairoProofForRustVerifier` from bincode and calls upstream's `verify_cairo_ex::<SolanaKeccak256MerkleChannel>(proof, false)`. Every path returns an error (`99` after verification), so it cannot report a proof as accepted.
- Channel: `src/syscall_keccak.rs` is `crates/aten-verifier/src/syscall_keccak.rs` copied unchanged. That module is public only under `aten-verifier`'s `test-params` feature, which program crates must not enable.
- Dependencies: `cairo-air` and `stwo` (default features off) by git at the pinned commit. The foldhash patch from `crates/foldhash-patch` is applied for the same reason as in the root workspace. Upstream's `Cargo.lock` is copied in on the runner.
- Build: Agave 4.4.2, `cargo-build-sbf --arch v3 --tools-version v1.57 -- --keep-going` (v1.56 in the first run, see below), so every crate that fails is reported in one run. Patches: `spikes/m1-vm/patches/*.patch`, applied to a fresh clone.
- Printed: the crates that failed and their distinct errors; the program size; writable `.data`/`.bss` sections; `call -1` count (unresolved syscalls); each function warned over 4,096 bytes of stack, marked present or absent in the unstripped program's symbol table.

### Run 47759054520 (`d5ccb81`): platform-tools v1.56 is too old for the Cairo dependency set

`cargo-build-sbf --arch v3 --tools-version v1.56` stopped before compiling anything:

```
Downloading platform-tools v1.56
error: rustc 1.89.0-dev is not supported by the following package:
  ruint@1.19.0 requires rustc 1.90
FIGURE vm_build.wall 1:31.61
FIGURE vm_build.failed_crates 0
FIGURE vm_build.program none
```

So the Cairo verifier's dependency set (here `ruint`, through `stwo-cairo-common`, at the version in upstream's lockfile) needs a newer SBF compiler than milestone 0's pin (D12: v1.56, rustc 1.89). The spike now builds with `--tools-version v1.57`, the default of the `cargo-build-sbf` shipped in Agave 4.4.2 (which reports itself as 4.5.0, Rust 1.95.0, per the advisor), still `--arch v3` only, and keeps upstream's lockfile unchanged. Milestone 0's program stays on v1.56.

### Run 47759705019 (`241d2c0`): v1.57 builds; `clap`'s terminal crates do not

SBF rustc `1.95.0-dev (ae660768a 2026-08-17)` from platform-tools v1.57. One crate failed and the crates above it were skipped: `is_terminal_polyfill` (7 errors: `std::io::StdinLock`, `StdoutLock`, `StderrLock` are configured out on SBF, and `File`, `Stdin`, `Stdout`, `Stderr` do not implement `IsTerminal`). It comes in through `clap` (via `anstream`), a direct dependency of `cairo-air` used only to derive `clap::ValueEnum` on `ProofFormat`.

Patch 1, `spikes/m1-vm/patches/cairo-air-sbf.patch` (cairo-air only, cfg lines, 18 added and 6 removed): on `target_os = "solana"`, `clap`, `bzip2` and `sonic-rs` are not dependencies; the `ValueEnum` derive is skipped; the `json` helper uses `serde_json`; and the four proof-file functions (`binary_serialize_to_file`, `binary_deserialize_from_file`, `serialize_proof_to_file`, `deserialize_proof_from_file`) are not compiled. Nothing the verifier calls is touched. `verifier.rs` keeps `serde_json` (it pretty-prints relation uses for a log line and a panic message). The workflow applies it to a fresh clone in `spikes/m1-vm/upstream`, and `program/Cargo.toml` points `cairo-air` and `stwo` there with `[patch]`. `git apply --check` passes against the pinned commit (checked locally, no build).

### Run 47760481471 (`f5bd7f4`): `cairo-air` fails with no diagnostic

With patch 1, `is_terminal_polyfill` is gone and every crate below `cairo-air` compiles. `cairo-air` itself fails after the build has run `4:04.89` (peak 926,992 KB, so not memory): cargo reports `could not compile cairo-air (lib); 10 warnings emitted` and `process didn't exit successfully`, but the log has no `error:` line from rustc. UNVERIFIED cause: an LLVM fatal error in the SBF backend (printed as `LLVM ERROR`, exit status 1), a rustc crash, or a stack overflow would each look like this. The next run prints those lines and rustc's exit reason; no patch is guessed until it is known.

### Run 47761359386 (`c0b5a35`): LLVM's SBF backend cannot place a branch in `cairo-air`

The failure line is `rustc-LLVM ERROR: Branch target out of insn range`, rustc exit status 101, after `3:12.62` (peak 937,236 KB). A function in `cairo-air`, as compiled at opt-level 3, has a jump longer than an SBF branch instruction can reach (its offset field is 16 bits). LLVM does not name the function. UNVERIFIED which one; the generated constraint evaluations and the claim plumbing are the long candidates.

Next run: no source patch. `cairo-air` alone is built at a lower opt-level through `--config profile.release.package.cairo-air.opt-level=...`, trying `s`, then `z`, then `1`, keeping the first that builds. That changes inlining and therefore function length and compute units, not what any function computes. If none builds, the long function itself has to be found and split, which would be a source patch.

### Run 47762332551 (`9e4d384`): `cairo-air` compiles at opt-level `s`; the link fails on a tracing static

At `opt-level = "s"` for `cairo-air`, every crate compiled (`2:50.99`, peak 893,828 KB); `z` and `1` got as far. The SBF branch-range error is gone, so the program keeps `cairo-air` at `s` (first in the order tried). All three then failed at the link: `rust-lld: error: relocation refers to a symbol in a discarded section: tracing_core::metadata::MAX_LEVEL`, referenced from `stwo::core::verifier::verify_ex`. That static is writable, and the SBF linker script discards writable sections.

Fix, no source patch: the program depends on `tracing` and `log` with `max_level_off` and `release_max_level_off`, as `programs/aten` and `programs/aten-profile` already do for `tracing`. With logging compiled out, the level checks are constant and the statics are not referenced. This removes log lines only (`cairo-air` logs relation uses with `log::info!`), not any check.

The build also reports frames over 4,096 bytes in the new wording, for example `lambdaworks_math ... bn_254 ... pairing::final_exponentiation_naive` by 3,776 bytes; the step's stack list now parses that wording too.

### Run 47763347764 (`9fca425`): it compiles and links

As printed:

```
FIGURE vm_build_opt_s.wall 2:19.59
FIGURE vm_build_opt_s.peak_rss_kb 885400
FIGURE vm_build.cairo_air_opt_level s
FIGURE vm_build.failed_crates 0
SBF rustc: rustc 1.95.0-dev (ae660768a 2026-08-17)
FIGURE vm_program.bytes 5410160
FIGURE vm_program.writable_data_sections 0
FIGURE vm_program.unresolved_syscalls 0
FIGURE vm_program.syscall_calls 7
FIGURE vm_program.stack_over_4096 46
FIGURE vm_program.stack_over_4096_present 0
```

Step 1 result:

- Upstream's Cairo verifier (`verify_cairo_ex`) compiles and links for SBF v3 with the syscall Keccak channel, built with platform-tools v1.57 (SBF rustc 1.95.0-dev) from Agave 4.4.2.
- What it took: one source patch to `cairo-air` (`patches/cairo-air-sbf.patch`: cfg lines keeping `clap`, `bzip2` and `sonic-rs` and the proof-file functions out of SBF; nothing the verifier calls); `cairo-air` alone at `opt-level = "s"` (at 3 its SBF code has a branch out of range); `tracing` and `log` with their levels compiled out (writable level statics); and the existing foldhash patch. No patch changes what the verifier checks.
- Program size 5,410,160 bytes, about 10 times milestone 0's `aten.so` (527,632 bytes, D12). UNVERIFIED whether that is under the cluster's program size limit; check against Agave 4.4's loader before step 2 deploys it to a validator (LiteSVM may not enforce it).
- No writable `.data`/`.bss` section, and zero `call -1`: every syscall resolved. `syscall_calls 7` counts call sites matched by a loose pattern, not distinct syscalls.
- 46 functions are warned over 4,096 bytes of stack and none is in the linked program's symbol table. UNVERIFIED until checked in the run's artifact: that the step found the unstripped build (the `unstripped build:` line) and that `vm_program.nm` is not empty. An empty symbol list would also give 0. The `STACK` lines naming each function are in the full log, not in the trimmed one.
- Compute units at `opt-level = "s"` will be higher than at 3; step 2 measures this build.

### Open item from step 1: the symbol listing

The artifact's `vm_program.nm` from run 47763347764 has 0 lines, so "0 of 46 present" is not established. The build log names `cairo_air::components::memory_id_to_big::big_components_from_claim` 512 bytes over, which is on the verification path. `vm_compile` now takes `llvm-nm`, `llvm-objdump` and `llvm-cxxfilt` from `~/.cache/solana/v1.57/platform-tools` by name, lists every `m1_vm_program.so` under `target`, and stops the step if `llvm-nm` or the unstripped program is missing or if the listing is empty (it then prints the program's symbol sections). Each present function is a figure `vm_program.stack_present.N over_by=<bytes> <name>`.

## Step 2: measurement (step `vm-measure`)

Setup, before any run:

- One run does everything: `vm_compile` (SBF build and symbol check, so a failure stops before proving), then `keccak` (the Keccak driver writes `cairo0_array_sum.keccak.bincode` and `cairo1_tiny_bootloader.keccak.bincode` and verifies them), then the harness in `spikes/m1-vm/harness` on those two files.
- The harness checks first, and prints compute units only if every check holds: natively (upstream `verify_cairo` with `Keccak256MerkleChannel`) the valid proof is accepted and the tampered one rejected; in LiteSVM, upstream's `verify_cairo_ex` returns 99 (ran to the end and passed) on the valid proof and 1 (upstream returned an error) on the tampered one. The tampered proof is the valid one with the first limb of `sampled_values[1][0][0]` plus one, re-encoded. A crash, a resource limit or a wrong verdict fails the run.
- LiteSVM limits: 100,000,000,000 compute units and a 1 GiB heap, log truncation off. The program uses a bump allocator that never frees and logs `heap: used_bytes peak_live_bytes allocations` at the end; `used_bytes` is the heap a run needs with that allocator, `peak_live_bytes` what a freeing allocator would need. The native run's peak live bytes and allocation count are printed too, in case the VM cannot give the heap.
- Per part: instruction `[1]` runs `measured.rs`, a statement-for-statement copy of `verify_cairo_ex` and `verify_ex` (include_all_preprocessed_columns = false) with `sol_log_compute_units` between parts, and the composition evaluation split one component at a time (`oods_component_<i>`), same accumulator and order as `Components::eval_composition_polynomial_at_point`. Each part's figure includes the cost of logging the previous phase label. `verify_values` (Merkle and FRI) is one part for now.
- Upstream patches added: `cairo-air-verify-claim-pub.patch` (makes `verify_claim` public, to time it) and the repository's `patches/stwo-visibility.patch` as it is (for `extract_composition_oods_eval`). Both change visibility only.
- Every figure line from the harness ends with `[cairo-air opt-level s]`, the build it measured. The transaction totals include the VM's up-front charge for the 1 GiB heap; the per-part figures do not.

## Stack frames (step `vm-frames`), before any measurement

The advisor's check of run 47763347764's disassembly (`vm_program.dis`, the `opt-level = "s"` build of 5,410,160 bytes) found 35,288 of 221,504 r10 accesses outside the function's own 4,096-byte frame: 27 below r10 - 4096 (deepest r10 - 31,872) and 20,242 loads above r10 (highest r10 + 32,472). Milestone 0's deployed program has none outside. On v3 a function that needs more than 4,096 bytes reads and writes its caller's or callee's frame without a fault (D12), so that build can give any verdict and its compute figures mean nothing. It is not measured.

`scripts/check-stack-frames.sh` (main at `f3e3849`, merged here) is the gate; it replaces the symbol listing that came out empty. `vm_compile` now ends with it and `vm_measure` stops if it fails.

`vm-frames` builds the program three times, each from a fresh target dir so every crate recompiles and prints its frame warnings: `s` (the build above), `z` (cairo-air inlines less), `s_noinline` (`-C llvm-args=-inline-threshold=0` in every crate, through `CARGO_TARGET_SBPFV3_SOLANA_SOLANA_RUSTFLAGS`; UNVERIFIED that cargo-build-sbf keeps a value already in that variable: a program size or frame count different from `s` shows it did). For each: program size, the flagged functions in the linked program as figures `vm_frames_<build>.present.<i> over_by=<bytes> <name>`, largest first, and the gate's output and exit code.

### Run 47766232401 (`2357173`, step `vm-frames`): 33 functions over, at every setting

| build | program bytes | symbols | flagged | flagged and linked | gate |
|---|---|---|---|---|---|
| `s` (cairo-air opt-level s) | 5,540,168 | 3,636 | 46 | 33 | exit 1 |
| `z` | 3,945,944 | 4,442 | 43 | 30 | exit 1 |
| `s_noinline` (`-inline-threshold=0`, all crates) | 3,897,096 | 5,415 | 57 | 31 | exit 1 |

The `s_noinline` size and symbol count differ from `s`, so the flag reached the build. `s` here is 5,540,168 bytes against 5,410,160 in run 47763347764: this build includes `measured.rs` and the heap counter.

At `s`, the linked functions over 4,096 bytes, by bytes over the limit (full names in the run log):

- Two aggregates: `m1_vm_program::process_instruction` 160,704 and `cairo_air::cairo_components::CairoComponents::new` 155,328; also `memory_id_to_big::big_components_from_claim` 512.
- 21 `FrameworkEval::evaluate` instances for `PointEvaluator` (the OODS constraint evaluation), from `partial_ec_mul_generic` 13,120, `mul_mod_builtin` 11,392 and `poseidon_aggregator` 6,656 down to `poseidon_3_partial_rounds_chain` 256. Among them are components a plain program uses: `mul_opcode` 576, `blake_compress_opcode` 704 and `blake_round` 448 (the bootloader hashes with Blake).
- 9 `evaluate` instances for `InfoEvaluator` (run by `FrameworkComponent::new` when the components are built), from `mul_mod_builtin` 4,416 down to `add_mod_builtin` 128.

Counts (computed from the list in the log): 33 = 3 aggregates + 21 `PointEvaluator` + 9 `InfoEvaluator`, over 21 distinct components or subroutines.

What this shows:

- Build settings do not fix it. `z` and inliner-off leave the same top functions with the same sizes to within 1% (for example `partial_ec_mul_generic` 13,120 / 13,248 / 13,248). The large frames are the functions' own locals, not inlined callees.
- The two aggregates come from one struct. `CairoComponents` has 65 `Option<Component>` fields, and each component's `Eval` holds its own `CommonLookupElements`, a `LookupElements<128>` of 130 `SecureField`s (2,080 bytes). 65 such copies make up most of the 155,328 bytes; `process_instruction` holds the same struct, inlined from `verify_cairo_ex`. Fixes that do not touch what is checked: box each component, or never build the whole struct (Aten's split path builds and evaluates one component at a time). UNVERIFIED that boxing removes the temporary from `new`'s frame at opt-level `s`; the gate would show it.
- The 30 `evaluate` instances are generated constraint code (`air_code_gen`). Each is one function per component, and a few are 3 to 4 times the limit. No setting shrinks them, and patching 30 generated functions by hand is not a small patch. Options, for the advisor: (a) change the code generator to split `evaluate` into calls each under 4,096 bytes and regenerate (a patch to upstream's generator, recorded in `DECISIONS.md`); (b) restrict Aten to the components a target program class uses and reject proofs that use others (a scope decision; it rejects more, never accepts more), though `mul_opcode` and the Blake components are in every bootloader proof; (c) for the split path, evaluate each component in its own transaction, which still needs each component's own `evaluate` under 4,096 bytes and so still needs (a) for the 21 listed.
- Nothing has been measured: the gate fails at every setting tried, so `vm-measure` stops before the VM runs.

## Brief 1.1b step 1: everything except the constraints (step `vm-measure-core`)

Setup, before any run. D5: the program no longer builds `CairoComponents` or calls a generated `evaluate`.

- `program/src/verify_core.rs` replaces `measured.rs`: the same copy of `verify_cairo_ex` and `verify_ex` with phase logs, minus the component construction and the constraint evaluation. Four values come from the host in a `Layout` (`program/src/layout.rs`, account 1): the composition log degree bound, every trace and interaction column's mask offsets, the preprocessed columns read, and the constraint value. The program computes the mask points from the offsets exactly as `FrameworkComponent::mask_points` does, compares the proof's composition value with the host's, and runs `verify_values` (Merkle and FRI) as before. This program is a measuring tool and accepts nothing: with the constraint value supplied, a pass proves nothing, and it returns error 99, never success.
- The host computes each `Layout` with upstream's own `CairoComponents`, after the same channel steps as `verify_cairo_ex` up to the OODS point. Offsets are recovered from upstream's mask points by searching -16 to 16 steps; a point outside that stops the run.
- Checks before any figure: natively, upstream accepts the valid proof and rejects the tampered one (first limb of `sampled_values[1][0][0]` plus one), and the host's constraint value equals the valid proof's composition value; in the VM, the valid proof returns 99, the tampered proof with its own honestly computed layout returns 1, and the valid proof with the constraint value plus one returns 1.
- The stack-frame gate runs on this build at the end of `vm_compile`; the step stops there if it fails.
- Printed per proof: layout size and shape, compute units per part from `decode` to `verify_values`, the VM's heap line, and the native run's heap figures, each tagged with the `cairo-air` opt-level.

### Run 47769111439 (`f6b1cae`): the core program, 699,672 bytes, two own functions over the frame

At `cairo-air` opt-level `s`: program 699,672 bytes (5,540,168 with the components), 1,169 symbols, 47 functions flagged by the build, 2 of them linked, gate exit 1. Both are the spike's own code: `verify_core::verify` 4,992 bytes over and `process_instruction` 896 over. No upstream function over the limit is linked once `CairoComponents` is gone.

Fix, in the spike's code only: `process_instruction` decodes `CairoProofForRustVerifier` field by field, each field boxed by a non-inlined function (bincode reads a struct as its fields in order, so the bytes read are the same); `verify` is split into `commit_traces` and `oods_and_values`, both non-inlined, and the 2,080-byte `CommonLookupElements` are drawn into a box in their own function. The order of operations does not change.

### Run 47770291265 (`14b0143`): one function left over the frame

Program 706,504 bytes, 1,179 symbols, 46 flagged, 1 linked: `verify_core::draw_elements`, 192 bytes over. Upstream's `CommonLookupElements::draw` was inlined into it, so its 2,048-byte powers array and the 2,080-byte result shared one frame. Fix: call `draw` through an opaque function pointer (`black_box`), so it keeps its own frame. Upstream code is not changed.

### Run 47771116882 (`03ea550`): upstream's `CommonLookupElements::draw` 128 bytes over

Program 706,632 bytes, 1,180 symbols, 46 flagged, 1 linked: `cairo_air::relations::CommonLookupElements::draw` (monomorphized for the syscall channel), 128 bytes over. With `LookupElements::draw` inlined into it, the 2,048-byte powers array and the 2,080-byte result share its frame. The struct's field is private, so the spike cannot draw the elements without it. Fix: `patches/constraint-framework-draw-inline-never.patch`, `#[inline(never)]` on `LookupElements::draw` (a codegen hint; the same values in the same order). The first upstream patch for frame size.

### Run 48010189971 (`6970da8`): the gate passes; the harness did not build

With main's narrowed gate (an address base up to 8 bytes under the frame allowed; run 47772054851's two flags were a `[u32; 40]` loop's base one element below the array, never read): program 706,600 bytes, 1,181 symbols, 45 flagged, 0 linked, gate exit 0. The proofs were written. The host harness then failed to build: the spike's `RUSTFLAGS=-C target-cpu=native` on an avx512f runner makes `stwo` request `feature(stdarch_x86_avx512)`, which stable rustc refuses. Fix: the harness builds without `RUSTFLAGS`.

### Run 48012792034 (`faa1533`): the VM refused the raised heap

The gate passed again (706,600 bytes, 0 flagged linked, exit 0), the harness built, and the native checks passed for `cairo0_array_sum`: valid accepted, tampered rejected, the host's constraint value equal to the proof's composition value. Native peak live heap 1,047,414 bytes over 18,181 allocations (upstream `verify_cairo`, host). Layout 11,452 bytes: 312 trace columns with 312 mask points, 320 interaction columns with 440, 41 preprocessed columns read, composition log degree bound 21.

The first VM run then panicked in `solana-program-runtime` 4.3.2 (`vm.rs`, "invalid heap size"): its memory pool hands out buffers of `MAX_HEAP_FRAME_BYTES`, 256 KiB, and slices them to the requested size, so a `heap_size` above 256 KiB cannot be given whatever the `ComputeBudget` says. The chain's limit is the same 256 KiB, and the native run alone peaks at about 4 times that: verification as written does not fit one invocation's heap, which the split design must account for.

To measure anyway, the harness's runtime is patched (`patches/harness/solana-program-runtime-heap.patch`, applied by `steps.sh` to the published 4.3.2 crate): a heap request above 256 KiB gets a fresh buffer of that size. Host tool only; the program and the verifier are unchanged.

### Run 48015959143 (`04e301a`): step 1 of brief 1.1b done

Every figure from the run's `vm_measure_core.log` (artifact `m1-spike-vm-measure-core-48015959143`), Keccak proofs, `cairo-air` at opt-level `s`, program 706,600 bytes, stack-frame gate exit 0 (0 flagged functions linked). This program is a measuring tool and accepts nothing: the constraint value comes from the host, and it returns error 99, never success.

Self-checks, both proofs `selftest ok`: natively upstream accepts the valid proof and rejects the tampered one, and the host's constraint value equals the proof's composition value; in the VM the valid proof returns 99, and the tampered proof and the valid proof with the constraint value plus one both return 1 with "composition OODS value does not match the host's constraint value".

| part (compute units) | `cairo0_array_sum` | `cairo1_tiny_bootloader` |
|---|---|---|
| decode (bincode, proof) | 10,655,246 | 13,582,685 |
| decode_layout | 62,171 | 185,780 |
| verify_claim | 51,617 | 104,145 |
| salt_config_log_sizes | 341,676 | 355,876 |
| commit_preprocessed | 4,144 | 4,144 |
| claim_mix_into | 111,434 | 4,613,113 |
| commit_trace | 6,973 | 21,417 |
| interaction_pow_and_elements | 44,077 | 44,087 |
| logup_public_data_only | 477,408 | 18,077,601 |
| count_public_entries | 2,795 | 3,258 |
| logup_sum (includes the public data's part again) | 478,890 | 18,079,628 |
| commit_interaction | 10,009 | 20,105 |
| commit_composition | 10,960 | 10,958 |
| oods_pow_and_point | 3,057 | 3,050 |
| mask_points | 1,064,769 | 2,994,200 |
| extract_composition_oods_eval | 28,724 | 28,699 |
| verify_values (Merkle and FRI) | 32,370,060 | 59,963,592 |
| end | 734 | 734 |
| sum of parts | 45,724,744 | 118,093,072 |
| transaction total | 46,001,235 | 118,394,617 |

The transaction total also holds the entrypoint and the VM's up-front charge for the 1 GiB heap. Without `decode`, `decode_layout` and `end`, the parts sum to 35,006,593 and 104,323,873; `verify_values` is 92.5% and 57.5% of that. `logup_public_data_only` is computed only to measure it and is not part of verification, so verification without it and without decoding is 34,529,185 and 86,246,272.

Heap (bump allocator, never frees): `cairo0_array_sum` used 6,178,264 bytes, peak live 994,564, 15,436 allocations; `cairo1_tiny_bootloader` used 13,243,352, peak live 2,582,442, 32,532 allocations. Native (upstream `verify_cairo` on the host, with components and constraints): peak live 1,047,414 and 2,446,881 bytes, 18,181 and 39,610 allocations. The chain's heap limit is 256 KiB (262,144 bytes); peak live is 3.8 and 9.9 times that.

Layout sent from the host: 11,452 and 33,092 bytes; trace columns 312 and 1,114 (one mask point each), interaction columns 320 and 836 (440 and 1,004 mask points), preprocessed columns read 41 and 62, composition log degree bound 21 for both.

What this says for the split, before any constraint is evaluated:

- One `verify_values` call (Merkle and FRI) costs 32.4 and 60.0 million units, 33 and 60 transactions at the brief's 1,000,000 per transaction; it has to be split itself, by tree and by FRI layer, which brief 1.1's next part measures.
- Decoding the whole proof with bincode costs 10.7 and 13.6 million units. A split verifier that reads proof fields in place from the account, rather than decoding all of it in each transaction, avoids most of that.
- The public data's lookup sum grows with public memory (83 entries: 0.48 million; 3,197 entries: 18.1 million) and is computed twice by upstream's `logup_sum`, once alone here for the figure; for the bootloader proof it is the second largest part.
- `claim_mix_into` is 4.6 million for the bootloader proof (its claim is 114,629 bytes in bincode against 2,485).
- No single call fits the chain's 256 KiB heap, even without the constraints.

## `verify_values` broken down (step `vm-measure-core` again)

Setup, before the run. `verify_core::verify_values` is `CommitmentSchemeVerifier::verify_values` with `FriVerifier::decommit` and `fri_answers` written out as upstream has them (the visibility patch makes the FRI pieces callable), with a phase after each part the split would cut along: `values_mix` (sampled values into the channel, random coefficient), `fri_commit`, `fri_pow_and_queries`, `merkle_tree0` to `merkle_tree3`, `fri_answers_setup` and `fri_answers_q<first>` per 10 queries, `fri_first_layer`, `fri_fold_first`, `fri_inner_<j>` per inner layer, `fri_last_layer`. Upstream's `zip_eq` over the trees becomes an equal-length assert, which is what `zip_eq` does on a mismatch.

Each part is one figure: `<proof>.part.<phase> cu=<units> live=<heap bytes at its end> peak=<peak live bytes during it> state=<bytes>`. `state` is the derived values (not in the proof) that later parts still need, computed in the program from the real lengths: the channel and random coefficient until the queries are drawn, then the random coefficient, the FRI folding coefficients, the query positions, the answers so far, and in FRI the current layer's evaluations and positions. The proof bytes each part reads are `<proof>.proof_bytes.<part>`, computed on the host with bincode from the same proof.

### Run 48019774257 (`9ef473e`): `verify_values` in parts

Program 721,496 bytes, gate exit 0 (0 flagged functions linked), both proofs `selftest ok` as before (valid 99; tampered and wrong constraint value 1). Keccak proofs, `cairo-air` at opt-level `s`, every figure from the artifact's `vm_measure_core.log`. Units per part; heap `live` at the part's end and `peak` live bytes during it (bump allocator); `state` the derived bytes later parts need; `read` the proof bytes the part reads (bincode, host).

| part | array_sum units | peak | state | read | bootloader units | peak | state | read |
|---|---|---|---|---|---|---|---|---|
| values_mix | 200,210 | 731,280 | 80 | 19,224 | 549,951 | 1,516,168 | 80 | 51,960 |
| fri_commit | 24,012 | 703,328 | 400 | 668 | 24,040 | 1,404,488 | 400 | 668 |
| fri_pow_and_queries | 23,361 | 700,840 | 1,456 | 8 | 22,744 | 1,402,000 | 1,456 | 8 |
| merkle_tree0 | 757,548 | 994,464 | 1,456 | 75,984 | 870,102 | 2,096,296 | 1,456 | 76,656 |
| merkle_tree1 | 1,019,251 | 961,552 | 1,456 | 120,912 | 2,776,027 | 2,296,888 | 1,456 | 352,560 |
| merkle_tree2 | 1,044,165 | 837,984 | 1,456 | 123,216 | 2,185,698 | 1,845,336 | 1,456 | 272,496 |
| merkle_tree3 | 391,663 | 630,048 | 1,456 | 33,360 | 398,007 | 1,329,192 | 1,456 | 34,032 |
| fri_answers_setup | 2,767,059 | 869,582 | 1,456 | (all answers: 248,512) | 6,893,598 | 2,065,734 | 1,456 | (all answers: 660,832) |
| fri_answers per 10 queries (7 batches) | 1,902,707 to 1,903,577 | 874,480 | 1,616 to 2,576 | | 4,731,051 to 4,732,406 | 2,075,984 | 1,616 to 2,576 | |
| fri_first_layer | 555,427 | 874,012 | 3,680 | 29,936 | 641,118 | 2,075,436 | 3,680 | 30,608 |
| fri_fold_first | 514,824 | 267,664 | 1,984 | 0 | 510,721 | 435,624 | 1,984 | 0 |
| fri_inner_0 | 1,009,712 | 323,320 | 1,968 | 27,696 | 1,014,006 | 491,952 | 1,968 | 28,368 |
| fri_inner_9 | 775,615 | 302,904 | 1,776 | 7,648 | 801,791 | 471,792 | 1,824 | 8,208 |
| fri_inner_18 | 23,753 | 258,056 | 48 | 16 | 23,759 | 426,016 | 48 | 16 |
| fri_last_layer | 6,054 | 257,126 | 0 | 28 | 6,064 | 425,086 | 0 | 28 |

All 19 inner layers are in the log; their units fall steadily from layer 0 to 18 (array_sum 1,009,712, 986,874, 964,876, 938,853, 916,333, 890,932, 861,422, 839,434, 808,526, 775,615, 712,484, 644,067, 538,428, 418,842, 277,965, 168,052, 85,632, 44,444, 23,753), as the queries merge and the layer's proof shrinks (27,696 bytes at layer 0 to 16 at layer 16 and after).

Sums by group (computed from the log): array_sum `verify_values` 32,531,676 (commitment phase 247,583, Merkle 3,212,627, answers 16,088,917, FRI decommitment 12,982,549); bootloader 60,179,789 (596,735, 6,229,834, 40,014,085, 13,339,135). Against run 48015959143's single `verify_values` (32,370,060 and 59,963,592), the added phase logs cost about 4,500 units each over 36 new phases; every per-part figure includes one such log.

What it says for the split, at the brief's 1,000,000 units per transaction:

- The answers dominate: 16.1 and 40.0 million, about 190,300 and 473,100 units per query after a setup of 2.8 and 6.9 million. Per query cost grows with the number of columns (632 and 1,950 trace and interaction columns plus preprocessed). A transaction answers about 5 queries for array_sum and 2 for the bootloader, and the setup itself (building the sample batches and quotient constants) is over the limit and must be split or carried as state. The per-query rows need the queried values of all trees at that position, so the answers part reads the 248,512 and 660,832 bytes of queried values and sampled values once in total, spread across transactions by query.
- Merkle: trees 1 and 2 exceed 1,000,000 on both proofs (up to 2.78 million for the bootloader's trace tree) and must be split by query range, as milestone 0 split its trees.
- FRI: layer 0 is just over 1,000,000 (1,009,712 and 1,014,006); every other layer fits alone, and layers 14 to 18 with the last layer fit together (array_sum 605,900). The state handed between FRI layers is under 2 KB.
- Heap: live bytes stay above 256 KiB for every part, because the decoded proof (624,280 and 1,201,424 bytes after decode) stays live throughout. Without it, the FRI layers' own peaks (under 70 KB above the base) fit. Reading parts in place from the proof account, item 2 of the advisor's list, is what removes that base.
- State handed between parts is small: at most 3,680 bytes (after the first FRI layer), and 1,456 through the Merkle parts (random coefficient, 20 folding coefficients, 140 query positions).

## Item 2: proof fields read in place (step `vm-measure-core` again)

Setup, before the run. `in_place.rs`: the decode walks the proof's bincode bytes once with the same decoder (`bincode::DefaultOptions` with fixint and trailing bytes allowed, as `bincode::deserialize`), keeps the claims and the stark proof's small fields (config, commitments, proof-of-work nonces, sampled values, last-layer polynomial), and records where each tree's decommitment, each queried column and each FRI layer proof start. Each decommitment and layer proof is still decoded once during the walk and dropped, so a malformed one fails at decode as before; each queried column's length is read and its values skipped. A queried value is `M31(pub u32)` with derived serde, so reading its four little-endian bytes later is what the decoder does, with no check left out.

Each part then reads only its own bytes: a tree's decommitment and columns when the tree is verified, each query's row of values when the query is answered, each FRI layer's proof when the layer is verified (the `FriVerifier` is committed with layer proofs that hold only their commitments, which is all `commit` reads, and each is swapped for the real proof for its own verification and back after). The claims are dropped after the interaction commitment and the layout after the mask points. The checks and their order are unchanged.

Expected limit, to confirm in the run: upstream's `MerkleVerifierLifted::verify` and `fri_answers` take a tree's queried values as owned `Vec<Vec<BaseField>>` for all queries at once, so a tree with many columns needs them all on the heap during its part (the bootloader's trace tree: 1,114 columns of 70 values, about 339 KB with the vector headers).

### Run 48023799068 (`c3908a5`): proof fields read in place

Program 727,848 bytes, gate exit 0, both proofs `selftest ok` (valid 99; tampered and wrong constraint value 1). Keccak proofs, `cairo-air` opt-level `s`, every figure from the artifact's `vm_measure_core.log`. Heap figures are bump-allocator live bytes; the chain's limit is 262,144 (256 KiB).

Goal of item 2 (every part's peak live heap under 256 KiB on both proofs): **not met.** Parts under the limit: 43 of 54 for array_sum, 23 of 54 for the bootloader. In-place reading removed the decoded proof from the base (live after decode 60,984 bytes, was 624,280; bootloader 259,680, was 1,201,424), and every FRI part now fits on both proofs. What stays over, and why (each from upstream code the program calls as is):

| part | array_sum peak | bootloader peak | what holds the heap |
|---|---|---|---|
| merkle_tree1 / merkle_tree2 | 333,520 / 338,272 | 980,056 / 814,360 | `MerkleVerifierLifted::verify` takes the tree's queried values as owned columns, then builds a sorted copy and a `HashMap<position, Vec<BaseField>>` row copy: about three copies of columns x queries |
| merkle_tree0 / merkle_tree3 | 240,544 / 163,808 (fit) | 409,096 / 332,360 | the same, on a base of 277,710 |
| fri_answers_setup and each batch | 407,758 to 412,656 | 1,079,286 to 1,089,536 | `build_samples_with_randomness_and_periodicity`, `ColumnSampleBatch::new_vec` and `quotient_constants` build per-column state for all columns (about 298,000 and 801,000 bytes above the base), held for every query |
| fri_first_layer | 412,188 | 1,088,988 | measurement boundary: its part starts while the answers' state is still live; its own work fits (live 41,536 and 79,576 after it) |
| claim_mix_into (bootloader) | 129,074 (fit) | 1,640,698 | upstream `CairoClaim::mix_into` flattens the claim and its public memory, about 1.28 MB transient |
| logup_sum (bootloader) | 116,566 (fit) | 674,658 | the public data's lookup sum, about 311,000 transient |
| every bootloader part from decode to fri_pow_and_queries | | 273,128 to 393,832 | the base: the decoded claim (dropped after the interaction commitment), the sampled values, the column offsets (2,114 columns) and the mask points |

FRI parts on the bootloader: fold_first peak 81,736, inner layer 0 166,416 falling to 72,128 at layer 18, last layer 71,198. On array_sum: 43,696, 127,032 to 34,088, 33,158.

Cost of reading in place, against run 48019774257: `verify_values` 42,974,845 units (was 32,531,676) and 72,379,724 (was 60,179,789). Merkle 7,528,504 (was 3,212,627) and 11,818,379 (6,229,834); FRI decommitment 18,928,097 (12,982,549) and 19,471,646 (13,339,135); answers about the same (16,270,312 and 40,493,024). The decode itself fell to 9,780,411 and 10,761,180 (was 10,666,526 and 13,612,709). The extra cost is the readers: each queried value is read on its own, and each decommitment and layer proof is decoded twice (once in the walk, once in its part) through bincode's `io::Read` path (`deserialize_from`), which reads element by element; decoding from a slice at the recorded offset, and not decoding in the walk, are the obvious cuts, not made yet.

What stands in the way of 256 KiB, then, is not the proof storage but three upstream functions that hold work proportional to all columns at once: the Merkle verify (three copies of a tree's rows), the answers setup (per-column sample batches and constants for every query), and for large public memory the claim's `mix_into` and the public logup. Meeting the limit means calling them on part of the data at a time, which their signatures do not allow, so it means Aten's own resumable versions of those steps (verifier logic, so a decision), with state carried between transactions in an account.

### Item 4: does FRI inner layer 0 split by query range? (from upstream's code, no run)

Yes for the per-query work, and by tree level for the rest. `FriInnerLayerVerifier::verify_and_fold` does three things: `compute_decommitment_positions_and_rebuild_evals` (independent per folding coset), `MerkleVerifierLifted::verify` on the layer's decommitment, and `fold_line` (independent per coset). The Merkle verify (`vcs_lifted/verifier.rs`) hashes each queried leaf independently, then walks up one level at a time, pairing sibling hashes from the previous level or taking the next hash from the witness. So:

- leaf hashing, rebuilding evaluations and folding split by query range, carrying the leaf hashes (40 bytes a position: index and hash) and the folded values (16 bytes a query);
- the walk up the tree splits by level, carrying the current level's `(position, hash)` pairs (at most 140, 5,600 bytes) and the index into the witness, since the witness is one shared multi-proof consumed in level order, not a set of per-query paths.

The same holds for the trace trees: their cost is mostly leaf hashing (1,114 columns a leaf for the bootloader's trace tree), which splits by query and can read each row in place, with no copy of the columns on the heap. This needs the resumable Merkle verify of the paragraph above; layer 0's 1.01 to 1.81 million units then divide across transactions with under 6 KB carried.

## Item 3 (a): the two cheap fixes to in-place reading (step `vm-measure-core` again)

Setup, before the run. Every read now decodes from the slice (`bincode::DefaultOptions::deserialize` on `&bytes[offset..]`, the same reader `bincode::deserialize` uses) instead of the `io::Read` path; where the walk needs to move on, it moves by the value's `serialized_size`, which under fixint encoding is exactly the bytes read. The walk no longer decodes decommitments and FRI layer proofs: it skips them by their length prefixes, with the sizes of a hash and of a field element taken from the encoder (`serialized_size` of the first commitment and of a zero `SecureField`), and keeps each layer's commitment. So each is decoded once, by its own part; a malformed one is rejected there instead of at decode, with the same outcome. Baseline for comparison: run 48023799068, `verify_values` 42,974,845 and 72,379,724 units, decode 9,780,411 and 10,761,180.

### Run 48027668188 (`c37d62b`): result

Program 740,496 bytes, gate exit 0, both proofs `selftest ok` (valid 99, tampered 1). Every figure from the artifact's `vm_measure_core.log`, compared part by part with run 48023799068's.

| | array_sum before | after | bootloader before | after |
|---|---|---|---|---|
| transaction | 55,771,697 | 46,273,733 | 128,116,201 | 118,259,273 |
| decode | 9,780,411 | 258,078 | 10,761,180 | 900,801 |
| `verify_values` | 42,974,845 | 43,011,659 | 72,379,724 | 72,417,751 |
| of which Merkle trees | 7,528,504 | 7,543,968 | 11,818,379 | 11,834,179 |
| of which FRI decommitment | 18,928,097 | 18,949,447 | 19,471,646 | 19,493,873 |
| of which answers | 16,270,312 | 16,270,312 | 40,493,024 | 40,493,024 |

No part other than decode moved by more than 50,000 units, and no peak other than decode's changed. So the gain is the second decode in the walk (about 9.5 million on array_sum and 9.9 million on the bootloader), and the slice reader made no measurable difference against `io::Read`: the readers were not the cost. The transaction is back to where it was before in-place reading (run 48015959143: 46.0 and 118.4 million), now with the heap figures of run 48023799068.

What the roughly 10 million units in the Merkle and FRI parts above run 48019774257 are: the one decode of each decommitment and layer proof, which run 48019774257 counted under decode (10,666,526 then). UNVERIFIED cause: serde decodes a hash as 32 separate `u8`s and a `SecureField` as four `M31`s, each a bounds-checked read; reading the hashes and witness values in place, as the queried values already are, would test it.

Decode's peak on the bootloader is 264,096 (was 286,704), still 1,952 bytes over 256 KiB: the decoded claim and the column offsets (2,114 columns).

Run 48031911965 (`c9c97f4`, same program, 740,496 bytes, gate exit 0) repeated run 48027668188 exactly: both `selftest ok`, transactions 46,273,733 and 118,259,273, and all 108 part lines (units, live, peak) identical.

## Item 3 (b): the public-data lookup sum per entry (step `vm-measure-core`)

From run 48027668188: `logup_public_data_only` is 478,575 units for 83 public memory entries and 18,097,478 for 3,197, so 17,618,903 / 3,114 = 5,657 units an entry and about 9,000 fixed.

Setup, before the run (`program/src/public_logup.rs`). After upstream's `PublicData::logup_sum` (kept, and `logup_sum` still makes the check), the program computes the same sum twice more, each required equal to upstream's value or the proof is rejected:

- by step, a phase each: the entries collected (`pl_entries`), the values split into 28 limbs (`pl_split`), the address-to-id terms (`pl_combine_address`), the id-to-value terms (`pl_combine_value`), the two state terms and the batch inverse (`pl_batch_inverse`), the sum (`pl_sum`);
- in chunks of 128 entries (`pl_chunk{n}`), each chunk rebuilt from the claim and the index of its first entry, with its own batch inverse, added to a running sum. The state a chunk carries is the sum and the index, 24 bytes, logged as `state`. Each chunk's peak includes upstream's `get_entries`, which clones the program and output sections on every call; reading entries in place would remove that.

Upstream's `combine` is called through its `Relation` trait, hence the new `stwo-constraint-framework` dependency (same commit, patched to the same clone).

### Run 48036212107 (`aabbf9b`): result

Program 776,952 bytes, gate exit 0, both proofs `selftest ok`; both new sums equal upstream's on both proofs (a mismatch rejects the valid proof). Valid transactions 47,182,355 and 152,817,094 units, the extra over run 48027668188 being the two added computations. Every figure from the artifact's `vm_measure_core.log`.

Where the units go, bootloader (3,197 entries, 6,396 terms with the two state terms), each phase including about 4,500 units of logging:

| step | units | per entry |
|---|---|---|
| `pl_entries` (`get_entries` collected) | 83,223 | 26 |
| `pl_split` (`split_f252`, 28 limbs) | 1,961,035 | 613 |
| `pl_combine_address` (3 values a term) | 1,043,965 | 327 |
| `pl_combine_value` (30 values a term, with the `concat`) | 7,987,560 | 2,498 |
| `pl_batch_inverse` | 6,290,145 | 1,967 (983 a term) |
| `pl_sum` | 215,711 | 67 |
| total | 17,581,639 | 5,499 |

Upstream's single call is 18,097,478. On array_sum (83 entries) the same steps total 468,586. So the combine of the value (about 83 units for each of its 30 values) and the batch inverse are 82% of the cost, the limb split 11%.

In chunks of 128 entries with the running sum carried (24 bytes of state, logged per chunk): the bootloader takes 25 chunks, 671,836 to 686,437 units each, 16,976,119 in all (5,310 an entry); array_sum one chunk of 439,967. Chunks cost slightly more as they go, about 635 units a chunk, from `skip` walking the iterator past the earlier entries; reading entries by index removes that. The chunked total is under the single call's, so cutting costs nothing measurable.

Entries per transaction (brief's 1,000,000 units): the two first chunks, 83 entries for 439,967 and 128 for 671,836, give about 5,153 units an entry plus 12,268 a chunk (UNVERIFIED as a fit: two proofs, whose cloned sections differ in size), so about 191 entries a transaction for this step alone, 17 transactions for the bootloader's 3,197.

Heap: each bootloader chunk peaks at 482,526 on a live base of 367,710 (the decoded claim and earlier state); the chunk's own 114,816 is upstream's `get_entries` cloning the program and output sections, since a chunk's terms are 258 x 16 bytes. With the claim and entries read in place from the account, a chunk needs a few KB.

## Item 3 (c): state each resumable step carries between transactions (FROM SOURCE, no run)

Read from upstream's code at the pinned commit and the spike's channel (`syscall_keccak.rs`); none of it is measured except the public logup row, which run 48036212107 logged. Every figure assumes the proof and the claim stay in an account and are read in place by each transaction, so only derived values are carried. Sizes: a Keccak hash 32 bytes, a `SecureField` 16, a position 8 (`usize` on SBF), the channel 36 (`digest` 32 and `n_draws` 4). Queries: 70 (`n_queries`, both proofs).

| step | how it splits | carried between transactions | bytes |
|---|---|---|---|
| Merkle verify, each trace tree (`vcs_lifted/verifier.rs`) | leaves by query range (one leaf is one Keccak call over all of a row's columns, so a leaf cannot split by column), then the walk up by level | the `(position, hash)` pairs of the current level (at most 70 after dedup), the witness index and the level | 70 x 40 + 16 = 2,816 |
| FRI answers (`pcs/quotients.rs`, `accumulate_row_quotients`) | by column range, in sample-batch order, all 70 queries in each transaction: each column's line coefficients depend only on its own sampled value, its sample point and its power of the random coefficient | per query the row accumulator and the current batch's partial numerator (32 bytes), plus the column cursor, the batch index, the current power and the random coefficient | 70 x 32 + 48 = 2,288 |
| claim `mix_into` (`flat_claims.rs`, `PublicData::mix_into`) | the cost is building three preimages (the public claim's ids, the output values and the program values split into 28 limbs each); each is then one Keccak call, which `sol_keccak256` cannot resume, so the preimage bytes are written to an account by range and hashed in one later transaction | the channel and a cursor on the heap; the preimages in an account, not on the heap: about 4 bytes per public memory entry for the ids and 112 per program or output entry for the values, about 370,000 bytes for the bootloader | 36 + 8 on the heap |
| public-data lookup sum (`air.rs`, `PublicData::logup_sum`) | by entry range, measured in run 48036212107 | the running sum and the entry index (24, logged), plus `z` and `alpha` (32), from which the 128 powers are recomputed | 56 |
| FRI inner layer 0 (`fri.rs`, `FriInnerLayerVerifier::verify_and_fold`) | rebuilding evaluations, hashing leaves and folding by query range, then the walk up by level | the leaf `(position, hash)` pairs (at most 140, two per folding coset), the folded values (70 x 16), the witness indices and the layer's folding challenge | 140 x 40 + 1,120 + 32 = 6,752 |

Correction to item 4: layer 0 carries at most 6,752 bytes, not under 6 KB, when a transaction ends partway through the leaves (leaf pairs and folded values are both live then); after the first level of the walk the pairs fall to at most 70 (2,800).

Context carried by every step, on top of the rows above: the channel (36), the OODS point (32), the random coefficient (16), the FRI folding challenges (20 layers x 16 = 320) and the query positions (70 x 8 = 560), about 964 bytes. Run 48019774257 measured at most 3,680 bytes of derived state between the current parts, which include the 70 answers (1,120).

UNVERIFIED in the FRI answers row: that `build_samples_with_randomness_and_periodicity` gives each column its power of the random coefficient in an order a column cursor can follow without the whole set. Check by reading that function's loop order, or by a run that computes the answers by column range and compares with upstream's.

## Item 3 (d): hashes and FRI witness values read as bytes (step `vm-measure-core`)

Tests the guess of item 3 (a) that serde's element-by-element decode is what the Merkle and FRI parts pay for their decommitments and layer proofs. Setup, before the run: `InPlace::decommitment` and `InPlace::layer` no longer call bincode. A hash witness is copied 32 bytes at a time (`Keccak256Hash(pub [u8; 32])`, derived serde, which bincode writes as the 32 bytes), a FRI witness value is four little-endian `u32`s into `QM31(CM31, CM31)` (derived serde, no range check, as for queried values), and each `Vec` is its little-endian `u64` length then its items; every read is bounds-checked and a length that does not fit rejects. Upstream's verifiers still get the same owned `MerkleDecommitmentLifted` and `FriLayerProof`, so nothing they check changes; a wrong read would fail the valid proof's Merkle roots. Baseline: run 48027668188, Merkle 7,543,968 and 11,834,179, FRI decommitment 18,949,447 and 19,493,873. Decode's bootloader peak (264,096) is not touched by this change.

### Run 48046757453 (`c2ffc84`): result

Program 776,680 bytes, gate exit 0, both proofs `selftest ok` (valid 99, tampered 1), so every hash and witness value read as bytes gave the Merkle roots and FRI checks upstream's decode gives. Every figure from the artifact's `vm_measure_core.log`; "before" is run 48036212107 (same program apart from this change; its Merkle and FRI parts equal run 48027668188's).

| | array_sum before | after | bootloader before | after |
|---|---|---|---|---|
| transaction | 47,182,355 | 37,907,944 | 152,817,094 | 143,253,619 |
| `verify_values` | 43,011,659 | 33,737,236 | 72,417,751 | 62,854,264 |
| Merkle trees | 7,543,968 | 4,046,867 | 11,834,179 | 8,261,117 |
| FRI decommitment | 18,949,447 | 13,172,125 | 19,493,873 | 13,503,448 |
| answers | 16,270,312 | 16,270,312 | 40,493,024 | 40,493,024 |

The guess of item 3 (a) holds: serde's per-element decode of hashes and witness values cost 9.3 and 9.6 million units. FRI is now back to run 48019774257's figures (12,982,549 and 13,339,135, when the whole proof was decoded up front), within 190,000 and 165,000. Merkle is still 834,000 and 2,031,000 over that run's (3,212,627 and 6,229,834): what remains is `tree_values` reading each queried value on its own (2,114 columns x 70 on the bootloader), which a resumable Merkle verify that hashes each row straight from the account would not do. Transactions are not comparable with run 48027668188's: both runs since include item 3 (b)'s two extra public logup computations.

Heap peaks are unchanged (largest Merkle or FRI part peak: `fri_first_layer` 412,188 and 1,088,988, the answers' state, as before). Decode's bootloader peak stays 264,096, 1,952 bytes over 256 KiB; it did not fall out of this change.

## Route A (brief 1.1b step 2), part 1: programs and the host test (step `vm-route-a`)

Setup, before the run.

- Source: upstream's `ExprEvaluator` (stwo-constraint-framework at the pinned commit) run over each component's own `evaluate`, the function the verifier runs, so lookup batching and every intermediate come from the code whose result must be matched. The compiled AIR JSONs under `outputs/compiled_casm_air` feed upstream's generator of those functions; lowering from them would be a second path to the same constraints. `ExprEvaluator` is behind the framework's `prover` feature, which needs upstream's nightly, so the generator is its own host crate (`spikes/m1-vm/gen`, nightly-2026-01-15 as the keccak driver).
- Program (`program/src/interp.rs`, compiled into the SBF program and into the generator by `#[path]`): inputs (a sampled value by tree, column and offset index; a power of the lookup `alpha`; `z`; the component's claimed sum), constants, and ops over secure field values (add, sub, mul, neg, inverse, `from_partial_evals`), ending in one `Accumulate` per constraint, `acc = acc * random_coeff + denom_inverse * value`, which is `PointEvaluator::add_constraint` with `PointEvaluationAccumulator::accumulate`. Equal subexpressions are computed once; registers are reused after a value's last use, so "registers" is the number of values live at once and the heap is 16 bytes a register.
- Mapping: `ExprEvaluator` numbers mask columns in call order across interactions, and the generator takes base trace columns first and lookup columns after; preprocessed columns are named and map to tree 0 by `PreProcessedTrace::ids`. `column_size` (the component's row count, from the claim) is a constant in the program, so a program is per claim; the run reports how many components' programs are identical across the two proofs.
- Host test, per proof and per component: on the proof's real point, mask, random coefficient and lookup elements, the interpreter equals upstream's `evaluate_constraint_quotients_at_point` on a fresh accumulator; chained over all components it equals `Components::eval_composition_polynomial_at_point` and the composition value from the proof's own columns. Then 100 random runs, each with a random point, mask, random coefficient and lookup elements (the components rebuilt with them, the programs unchanged), every component equal. Any mismatch fails the step. The component list is checked against `CairoComponents::components()` element by element.

### Run 48054495562 (`97627d5`): host test passes

Every figure from the artifact's `vm_route_a_host.log` (generator build 2:00, exit 0).

| | array_sum | bootloader |
|---|---|---|
| components | 30 | 44 |
| mismatches on the real point, per component | 0 | 0 |
| chained result = `Components`' composition value | true | true |
| chained result = the proof's composition value | true | true |
| random runs / mismatches | 100 / 0 | 100 / 0 |
| constraints | 171 | 422 |
| ops | 4,387 | 13,640 |
| most registers in one component | 68 | 253 |
| program bytes (bincode, all components) | 55,814 | 163,000 |

The host test is the gate for the VM figures and it holds: the interpreter equals upstream's `PointEvaluator` on every component of both proofs, on the real points and on 100 random points, masks, coefficients and lookup elements each.

Largest components (bootloader): `blake_compress_opcode` 52 constraints, 2,230 ops (643 mul, 1,084 add/sub/neg, 38 combine), 114 registers, 25,688 bytes; `mul_opcode` 58 constraints, 2,197 ops (796 mul, 1,054 add/sub/neg), 253 registers (4,048 bytes of heap), 24,008 bytes; `blake_round` 31 constraints, 2,093 ops, 23,942 bytes. The smallest (range checks, xor tables) are 33 to 54 ops. Every component has exactly one inverse (the lookup `cumsum_shift`'s `1 / column_size`, a constant the generator could fold).

Programs are per proof: none of the 30 components the two proofs share has an identical program, because a mask input names the column's global index in its tree (which depends on which components are enabled) and `column_size` is a constant from the claim. The op counts of shared components match to within one or two ops. A proof-independent program would take column indices relative to the component's span and the log size as an input; not done here.

## Route A, part 2: the interpreter in the VM (step `vm-route-a`, after the host test)

Setup, before the run. The step now builds and gates the SBF program as `vm-measure-core` does, runs the host test, and only if it passes runs the VM with each proof's programs in a third account (`program/src/route_a.rs`):

- after the host constraint value is checked (unchanged), the program evaluates every component's program in turn from the account, chaining the accumulation, and rejects the proof unless the result equals the proof's composition value. Inputs: the sampled values, the claimed sums taken from the interaction claim in the generator's component order, `z` and `alpha` through `Relation::combine`, the composition random coefficient, and the denominator inverse from upstream's `coset_vanishing`. Every sampled-value input is bounds-checked before a program runs.
- a phase per component for decoding its program (`ra_decode_*`) and running it (`ra_run_*`), giving units and heap peak per component;
- one multiplication and one addition, compiled (a loop with `black_box` on the operand) and interpreted (a program of the same op repeated), at 1,000 and 3,000 ops, so per op = (units at 3,000 - units at 1,000) / 2,000.

The harness's self-check adds a case: the valid proof with a copy of the programs where the first component's first addition is a subtraction must be rejected.

### Run 48060423508 (`41df79a`): route A in the VM

Program 833,512 bytes (776,680 before route A, so the interpreter, the route A driver and the benchmark add 56,832), gate exit 0. Host test passed again (0 mismatches, real and random, both proofs). Both proofs `selftest ok`: valid 99, tampered 1, wrong host constraint value 1, and the wrong route A program rejected by the new check ("route A constraint value does not match the proof's composition value"). So in the VM the interpreter's value equals the proof's composition value on both proofs. Every figure from the artifact's `vm_route_a_vm.log`; each phase includes about 4,500 units of its own logging, two phases per component.

| | array_sum | bootloader |
|---|---|---|
| components | 30 | 44 |
| decoding the programs, all components | 501,126 | 1,348,978 |
| running them | 914,173 | 2,648,331 |
| route A total | 1,415,299 | 3,997,309 |
| worst component, decode + run | `add_opcode_small` 50,461 + 124,555 | `mul_opcode` 187,473 + 425,200 = 612,673 |
| live heap when route A starts | 106,288 | 274,680 |
| highest peak in a route A part | 115,076 | 308,038 (`mul_opcode`'s run) |

Bootloader's next worst: `blake_compress_opcode` 198,103 + 401,333, `blake_round` 186,877 + 364,327; every other component runs under 135,000. Decoding a program costs about 45% of running it, so a compact encoding read in place (as the proof now is) is the obvious next cut. The heap a component needs on its own is its decoded program and its registers: `mul_opcode` peaks 33,358 bytes above the live base (29,376 of them the decoded program, 253 registers x 16 = 4,048). The base itself (sampled values, mask points and the earlier state) is what sits over 256 KiB on the bootloader, as in run 48023799068.

One operation, interpreted against compiled (units at 3,000 ops minus units at 1,000, over 2,000; identical on both proofs):

| op | compiled | interpreted | interpreter overhead |
|---|---|---|---|
| secure field multiplication | (964,602 - 322,590) / 2,000 = 321 | (1,043,655 - 349,643) / 2,000 = 347 | 26 (8%) |
| secure field addition | (136,625 - 46,625) / 2,000 = 45 | (182,661 - 62,661) / 2,000 = 60 | 15 (33%) |

The compiled loop reads its operand through `black_box` each iteration, so the compiled figures include a load the generated code might not need. On those numbers the interpreter's dispatch is a small part of a component's cost: `mul_opcode`'s 796 multiplications alone are about 276,000 units of its 425,200 at the interpreted rate.

Totals for the transaction: valid 42,511,681 and 150,440,021 units, of which route A 1.4 and 4.0 million and the benchmark about 3.2 million each.

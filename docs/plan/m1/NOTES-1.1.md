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

Figures: pending.

# Notes for brief 1.1 (Cairo verification inside the VM)

Every figure names the workflow run it came from. Runs use `.github/workflows/m1-spike.yml` with `ref=t3/m1-vm` and the step named below; `spikes/m1-keccak/ci.sh` hands `vm-*` steps to `spikes/m1-vm/steps.sh`. Upstream is `starkware-libs/proving` at `303c0167b2cfaab57d1e4eb9e22bb76b605a6e28`.

## Step 1: compile for SBF (`step=vm-compile`)

Setup:

- Program: `spikes/m1-vm/program`, its own Cargo workspace (excluded in the root `Cargo.toml`). It decodes a `CairoProofForRustVerifier` from bincode and calls upstream's `verify_cairo_ex::<SolanaKeccak256MerkleChannel>(proof, false)`. Every path returns an error (`99` after verification), so it cannot report a proof as accepted.
- Channel: `src/syscall_keccak.rs` is `crates/aten-verifier/src/syscall_keccak.rs` copied unchanged. That module is public only under `aten-verifier`'s `test-params` feature, which program crates must not enable.
- Dependencies: `cairo-air` and `stwo` (default features off) by git at the pinned commit. The foldhash patch from `crates/foldhash-patch` is applied for the same reason as in the root workspace. Upstream's `Cargo.lock` is copied in on the runner.
- Build: Agave 4.4.2, `cargo-build-sbf --arch v3 --tools-version v1.57 -- --keep-going` (v1.56 in the first run, see below), so every crate that fails is reported in one run. No patch to upstream yet.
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

Figures: pending.

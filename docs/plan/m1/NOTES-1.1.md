# Notes for brief 1.1 (Cairo verification inside the VM)

Every figure names the workflow run it came from. Runs use `.github/workflows/m1-spike.yml` with `ref=t3/m1-vm` and the step named below; `spikes/m1-keccak/ci.sh` hands `vm-*` steps to `spikes/m1-vm/steps.sh`. Upstream is `starkware-libs/proving` at `303c0167b2cfaab57d1e4eb9e22bb76b605a6e28`.

## Step 1: compile for SBF (`step=vm-compile`)

Setup:

- Program: `spikes/m1-vm/program`, its own Cargo workspace (excluded in the root `Cargo.toml`). It decodes a `CairoProofForRustVerifier` from bincode and calls upstream's `verify_cairo_ex::<SolanaKeccak256MerkleChannel>(proof, false)`. Every path returns an error (`99` after verification), so it cannot report a proof as accepted.
- Channel: `src/syscall_keccak.rs` is `crates/aten-verifier/src/syscall_keccak.rs` copied unchanged. That module is public only under `aten-verifier`'s `test-params` feature, which program crates must not enable.
- Dependencies: `cairo-air` and `stwo` (default features off) by git at the pinned commit. The foldhash patch from `crates/foldhash-patch` is applied for the same reason as in the root workspace. Upstream's `Cargo.lock` is copied in on the runner.
- Build: Agave 4.4.2, `cargo-build-sbf --arch v3 --tools-version v1.56 -- --keep-going`, so every crate that fails is reported in one run. No patch to upstream yet.
- Printed: the crates that failed and their distinct errors; the program size; writable `.data`/`.bss` sections; `call -1` count (unresolved syscalls); each function warned over 4,096 bytes of stack, marked present or absent in the unstripped program's symbol table.

Figures: pending.

# Brief 1.1: Cairo verification inside the VM, measured

BRIEF FOR: sub builder (Opus), the thread that ran the 1.0 spike
Read first: `AGENTS.md` (the build line changed: SBPF v3), `docs/plan/m1/DECISIONS.md`, `docs/plan/m1/NOTES-1.0.md`, `docs/plan/m0/DECISIONS.md` D9 and D12, and `programs/aten-profile/src/` (how milestone 0 measured phases).

## Goal

Before any design for splitting Cairo verification, one spike answers with measurements: does upstream's Cairo verifier compile for Solana, and what does each part of it cost in the VM on the two Keccak proofs of spike 1.0. The numbers decide how many transactions a Cairo proof needs and where the cuts go. Everything runs on GitHub Actions; you run nothing locally.

## Ownership and base

Branch `t3/m1-vm` from `origin/main`. You own a new folder `spikes/m1-vm/**` (its own Cargo workspaces, added to `exclude` in the root `Cargo.toml`), `spikes/m1-keccak/**` (to write the two Keccak proofs as files the new spike reads), `.github/workflows/m1-spike.yml` (new `step` values) and `docs/plan/m1/NOTES-1.1.md`. Do not touch `crates/**`, `programs/**`, `vendor/**` or `ci.yml`. Upstream is consumed by git at the pinned commit `303c0167b2cfaab57d1e4eb9e22bb76b605a6e28`. If an upstream crate must be patched to compile for SBF, keep each patch as a file in the spike folder, applied to a fresh clone in the workflow, with one line saying why. No patch may change what the verifier checks.

## Steps, each a workflow run with its numbers in the notes

1. **Compile.** An SBF program in the spike folder that links upstream's `cairo-air` verifier (`verify_cairo_ex`) with a Keccak channel whose hashing goes through the `sol_keccak256` syscall, the way `aten-verifier`'s `SolanaKeccak256Hasher` and `SolanaKeccak256Channel` do. Build with `cargo-build-sbf --arch v3 --tools-version v1.56` from Agave 4.4.2 (what `ci.yml` installs). Record: every crate or item that does not compile for SBF and the smallest patch for each (`cairo-air/src/utils.rs` pulls in `bzip2`, `clap` and `sonic-rs`; `verifier.rs` uses `serde_json` and `tracing`); the program's size in bytes; the number of unresolved syscalls (`call -1`, must be zero); and every function the build warns has a stack frame over 4,096 bytes, split into those present in the linked program's symbol table and those absent (D12 explains why this matters on v3).
2. **Measure, limits raised.** In LiteSVM with the compute limit raised, and the heap raised if the VM allows it, run verification of `cairo0_array_sum` and `cairo1_tiny_bootloader` (Keccak) and print for each part: compute units, heap peak and allocation count. If the VM cannot give more than 256 KiB of heap, say so and report heap from a counting allocator in a native run of the same code. The parts:
   - decoding the proof from bincode;
   - `verify_claim`;
   - the channel work up to the interaction elements: salt, configuration, the preprocessed commitment, `claim.mix_into`, the trace commitment, the interaction proof of work;
   - `logup_sum`, with the public data's part on its own and the number of public memory entries it covers;
   - building `CairoComponents`;
   - inside `verify_ex`: mixing the sampled values; the constraint evaluation at the out-of-domain point, **per component**; the proofs of work; the FRI commit phase; drawing queries; the Merkle decommitment of each of the 4 trees; the FRI answers, per query; each FRI layer.
   Getting inside `verify_ex` may need the visibility patch Aten already keeps for `stwo` (`patches/stwo-visibility.patch`); use that file as it is.
3. **The cut list.** From step 2, for each part: how many transactions it needs at a target of 1,000,000 compute units, what must be carried from one transaction to the next and how many bytes that is, and whether it fits in 256 KiB of heap. Name every part that cannot be cut as upstream is written (a single component over the target, a part that needs the whole decoded proof in memory) and the smallest change that would make it cuttable. End with one total: transactions and compute units for each of the two proofs, upload excluded.

## Rules

- Do not weaken a security parameter or skip a check to make something fit or compile. Record the failure.
- Mark every figure with the workflow run it came from. Anything read from source and not run is UNVERIFIED.
- Both proofs are larger than the VM's heap. A measurement that needs the proof decoded in memory is still worth having; say plainly that it is not how the program will run.
- Commit small. After each commit report the hash and what the next run should show; the advisor triggers the workflow and returns the trimmed log.

## Return, at the end

At most 25 lines: whether it compiles and with which patches, the program size, the table of step 2 for the larger proof, the cut list's total, and the three things you judge hardest for the split design, with the number behind each.

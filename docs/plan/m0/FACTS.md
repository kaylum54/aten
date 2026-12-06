# Milestone 0 facts

Checked by the advisor on 6 December 2026 against the sources named. Anything marked UNVERIFIED was not checked.

## Upstream

- Live repository: `https://github.com/starkware-libs/proving` (Apache-2.0). `starkware-libs/stwo` and `starkware-libs/stwo-cairo` say development moved there at the end of July 2026.
- **Pinned commit: `303c0167b2cfaab57d1e4eb9e22bb76b605a6e28`** (HEAD of `main`, committed 22 November 2026). Use it as a git dependency: `stwo = { git = "https://github.com/starkware-libs/proving", rev = "303c0167b2cfaab57d1e4eb9e22bb76b605a6e28", default-features = false }`.
- Workspace version 2.4.0, edition 2024. Root `rust-toolchain.toml` pins `nightly-2026-01-15` and says only the prover crates need nightly (`portable_simd`); the verifier crates build on stable in CI.
- `ensure-verifier-no_std/` builds `stwo` and `stwo-constraint-framework` with `default-features = false` for `wasm32-unknown-unknown` on stable `1.94.0`, with `wee_alloc` and `panic = "abort"`.
- `crates/stwo/Cargo.toml`: features `std` (default), `prover` (needs `std`), `parallel` (rayon). Dependencies that are not optional: `blake2`, `blake3`, `sha3`, `bytemuck`, `educe`, `hex`, `indexmap`, `fnv`, `itertools`, `num-traits`, `rand`, `starknet-crypto =0.8.1`, `starknet-types-core =0.2.4`, `thiserror`, `tracing`, `tracing-subscriber`, `serde`, `hashbrown`, `stwo-std-shims`, `dashmap`. Whether all of these compile for SBF is UNVERIFIED and is the first thing the spike finds out.

## Verifier API (at the pinned commit)

- Entry point: `stwo::core::verifier::verify::<MC: MerkleChannel>(components: &[&dyn Component], channel: &mut MC::C, commitment_scheme: &mut CommitmentSchemeVerifier<MC>, proof: StarkProof<MC::H>) -> Result<(), VerificationError>`.
- `StarkProof<H>` derives serde `Serialize` and `Deserialize` (`crates/stwo/src/core/proof.rs`).
- Configuration: `stwo::core::pcs::PcsConfig { fri_params, trace_lifting_log_size, preprocessed_lifting_log_size }`.
- Hash channels in `crates/stwo/src/core/vcs_lifted/`: `Blake2sMerkleChannel`, `Keccak256MerkleChannel`, `Poseidon252MerkleChannel`. The Fiat-Shamir channels are in `crates/stwo/src/core/channel/` (`blake2s.rs`, `keccak256.rs`, `poseidon252.rs`). The Keccak ones hash with the `sha3` crate in software.
- The traits `Channel`, `MerkleChannel` and `MerkleHasherLifted` are public, so a hasher that calls a Solana syscall can be written in this repository without editing upstream. That the outputs can be made byte-identical is UNVERIFIED.
- Example statements: `crates/examples/src/{wide_fibonacci,blake,plonk,poseidon,state_machine,xor}`. `wide_fibonacci/mod.rs` has prove-then-verify tests for Blake2s and Poseidon252 (for example `test_wide_fib_prove_with_blake`). None uses the Keccak channel, so a Keccak proof has to be generated here.

## Solana side

- WSL Ubuntu has `solana-cli 3.1.10`, `cargo-build-sbf 3.1.10` with platform-tools v1.52 (`rustc 1.89.0-dev`), and host `rustc 1.98.1`. Edition 2024 needs rustc 1.85 or later, so the SBF compiler is new enough.
- Solana syscalls exist for SHA-256, Keccak-256 and Blake3. There is none for Blake2s. Whether Blake3 is enabled on mainnet today is UNVERIFIED.
- Per-transaction compute limit assumed 1,400,000 units, default heap 32 KiB (more can be requested per transaction), stack frame 4 KiB. Confirm the current values against Agave 3.1 docs before relying on them: UNVERIFIED.

## Prior art

- `DJBarker87/aspisZK` (Apache-2.0, read 6 December): its own Circle STARK over M31, 22 queries, SHA-256, about 1,111 hashes per proof, verified with settlement in one transaction at about 1.27M compute units. It does not use S-two.
- S-two's Cairo prover defaults to 70 queries, 26 proof-of-work bits and a blowup factor of 2 (96 bits of conjectured soundness, per the `stwo-cairo` readme).

## Decisions already made

- Proof wire format for milestone 0: `bincode` 1.x of `StarkProof<H>`. It may change after the spike's measurements.
- Hash channel for milestone 0: Keccak-256.
- No Anchor. Use the smallest Solana SDK crates that work with Solana 3.1.

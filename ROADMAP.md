# Roadmap

Aten is a Solana program that verifies S-two proofs (Circle STARKs over M31) with hashes alone, so a Solana program can trust work that was proved off chain. Cairo proofs are the main target.

Status on 6 December 2026: milestone 0 has started. Nothing here is audited. Do not put value behind it.

Each milestone ends at a gate. A gate is a measurement or a test result, written down in `docs/plan/<milestone>/`. The next milestone starts only when the gate is met.

## Milestone 0: one S-two proof verified on Solana

Scope: the generic S-two verifier. No Cairo yet.

| Step | Work | Gate |
|---|---|---|
| 0.1 Spike | Build the upstream `stwo` verifier for SBF. Verify one small example proof (Keccak channel) inside the Solana VM. Measure compute units, heap, stack and program size. | A written result: the upstream crate runs as is, needs patches, or needs a port. |
| 0.2 Syscall hashing | Route Keccak through Solana's `sol_keccak256` syscall. | Same verdicts as the software hash on every test proof, with the compute units saved recorded. |
| 0.3 Proof upload | Chunked upload of a proof into a buffer account, bound to its uploader and to a hash of the full proof. | Upload tests pass, including out-of-order, repeated and truncated chunks. |
| 0.4 Split verification | If one proof does not fit in one transaction, a resumable state machine that verifies across several. | Any interleaving of steps reaches the same verdict as the native verifier. |
| 0.5 Pinned parameters | The program accepts only a fixed security configuration and binds each verdict to the statement it proves. | A proof made with weaker parameters, or for a different statement, is rejected. |
| 0.6 Devnet | Deploy to devnet and verify a proof end to end. | Transaction signatures and compute units recorded in the repo. |

## Milestone 1: Cairo proofs

Starts with a spike that picks the route: verify a Cairo proof directly, or verify the smaller proof that S-two's recursion produces. The spike also settles the hash channel, since the Cairo prover lists Blake2s and Poseidon252 and Solana has no Blake2s syscall.

Then: the Cairo AIR verifier on chain, split across transactions, and a full path from `scarb prove` to a verdict on devnet.

Gate: a Cairo program's proof verified on devnet, with the cost in transactions and compute units recorded.

## Milestone 2: something to build on

- A verdict account that other programs can read, and a CPI entry point.
- Rust and TypeScript clients for upload and verification.
- One worked example: a Solana instruction that runs only when a Cairo proof has been verified.

## Assurance (runs through every milestone)

A verifier that accepts a false proof is worse than no verifier. Testing is part of each step, at these layers:

- **Differential.** Every proof is checked by the upstream native verifier and by the on-chain program. The verdicts must match.
- **Rejection corpus.** Each region of a valid proof is mutated (bit flips, truncation, swapped openings, changed public inputs, weaker parameters). Every mutant must be rejected. A test that cannot fail does not count: each new test is shown to fail against a deliberately broken verifier.
- **Fuzzing.** Proof decoding and the instruction handlers are fuzzed (cargo-fuzz natively, Trident for the program's instructions and account states).
- **In the VM.** LiteSVM and Mollusk for program tests and compute unit benchmarks, with a threshold that fails CI on a regression. `solana-test-validator` and devnet for full runs.
- **Supply chain.** Upstream pinned by commit. `cargo audit` and `cargo deny` in CI. Reproducible builds checked with `solana-verify`.
- **Formal.** Lean Directory's `prove` (Charon and Aeneas into Lean 4) run on the verifier's Rust, starting with the field arithmetic and the Fiat-Shamir channel.
- **Review.** A reviewer from a different model family reads every change to verifier code. An independent external audit comes before any deployment that holds value.

## Outreach

- After milestone 0: write up the measurements and share them with the S-two maintainers and the Starknet Foundation.
- After milestone 1: a public write-up.

## Not planned

No token. No bridge. No mainnet deployment before an external audit.

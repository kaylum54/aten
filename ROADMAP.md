# Roadmap

Aten is a Solana program that verifies S-two proofs (Circle STARKs over M31) with hashes alone, so a Solana program can trust work that was proved off chain. Cairo proofs are the main target.

Status on 7 December 2026: milestone 0 is done. The program is on devnet and has verified the largest test proof there (`docs/devnet/README.md`). The statement it verifies is still a test one; proofs of Cairo programs are milestone 1. Nothing here is audited. Do not put value behind it.

Each milestone ends at a gate. A gate is a measurement or a test result, written down in `docs/plan/<milestone>/`. The next milestone starts only when the gate is met.

## Milestone 0: one S-two proof verified on Solana

Scope: the generic S-two verifier. No Cairo yet.

| Step | Work | Gate | Status |
|---|---|---|---|
| 0.1 Spike | Build the upstream `stwo` verifier for SBF and verify a proof inside the Solana VM. | A written result: use upstream as is, with patches, or port. | Done. Upstream builds unpatched. See the measurements below. |
| 0.2 Sound core | One implementation of the verification rules: the proof is bound to its statement and configuration, every malformed input is rejected with an ordinary error, and a verdict exists only after the full verification. | Every class in the rejection corpus's gap list is rejected, and no upstream panic is reachable. | Done. CI run 47685630687: 249,986 mutants of three valid proofs, including every single-bit flip of two of them, and the sound core accepted none and panicked on none. Raw upstream alone accepts or panics on some of them; the bite check shows the gate fails when it should. Limits of this path are in `docs/plan/m0/DECISIONS.md` D7. |
| 0.3 Proof upload | Chunked upload of a proof into a buffer account, bound to its uploader and to a hash of the full proof. | Upload tests pass, including out-of-order, repeated and truncated chunks. | Done. The buffer rules are a pure library (`crates/aten-buffer`) with a model test and a mutation check. The program has init, write, seal, verify-sealed and close instructions, with 31 tests in the VM and a mutation check of its rules in CI. Largest upload 192 KiB (decision D10). Verifying a sealed proof on a cluster waits for 0.4. |
| 0.4 Split verification | A resumable state machine that verifies one proof across several transactions, and a proof format that needs no full decode. | Any interleaving of steps reaches the same verdict as the native verifier. | Done. The verifier is split into 14 to 31 steps by statement size (`crates/aten-verifier/src/split.rs`, decisions D9 and D11). The program runs one step per transaction and records acceptance in a state account whose rules are a pure library (`crates/aten-vstate`). In the VM at a real cluster's limits: 32 tests, a model test of 2,000 random step sequences and a mutation check of 43 mutants. The split path gives the same verdict and error code as the one-call verifier on 249,986 altered proofs. The largest step measured on a validator is 1,008,235 compute units of the 1,400,000 allowed (SBPF v3 build, decision D12). |
| 0.5 Devnet | Deploy to devnet and verify a proof end to end. | Transaction signatures and compute units recorded in the repo. | Done. Program `TD9km3Sfat4LqAHD9CbBDQx95LCXuaoXHSiaYwQW4Ky` on devnet, built as SBPF v3 (decision D12); its deployed bytes match the build CI tests. The largest proof, 147,516 bytes, was uploaded and verified there on 7 December: state account `8EWzUsdwFCSMPQvtbdkT3k4VvnpZ6zgYAnMY2ACPwwcv` reads `Accepted`, 185 transactions, 22,445,892 compute units, 935,000 lamports in fees, largest step 1,005,117 compute units. Every signature is in `docs/devnet/`. The client (`tools/aten-cli`, `docs/CLIENT.md`) and the same path on a local `solana-test-validator` run in CI (`scripts/e2e-validator.sh`). |

### Measurements so far (step 0.1, CI on a clean runner)

A `wide_fibonacci` proof under the Cairo prover's default parameters (70 queries, 26 proof-of-work bits, blowup factor 2) is 70,076 bytes.

| | Compute units | Transactions at 1.4M each |
|---|---|---|
| Keccak in software | 77,330,480 | 56 |
| Keccak through the `sol_keccak256` syscall | 10,986,106 | 8 |

Heap: a 192 KiB frame is enough; 160 KiB is not. With the syscall, the cost splits into FRI decommitment (5.1M), FRI answers (3.2M), decoding the proof (1.1M) and everything else (1.6M). These numbers are for the spike verifier, before the sound core's extra checks.

## Milestone 1: Cairo proofs

Scope: a proof of a Cairo program, made with the Keccak channel, verified on Solana. The route is decided (`docs/plan/m1/DECISIONS.md` D1): the Cairo proof is verified directly. The recursive root, which would keep on-chain cost fixed as programs grow, needs a larger machine than the spike had and is revisited after this milestone's gate.

What changes against milestone 0, from the spike (`docs/plan/m1/NOTES-1.0.md`): the proof is 0.6 to 1.13 MB against 147 KB, there are 4 trees with columns of many sizes against 2 trees of one size, 2,188 sampled values against 108, and the verifier has to evaluate the Cairo AIR (42 components, 422 constraints on the larger proof).

| Step | Work | Gate | Status |
|---|---|---|---|
| 1.0 Spike | Can a Cairo proof use the Keccak channel, how big is it, and which route. | Proofs made and verified by upstream's own verifier, shape recorded, route chosen. | Done. Keccak proofs of two programs verify with unmodified upstream. Direct route chosen. |
| 1.1 Cairo verification in the VM, measured (and 1.1b, see D5) | Compile upstream's Cairo verifier as SBPF v3 and measure every part of it in the VM. | Compute units and heap for each part, per component for the constraint evaluation, and a list of cuts that fit one transaction each. | In progress. |
| 1.2 Pinned verifier on the host | A verifier that returns an error for every bad input and accepts one pinned configuration and preprocessed root (D2), with a verdict that names the program and its output (D3). | Agrees with upstream on every altered proof; rejects every changed pin; a proof upstream accepts over a changed preprocessed column is rejected. | In progress. |
| 1.3 Upload of a megabyte | Raise the upload limit to what one transaction can check, and make the client fast enough for a public RPC. | A buffer at the limit created, sealed and closed at the real limits; a 1.13 MB upload on a local validator in CI. | Done: 2 MiB limit, CI run 47768330076, review M. Devnet upgraded 8 December (docs/devnet/README.md). |
| 1.4 Split Cairo verification | A step schedule from 1.1's measurements, then the steps, with a payload carried between transactions. | The split path gives the same verdict and error as 1.2's verifier on every altered proof. | Designed (D6, D7). 1.4a done: 42 pinned constraint programs and their interpreter, equal to upstream on real and random inputs under altered claims (review O and re-review, CI run 48238768769). 1.4b done privately with 1.2: the split on the host gives the same verdict and error code as 1.2's verifier on all 752 altered proofs (review P and re-review). 1.4c (the steps in the program, measured in the VM) building. |
| 1.5 In the program | The Cairo statement in the program and the result account of D3. | Every interleaving of steps reaches the host verdict, at the real limits, on a local validator in CI. | Result account done (1.5a: `aten-vstate` version 2 layout, reader, `docs/READING-A-VERDICT.md`, review N, CI run 48220828120). Program wiring waits on 1.4. |
| 1.6 Devnet | A Cairo program's proof uploaded and verified on devnet. | The cost in transactions, compute units and fees recorded with every signature. | Not started. |

Open questions this milestone has to answer, with where: whether any single component's constraint evaluation passes one transaction's compute limit (1.1); whether the program stays deployable in size (1.1); what a Cairo verification costs in total (1.4); how slow Keccak proving is on a program of real size, and why (D4, follow-up).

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
- **Supply chain.** Upstream pinned by commit. `cargo deny` in CI on the program's dependency tree (advisories, licences, sources); accepted advisories are listed with reasons in `deny.toml`. Reproducible builds checked with `solana-verify` (not yet).
- **Formal.** Lean Directory's `prove` (Charon and Aeneas into Lean 4) run on Aten's own Rust. `prove` checks functions against a spec, and no spec for this code exists yet, so the first targets are the two pure, dependency-free libraries (`aten-buffer` and `aten-vstate`) with specs written for them. The field arithmetic and the Fiat-Shamir channel are upstream code and come after.
- **Review.** A reviewer from a different model family reads every change to verifier code. An independent external audit comes before any deployment that holds value.

## Outreach

- After milestone 0: write up the measurements and share them with the S-two maintainers and the Starknet Foundation.
- After milestone 1: a public write-up.

## Not planned

No token. No bridge. No mainnet deployment before an external audit.

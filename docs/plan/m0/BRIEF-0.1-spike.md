# Brief 0.1: spike, the upstream S-two verifier inside the Solana VM

BRIEF FOR: main builder (Neon)
Read first: `AGENTS.md`, `ROADMAP.md`, `docs/plan/m0/FACTS.md`.

## Goal

Find out whether the upstream `stwo` verifier, pinned at the commit in FACTS.md, can verify one small proof inside the Solana VM, and measure what it costs.

## What to build

You own: the root `Cargo.toml`, `crates/**`, `programs/**`, `tools/gen-fixture/**`, `tests/**`, `docs/plan/m0/SPIKE-0.1.md`, `docs/plan/m0/NOTES-0.1.md`, `docs/UPSTREAM-PATCHES.md`. Do not touch `testkit/` or `fixtures/` (another builder owns them).

1. `tools/gen-fixture`: a small host program, in its own Cargo workspace with its own `rust-toolchain.toml` (`nightly-2026-01-15`), that proves the upstream `wide_fibonacci` example with `Keccak256MerkleChannel` and writes the proof as `bincode` to a file, plus a small JSON file with the configuration and the statement parameters. Copy the shape of `test_wide_fib_prove_with_blake`. Start with the smallest size that upstream tests use. It must also verify the proof natively before writing it.
2. `crates/aten-verifier`: a library with one function that takes proof bytes and returns a verdict for that fixed statement and configuration. It builds on stable for the host and for SBF, with `stwo` at `default-features = false`.
3. `programs/aten-spike`: a Solana program with one instruction that reads proof bytes from an account's data and runs the verifier. Proof bytes will not fit in one transaction, so the test harness writes the account directly.
4. A host test that loads the built program in LiteSVM or Mollusk (pick one, say why), runs the instruction with the compute limit set to the maximum, and prints compute units consumed. Request a larger heap if the default is too small and record the size needed.
5. If the full verification does not fit in one transaction, do not build the split yet. Measure instead: run the verifier natively with counters, and in the VM as far as it gets, and report the cost of each phase (channel and proof-of-work, Merkle decommitments per tree, FRI layers, out-of-domain check) so the split can be designed from numbers.
6. Only if 1 to 5 are done: add a second hasher in `crates/aten-verifier` that implements upstream's public `MerkleHasherLifted`, `MerkleChannel` and `Channel` traits by calling Solana's Keccak syscall on SBF (and `sha3` on the host), check that it gives byte-identical results to upstream's `Keccak256MerkleChannel` on the fixture, and measure the compute units saved.

## If the upstream crate does not build for SBF

Try, in this order, and stop at the first that works: turn off features; `[patch]` a dependency to a version or feature set that builds; a vendored copy of `crates/stwo` with the smallest patch that removes the blocker (list every changed line in `docs/UPSTREAM-PATCHES.md`). Do not rewrite verifier logic. If none works inside the time box, report exactly which crate and which error stopped it.

## Done when

- `docs/plan/m0/SPIKE-0.1.md` exists and states, from real command output: whether it builds for SBF and what had to change; program size in bytes; proof size in bytes; compute units for a full verification or the per-phase breakdown; heap needed; any stack errors; your recommendation between "use upstream as is", "use upstream with the patches listed" and "port".
- The native verifier and the in-VM verifier agree on the fixture (accept), and on one mutated copy of it (reject). Show the reject test bites: record in `NOTES-0.1.md` what happens when you make the verifier skip a check.
- Every command you ran to get a number is in `SPIKE-0.1.md`, so someone else can rerun it.
- Work is committed on your worktree branch.

## Do not

- Do not push, deploy, or create keys. No devnet in this step.
- Do not weaken the proof's security configuration to make it fit. If you test with small parameters, say which and why, and also measure with the Cairo prover's defaults from FACTS.md (70 queries, 26 proof-of-work bits, blowup factor 2).
- Do not add Anchor or a client SDK.

## Time box

Three hours. If you are stuck on one blocker for more than 40 minutes, write down what you tried, move to the next item you can measure, and say so in the report.

## Return

At most 20 lines: branch name, what built and what did not, the measurements, your recommendation, and anything in FACTS.md you found to be false.

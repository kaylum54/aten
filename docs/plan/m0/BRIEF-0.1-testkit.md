# Brief 0.1b: test kit, the oracle and the rejection corpus

BRIEF FOR: sub builder (Opus)
Read first: `AGENTS.md`, `ROADMAP.md` (the Assurance section), `docs/plan/m0/FACTS.md`.

## Goal

A host-only test kit that every later step is checked against: proofs that the upstream native verifier accepts, and a large set of altered proofs that it must reject.

## What to build

You own: `testkit/**`, `fixtures/**`, `docs/plan/m0/NOTES-0.1b.md`. Do not touch anything else (another builder owns the root `Cargo.toml`, `crates/`, `programs/`, `tools/` and `tests/`).

`testkit/` is its own Cargo workspace with its own `rust-toolchain.toml` (`nightly-2026-01-15`, needed by upstream's prover). It depends on `stwo` and `stwo-constraint-framework` at the pinned commit with the `prover` feature. If the `wide_fibonacci` component is not exported by a crate you can depend on, copy that example's source into `testkit/` with a comment naming the upstream path and commit.

1. **Generator.** A command that proves `wide_fibonacci` with `Keccak256MerkleChannel` at several sizes and under two configurations: a small one for fast tests, and the Cairo prover's defaults from FACTS.md (70 queries, 26 proof-of-work bits, blowup factor 2). It writes each proof as `bincode` 1.x of `StarkProof<H>` to `fixtures/<name>.proof`, with `fixtures/<name>.json` holding the configuration, the statement parameters, the proof's size in bytes and its SHA-256. Generation is deterministic where upstream allows it; say where it is not.
2. **Oracle.** A library function `verify_native(statement, config, proof_bytes) -> Result<(), String>` that runs upstream's `verify`. It is the reference for every differential test. It must never panic on any input: malformed bytes return an error.
3. **Mutation engine.** Given a valid proof, produce mutants, each with a label saying what was changed:
   - byte level: every single-bit flip in a sample of positions spread across the whole proof, truncation at many lengths, appended bytes, zeroed ranges;
   - structure level (decode, change, encode): a changed commitment root, a changed sampled value, a changed FRI layer value or last-layer coefficient, a changed or removed Merkle decommitment node, two queries' openings swapped, a changed proof-of-work nonce;
   - statement level: the right proof checked against a different statement size, or under a different configuration (fewer queries, fewer proof-of-work bits, another blowup factor).
4. **Tests.**
   - Every generated proof is accepted by the oracle.
   - Every mutant is rejected by the oracle, with no panic. A mutant the oracle accepts is a finding: do not hide or filter it. Keep a list in `NOTES-0.1b.md` with the label and your reading of why (for example, bytes that the decoder ignores). Each one has to be explained before the program may rely on that region.
   - Bite check: with one verifier check disabled in a local patched copy (for example the proof-of-work check, or one Merkle verification), the rejection test must fail. Record the failing output in `NOTES-0.1b.md`, then remove the patch.
5. **Fuzz target.** A `cargo-fuzz` target over `verify_native` with arbitrary bytes, seeded with the fixtures. Run it for ten minutes and record executions and any crash. A panic inside upstream on malformed input is a finding to record with the input saved under `fixtures/crashes/`, since the on-chain program will see hostile bytes.

## Done when

- `cargo test` in `testkit/` passes in WSL, and the output shows how many proofs and how many mutants were checked (counts printed by the tests, not typed by hand).
- `fixtures/` holds at least one small-configuration proof and one default-configuration proof with their JSON files. Keep the total under 2 MB; say so if the default-configuration proof alone is larger.
- `NOTES-0.1b.md` has the bite check, the accepted-mutant list (or "none"), and the fuzz run's numbers.
- Work is committed on your worktree branch.

## Do not

- Do not push, deploy or create keys.
- Do not edit upstream verifier logic, except the temporary local patch for the bite check, which must be gone before you commit.
- Do not change the wire format (`bincode` 1.x of `StarkProof<H>`); the other builder's program reads it.

## Time box

Three hours. Generator, oracle and the byte-level mutants come first. Structure-level mutants second. The fuzz target last.

## Return

At most 20 lines: branch name, counts from the test output, fixture names and sizes, findings (accepted mutants, panics), and anything in FACTS.md you found to be false.

# Brief 0.2: the sound core

BRIEF FOR: main builder (Neon)
Read first: `AGENTS.md`, `docs/plan/m0/DECISIONS.md` (all of it; D1, D2 and D5 are the specification), both Astra reviews in `docs/plan/m0/`, `docs/plan/m0/SPIKE-0.1.md`.

## Goal

Turn the spike verifier into the one implementation of Aten's verification rules: a function that returns a verdict only when the full upstream verification has run on a proof that is bound to its statement and configuration, and that rejects every malformed input with an ordinary error.

## Ownership

You own: the root `Cargo.toml`, `crates/aten-verifier/**`, `programs/**`, `tests/vm-tests/**`, `tools/gen-fixture/**`, `tests/fixtures/**`, `scripts/ci-program.sh`, `docs/plan/m0/NOTES-0.2.md`, `docs/UPSTREAM-PATCHES.md`. Do not touch `testkit/` or `fixtures/` (the sub builder is widening the rejection corpus there at the same time; an integration step after both merge points the test kit at your API and deletes the duplicate generator).

## What to build, in `crates/aten-verifier`

1. **Security configuration as constants.** `SECURITY_CAIRO_DEFAULT` (70 queries, 26 proof-of-work bits, log blowup 1) and a test-only small configuration that exists only under `#[cfg(test)]` or a `test-params` feature that the program crate never enables. Compile-time assertions: queries above zero; for any configuration the program can use, the security level computed from its parameters is at least 96 bits. No public function takes a configuration from the caller.
2. **Statement.** A `Statement` type for `wide_fibonacci` with its parameters, a 32-byte `id()` (Keccak-256 over a domain tag, the AIR name, the sequence length and the row count), the component, and the proof shape it implies. Write it so a second AIR can be added without touching the verifier function.
3. **`bind_transcript(channel, statement_id, config)`** exactly as D5 says: domain tag, then every field of the configuration (use upstream's `FriParams::mix_into` for the FRI part and mix the two lifting sizes yourself), then the statement identifier as eight `u32` words. Called on a fresh channel before the first commitment. Update `tools/gen-fixture` to call it on the prover side and regenerate `tests/fixtures`.
4. **`decode_checked(bytes, shape)`**: strict bincode (fixed-width integers, no trailing bytes); `config` equal to the constant; exactly the expected number of commitment roots; every vector length in the proof equal to what the statement and configuration fix (sampled values per tree, per column and per mask point; FRI inner layer count; last-layer polynomial length and its `log_size`; the empty preprocessed tree has empty queried values and an empty witness); lengths that depend on the sampled query positions are bounded by the query count before verification; every `M31` anywhere in the proof is below 2^31 - 1. Reject with a distinct error variant per rule. Put a hard upper bound on the proof's byte length for the statement.
5. **`verify(bytes, statement) -> Result<Verdict, VerifierError>`** where `Verdict { proof_hash, statement_id, config_id }` and `proof_hash` is Keccak-256 of the bytes. The only public way to get a `Verdict`; its fields are private with getters, and it has no public constructor. Both hashers (software and syscall) go through it. Delete the old `verify_wide_fibonacci*` functions and `StatementConfig`.
6. **No reachable upstream panic** after `decode_checked`. For each panic location in `docs/plan/m0/NOTES-0.1b.md` and `REVIEW-0.1-spike.astra.md` (`m31.rs:82`, `m31.rs:98`, `vcs_lifted/verifier.rs:119`, `poly/line.rs:146`, the `zip_eq` in `pcs/verifier.rs`), write the test that used to reach it and show it now returns an error.

## Tests (each must be shown to bite; record the break and the failing output in `NOTES-0.2.md`)

- One test per `decode_checked` rule and per row of D1, built by altering a valid fixture. Remove the rule, see the test fail, restore.
- Binding: a proof made without `bind_transcript`, with a different statement identifier, or under a configuration that differs in any one field, is rejected. A proof whose verifier and prover both use `pow_bits = 0` cannot be built through the public API at all (assert that at compile time or by the absence of the constructor).
- Every in-VM reject test runs with a budget the valid proof passes under and asserts the specific error code.
- Native and in-VM verdicts agree on the fixtures and on at least 200 mutants taken from a simple local mutator (byte flips and the shape changes above).
- Measure again and put the numbers in `NOTES-0.2.md`: compute units and heap for the bound, checked verification of both fixtures with the syscall hasher, and the cost `decode_checked` adds.

## Program

`programs/aten-spike` becomes `programs/aten` with one instruction that calls `verify` with the syscall hasher on the account's bytes and logs the verdict's three identifiers. Keep `programs/aten-profile` as it is (no verdict), updated to the new API. No upload or split logic yet.

## Done when

- `scripts/ci-program.sh` passes on a clean runner (the advisor runs CI on your branch).
- `NOTES-0.2.md` has the bite record for every rule and the new measurements.
- No public item in `aten-verifier` lets a caller choose a configuration, skip binding or construct a `Verdict`.

## Do not

- Do not edit upstream verifier logic or change the pin. If a rule cannot be enforced without that, stop and report it.
- Do not push, deploy or create keys. WSL is yours alone; keep the lock, `-j 1` and the `prlimit` cap. Commit before heavy commands.

## Time box

Four hours. Order: configuration and statement, binding and regenerated fixtures, `decode_checked`, `verify` and the program, then the panic tests and measurements.

## Return

At most 20 lines: branch, commit, rules implemented, test output summary, the new measurements, and anything in DECISIONS.md you could not implement as written.

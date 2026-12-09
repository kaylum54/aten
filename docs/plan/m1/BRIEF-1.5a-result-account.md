# Brief 1.5a: the account a Cairo verdict is read from

BRIEF FOR: main builder (Neon)
Read first: `AGENTS.md`, `docs/plan/m1/DECISIONS.md` D3, `crates/aten-vstate/src/lib.rs` and its tests, `docs/plan/m0/REVIEW-0.4b-state.astra.md` (if present; the review of this crate in milestone 0), `docs/CLIENT.md` (how a verdict is read today).

## Goal

An accepted Cairo proof must leave an account that any other Solana program can read to act on it, without a cross-program call: "this program, with this output, was proven under this configuration". Today the state account records a proof hash, a statement id and a config id. A Cairo verdict also needs the program hash and the output hash on their own (D3), and a consumer needs one function that reads all of it or refuses.

This step is the account and the reading side only. Which instruction writes it, and when, comes with the split (1.4, 1.5); write the setter so the handler can call it then.

## Ownership and base

Branch `t3/m1-vstate` from `origin/main` (not from `t3/m1-core`). You own `crates/aten-vstate/**`, a new `docs/READING-A-VERDICT.md` and `docs/plan/m1/NOTES-1.5a.md`. Do not touch `programs/**`, `crates/aten-verifier/**` or `vendor/**`. With your change, `aten.so` must build to the same bytes as `main` (SHA-256 `34ade8a9b222829939692de1d5e0454dcce2683e765f166c041b3a6888c6fd65`): the program does not use the new code yet.

## Work

1. **Layout.** Version 1 (the wide Fibonacci test statement, 174-byte header) stays byte for byte as it is, with every existing test passing unchanged. Add version 2 for Cairo: version 1's fields, then `program_hash` and `output_hash`, 32 bytes each. Every offset is a `pub const`, as today. The version byte decides the layout; a reader never guesses it from the length.
2. **Writing.** A function the handler will call when verification ends, which records both hashes and the verdict in one step, only on an account that is in the right state for it, and never twice. Same discipline as `begin` and `step`: every precondition an error, never a panic.
3. **Reading.** `read_accepted_cairo(account_owner, account_data, aten_program_id) -> Result<CairoRecord, StateError>`, where `CairoRecord` exposes proof hash, config id, statement id, program hash and output hash. It refuses, each with its own error: an owner that is not the Aten program, a wrong tag, a version other than 2, a status other than accepted, a length that is not exactly the version's length. It does not depend on anything Solana-specific beyond 32-byte keys, so a consumer program can copy it or depend on the crate.
4. **The consumer's guide.** `docs/READING-A-VERDICT.md`: how a program checks a Cairo verdict, in order (owner, tag, version, status, then compare `statement_id`, or `program_hash` and `output_hash`, against what it expects), with a short Rust example using the function above. Say plainly that skipping the owner check lets anyone forge a record, that a consumer must fix the expected `config_id` (or the Aten program id it trusts) rather than accept whatever is recorded, and that a verdict says what was proven, not who submitted it.
5. **Tests.** Each refusal in step 3 has a test, and each is shown to bite. A property test: for any bytes, `read_accepted_cairo` either returns a record whose fields are the bytes at the documented offsets or returns an error, and never panics. A test that a version 1 account is refused by the Cairo reader and still read by the existing one.

## Rules

This crate is reviewed milestone 0 code that holds funds' worth of trust: change the least, list every existing rule with the test guarding it before and after, and keep the existing mutation coverage (`scripts/bite-*` that touch this crate) killing every mutant. Mark anything not confirmed by a run UNVERIFIED.

## Return

At most 15 lines: branch and commit, the version 2 layout with offsets, the test command and output, the bite record, and the `aten.so` hash.

## Rules for step 1.5's caller

`write_accepted_cairo` takes `&Verdict` (so `proof_hash`, `statement_id` and `config_id` come from an accepted state rather than raw instruction arguments) plus `buffer`, `program_hash` and `output_hash`. `Verdict` alone does not authenticate its source bytes, prove Cairo verification, or bind the separately supplied `buffer`, `program_hash` and `output_hash`. When wiring step 1.5 into the program, the caller must:

- Authenticate the source state account and the sealed proof buffer (program ownership, layout, and sealed status).
- Require final Cairo verification success before writing the version 2 result account.
- Match the buffer address and its sealed proof hash against the verified state.
- Derive `statement_id`, `config_id`, `program_hash` and `output_hash` from that same verified claim.
- Authenticate the result creator and propagate errors so any failure reverts the transaction.

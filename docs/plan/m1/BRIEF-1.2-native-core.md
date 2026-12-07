# Brief 1.2: the pinned Cairo verifier on the host, and its test kit

BRIEF FOR: main builder (Neon)
Read first: `AGENTS.md` (the build line changed: SBPF v3), `docs/plan/m1/DECISIONS.md` D2 and D3, `docs/plan/m1/NOTES-1.0.md` (steps 3 and 4), `docs/plan/m0/BRIEF-0.2-sound-core.md` and `NOTES-0.2.md` (the same job for milestone 0), and upstream's `crates/cairo-air/src/verifier.rs` at the pinned commit.

## Goal

A function in `aten-verifier` that takes the bytes of a Cairo proof and returns a verdict or an error, never a panic, and that accepts only what decision D2 allows. It runs on the host. It is the reference the on-chain split path will be compared against, so its tests are the main product of this step.

## Ownership and base

Branch `t3/m1-core` from `origin/main`. You own `crates/aten-verifier/src/cairo/**` (new), `crates/aten-verifier/Cargo.toml` and `src/lib.rs` for a `cairo` feature that is off by default, `tools/gen-cairo-fixture/**` (new, from `spikes/m1-keccak`), `tests/fixtures/cairo/**`, new files under `testkit/` and `docs/plan/m1/NOTES-1.2.md`. With the feature off, `aten.so` must build to the same bytes as today (SHA-256 `ef85b353fd4c33af06c6f9b4c049b72cb49093737566e7a2a78281a3399957f5`); CI prints the hash. Do not touch `programs/**`, `crates/aten-verifier/src/split.rs`, `vendor/stwo/**` or the milestone 0 tests. Changes you need in `ci.yml` go in your branch as a separate commit and are named in your report.

Upstream's Cairo crates come by git at the pinned commit `303c0167b2cfaab57d1e4eb9e22bb76b605a6e28`. They must resolve to the same `stwo` the rest of Aten uses (`vendor/stwo`). If that needs a patch to any upstream file, stop and report it before writing it.

## Work

1. **Fixtures.** `tools/gen-cairo-fixture` produces the Keccak proofs of `cairo0_array_sum` and `cairo1_tiny_bootloader` in bincode, on CI only (proving peaks at 2.8 GB, above the WSL cap). Commit the two proofs under `tests/fixtures/cairo/` with a README naming the run, the command and each file's SHA-256. Run the generator twice and record whether the bytes are identical.
2. **The trusted-field list.** A table in the notes of every value upstream's `verify_cairo_ex` and `verify_ex` take from the proof without checking it against anything outside the proof: the field, the line that reads it, and Aten's rule for it (a pinned constant, bound into the statement id, or checked against something named). Known entries: `commitments[0]`, `preprocessed_trace_variant`, every field of `PcsConfig`, the lifting sizes, `channel_salt`. This table is reviewed before step 1.4 starts; be exhaustive.
3. **`cairo::verify(proof_bytes) -> Result<CairoVerdict, VerifierError>`.**
   - Decode with the same discipline as milestone 0's `decode_checked`: lengths checked before allocation, an allocation budget, trailing bytes rejected.
   - Apply the pins of D2 before any other work. The preprocessed root is a constant; add a test that recomputes it from upstream's code.
   - Every `assert!`, `panic!`, `unwrap` and index that input can reach in `verify_claim`, `verify_builtins`, `verify_program`, `check_builtin`, `claim.log_sizes()`, `logup_sum`, `CairoComponents::new` and `verify_ex` is either checked first by Aten with an error return, or shown unreachable in the notes with the reason. Do not wrap the call in `catch_unwind`. Do not remove or loosen any upstream check: Aten's checks come in front of upstream's, and upstream's still run.
   - Then call upstream's `verify_cairo_ex` unchanged, with Aten's Keccak channel.
4. **The verdict (D3).** `CairoVerdict` carries the proof hash, a config id, a statement id, the program's hash and the output's hash. Propose the exact preimage of each in the notes, with a domain tag, and say for every field of the public data whether it is inside the statement id. Do not treat the encoding as final; it is reviewed first.
5. **Tests.**
   - Differential: on both fixtures and on every mutant below, `cairo::verify` accepts exactly when upstream's raw `verify_cairo` accepts and the pins hold. Upstream is run under `catch_unwind` in the test only, and a panic counts as a rejection.
   - Mutants: for each region of the proof (claim, interaction claim, each commitment, sampled values, each decommitment, queried values, FRI layers, the last layer polynomial, each proof-of-work nonce, the configuration), bit flips at positions drawn with a fixed seed, plus truncation and appended bytes. The proofs are about 1 MB: stream, one mutant at a time, under the memory cap. State how many mutants per region and why that number.
   - Claim: each field of the public data changed alone is rejected.
   - Pins: the variant changed, each configuration field changed, each lifting size changed, `commitments[0]` changed. Each is rejected with its own error code.
   - **A proof upstream accepts and Aten must reject.** `NOTES-1.0.md` says, from reading only, that upstream would accept a proof made over preprocessed columns of the prover's choosing. Try to build one in `tools/gen-cairo-fixture`: change one preprocessed value that no constraint uses in this run, prove, and check that upstream's `verify_cairo` accepts while `cairo::verify` rejects on the root. If upstream rejects it, record exactly where. Give this one working session; if it is not done by then, report what stands in the way.
   - Each new check is shown to bite, as `AGENTS.md` requires.

## Done when

- CI passes with the feature on (host tests) and prints the unchanged `aten.so` hash with it off.
- `NOTES-1.2.md` holds the trusted-field list, the proposed preimages, the panic inventory, the mutant counts and rejection table, and the bite record.

## Return

At most 20 lines: branch and commit, the test commands with their output summary, the trusted-field list's length and anything in it without a rule yet, the result of the accept-and-reject fixture, and anything in this brief that turned out false.

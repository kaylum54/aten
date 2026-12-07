# Brief 0.4c: the split verifier as a library

BRIEF FOR: main builder (Neon)
Read first: `AGENTS.md`, `docs/plan/m0/DECISIONS.md` D6 and D9, `docs/plan/m0/REVIEW-0.4a.astra.md` (section 4 lists what each split must carry), `docs/plan/m0/NOTES-0.4a.md`, `docs/plan/m0/DESIGN-0.4-split.md` sections 3 to 5, `crates/aten-vstate/src/lib.rs`.

## Goal

The whole of split verification as pure functions over byte slices, tested on the host against the single upstream call, and each real step measured as one transaction in the VM. No account code and no change to `programs/aten`: the sub builder is wiring proof upload there now. Wiring the steps into the program is the next brief.

## Ownership

You own: `crates/aten-verifier/**`, `programs/aten-profile/**`, `tools/gen-fixture/**`, new files under `tests/fixtures/`, `docs/plan/m0/NOTES-0.4c.md`, and one new test file `testkit/tests/split_gate.rs` with the smallest change to the test kit's library and manifest it needs. In `tests/vm-tests/tests/aten_vm.rs` you own the profiling tests only. Do not touch `programs/aten/**`, `tests/vm-tests/tests/upload_vm.rs`, `crates/aten-buffer/**`, `crates/aten-vstate/**`, `vendor/**` or `patches/**`. If a function you need is still private upstream, stop and report it; the patch does not grow without a decision. Start with `git merge main`.

## The library

A module `split` in `crates/aten-verifier`, built for host and SBF from the same source, generic over the hasher exactly as `verify` and `verify_syscall` are.

- `plan(statement) -> Plan`: the step count and, for each index, which work it does. A pure function of the statement and the pinned configuration. `Plan::n_steps()` is what the program will store in the state header. `Plan::payload_len()` is the size of the working area the steps need.
- `step(plan, index, proof_bytes, payload: &mut [u8]) -> Result<Option<Verdict>, VerifierError>`: runs step `index`. Only the last step returns `Some(Verdict)`, built from the same three ids `verify` returns. No other path constructs a `Verdict`.
- The payload is a fixed layout for a given plan: the offset table from the zero-allocation walk, the values the transcript phase must hand on (the digest that replays the FRI commit, the random coefficient, the out-of-domain point, the query positions), the 108 stored line coefficients, the answers cursor, and the current layer's query positions and evaluations. Write the layout as a table in the notes with every field's offset and length. Every read of the payload is length checked; a payload of the wrong length is an error, never a panic.
- Step 0 runs `validate_proof_bytes_zero_alloc` with the same shape `verify` uses. There is one implementation of each decode rule. Later steps read only the regions they need through the offset table; nothing decodes the whole proof.
- A step is a deterministic function of the proof bytes and the payload. It reads no clock and no remaining-compute counter. On an error the caller discards the payload; say so in the doc comment.
- The sample points come from a new method on the sealed `Statement` trait.
- The last step checks that the carried query positions and evaluations have exactly the lengths upstream's `decommit` would hold, before upstream's final comparison (which zips without a length test, `fri.rs:328`).

Commit the types and doc comments first and report that hash, then keep going; the advisor and the reviewer read the interface while you build.

## Host tests, each shown to bite

1. **Whole path.** For `wide_fib_small` (test parameters), `wide_fib_cairo_log5`, `wide_fib_cairo_defaults` and `wide_fib_cairo_log14`: running every step in order succeeds and the verdict equals `verify`'s where `verify` accepts. For log 14, where `verify` returns the budget error, it equals raw upstream bound with `bind_transcript`.
2. **Sample points** (D9 condition 1). For every `log_n_rows` from 4 to 14 and 1,000 random out-of-domain points, the statement's sample points equal upstream's `mask_points`. Bite: change one offset.
3. **Answers** (condition 2). The batch loop returns exactly the vector `fri_answers` returns on every fixture and on 1,000 random sets of query positions, for batch sizes 1, 18 and 70. Bite: skip a row, swap two rows, use a stale cursor.
4. **Layer halves** (condition 3). For every layer of every fixture, the verify step then the fold step leave the same query positions and evaluations as upstream's `verify_and_fold` (or the first layer's `verify`), and reject the same altered witness. Bite: fold without the verify half having run must be impossible to reach `Some(Verdict)` through `step`; show how the plan guarantees it and test it by altering a layer's witness so only the verify half can notice.
5. **Length check.** A payload whose carried lengths are one short or one long is rejected by the last step with its own error. Bite: remove the check and show a test fails.
6. **Determinism.** Running a step twice from the same payload gives byte-identical payloads.
7. **The corpus through the split path** (condition 4), in `testkit/tests/split_gate.rs`: every mutant of the D8 corpus (named, corpus, coverage, all single-bit flips of both fixtures) gets the same accept or reject outcome from the split path as from `verify`, with zero accepts and zero panics. Count the mutants whose error code differs and list the pairs of codes with their counts in the notes. Stream as the existing gate does. The advisor runs it in CI; run a sample locally under the usual lock, `-j 1` and `prlimit`.

## Measurements

In `programs/aten-profile`, call the real `split::step` for each index, one step per transaction, and record compute units and heap peak in a 256 KiB frame for:

- `wide_fib_cairo_defaults` and the valid `wide_fib_cairo_log14`;
- the malformed log 14 proof with the largest witnesses;
- for every Merkle step and every fold step, query positions injected to maximise its work (70 distinct positions with the fewest shared paths; 70 distinct fold subsets). The profiling program returns no verdict, so it may take positions as input. `programs/aten` never does.

Every run asserts its outcome and fails on a missing heap line. D9's rule applies: target 1,000,000 per step; any step above 1,200,000 on any input is split again in the plan, and you report it. Print the sha256 of `aten_profile.so` next to the table so the numbers name their build.

## The false-statement fixture

The unmodified prover refuses a false trace. Make the fixture in `tools/gen-fixture` with a prover whose self-check at `prover/mod.rs:123-132` is absent: either a copy of `prove`'s body in the tool, if everything it calls is public, or the vendored crate patched in a temporary directory at build time by the tool's own script. `vendor/stwo` stays byte-identical and the verifier's build never sees the change. One broken constraint in one row, Cairo-default parameters at `log_n_rows = 5`, transcript binding and real grinding. Record which check rejects it in `verify`, in raw upstream, in the split path (which step) and in the VM. If it is accepted anywhere, stop everything and report.

## Do not

- No instruction handlers, no account code, no change to `programs/aten`.
- Do not change upstream logic or weaken any check. Do not push or deploy. WSL rules as before.

## Time box

Six hours. Order: interface commit; steps with tests 1 to 6; measurements; the corpus gate; the fixture. Report at each of those points if you stop early.

## Return

At most 20 lines: branch, commits, the plan's step count at 10 and 14, the payload size, the test totals, the measurement table in brief with the build's hash, the largest step on each input, the count of differing error codes in the corpus gate, what rejects the false-statement fixture, and anything in D9 you found to be wrong.

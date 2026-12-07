# Milestone 0 decisions

These override the briefs where they differ. Builders read this file first.

## D1. The caller binds what upstream leaves to the caller (6 December 2026)

The test kit's first mutation run found proofs that upstream's `verify` accepts after being altered. Reading the pinned source confirms why: upstream's `verify` is a building block, and several bindings are the caller's job.

| Finding | Source at the pinned commit | What Aten's verifier must do |
|---|---|---|
| The proof's own `config` field is never read. | `verify` reads only the configuration held by `CommitmentSchemeVerifier`; nothing compares it with `proof.config`. | Take the configuration from program constants only. Reject a proof whose `config` field differs from them, so one proof has one meaning. |
| A verifier built with `pow_bits = 0` accepts any proof. A verifier built with one more query than the prover used was accepted once (the extra query fell on a position already opened). Fewer queries were rejected, but only by an `assert_eq!` panic. | `FriParams::mix_into` exists (`core/fri.rs:75`) but `verify` does not call it. | Mix the full configuration into the channel before anything else, the way the caller is expected to. The prover side of every fixture must do the same. |
| An extra commitment root inserted before the last one is accepted. | `core/verifier.rs:75` reads `proof.commitments.last()`; the caller commits the earlier roots. | Require the exact number of commitment roots for the statement, and the exact shape of every other vector in the proof, before verifying. |
| Plain `bincode::deserialize` accepts trailing bytes. | bincode 1.x default behaviour. | Decode strictly: reject trailing bytes and any non-canonical encoding. |
| Upstream panics on some malformed inputs: `core/fields/m31.rs:82` and `:98` overflow when a field value in the proof is out of range (plain `+`, so a release build without overflow checks wraps and carries on), and an `assert_eq!` at `core/vcs_lifted/verifier.rs:119` fires in every build when the query count or blowup does not match the proof. | As listed. | A panic aborts the transaction, which rejects the proof, so it is safe on chain. It still must not be reachable in a way that wedges a multi-transaction verification: a failed step leaves the state rejected or unchanged, never half-advanced. Validate shapes up front, reject any field element that is not below the modulus at decode time, and build with `overflow-checks = true` in release. |
| With `n_queries = 0`, `draw_queries` loops forever while allocating. | `core/queries.rs:11`: the loop returns only when the count equals `n_queries`, after the first push. | The configuration is a program constant. Assert at compile time that `n_queries` is above 0 and that the configuration meets the pinned security level. |

Rows corrected on 6 December after the sub builder checked them against its run.

The test kit fixtures made before this decision do not mix the configuration into the channel. They are regenerated once D2 fixes the mixing rule and the statement identifier.

Each row gets a test in the rejection corpus that fails if the check is removed.

## D2. Statement binding

A verdict records: the hash of the proof bytes, an identifier of the statement (which AIR, which sizes, which public inputs) and an identifier of the configuration. The statement and configuration identifiers are also mixed into the channel. A verdict for one statement can never be read as a verdict for another.

## D3. Memory

WSL has 4 GB. Tests run under `prlimit --as=1800000000`. Corpus tests stream. See `AGENTS.md`.

## D4. Gate 0.1 result and the order of work (6 December 2026)

Gate 0.1 is met. Upstream `stwo` at the pinned commit builds for SBF with no patches to `stwo` itself. CI run 47669533971 on a clean runner measured, for a `wide_fibonacci` proof under the Cairo prover's default parameters (70,076 bytes): 77,330,480 compute units with software Keccak, 10,986,106 with the `sol_keccak256` syscall, and a 192 KiB heap frame. Route: use upstream with the patches listed in `docs/UPSTREAM-PATCHES.md`.

The order of work changes. The sound core comes before upload and split verification, because both reviews showed the spike verifier does not yet apply D1 and D2:

- **0.2 Sound core.** One implementation in `crates/aten-verifier`, used by the program, the tests and the test kit.
- **0.3 Proof upload.** Unchanged.
- **0.4 Split verification.** Cuts through `fri_answers` (3.2M units) and `fri_decommit` (5.1M units), and replaces the bincode decode (1.1M units, most of the heap) with a format that needs no full decode.
- **0.5 Devnet.**

## D5. Shape of the sound core

- `bind_transcript(channel, statement_id, config)`: mixes a domain tag, every field of the configuration and the 32-byte statement identifier into a fresh channel, in that order, before any commitment. Prover and verifier both call it. A proof made without it never verifies.
- `decode_checked(bytes, shape)`: strict decode (no trailing bytes), every field element below the modulus, `config` equal to the program's constant, and every vector length equal to the value the statement and configuration fix. Where a length depends on the sampled query positions, it is bounded before verification and exact after sampling.
- Security configuration: program constants with compile-time assertions (queries above zero, the pinned security level met). No caller-supplied configuration in the public API.
- `verify(bytes, statement)` returns a verdict value holding the proof hash, the statement identifier and the configuration identifier. There is no other way to get a verdict.
- No upstream panic is reachable on input that passed `decode_checked`. The corpus and both fuzz targets assert this.
- Every byte of an accepted proof is covered by a check: flipping any single bit of a small fixture must be rejected (tested exhaustively on the small fixtures).

## D6. Split verification: route, format and conditions (6 December 2026)

`DESIGN-0.4-split.md` is accepted as the plan for step 0.4, with the changes below. `REVIEW-0.4-design.astra.md` found no path to a false acceptance and confirmed from source the four facts the design rests on (no channel use after query sampling, the out-of-domain check can move, answer rows are independent, one stored digest replays the FRI commit).

- **Proof format.** Keep the bincode bytes. The first step walks them once without allocating, applies every `decode_checked` rule and stores an offset table in the state account. The one-transaction `verify` and the split path use the same walk; there is one implementation of each rule.
- **Cut points.** Aten's step loop calls upstream's own per-layer FRI code. That code is private upstream, so this is a patch to upstream and is recorded here as the hard rule requires: a copy of the pinned `stwo` crate in the repo whose only difference from upstream is visibility. The check is stricter than the design proposed. `patches/stwo-visibility.patch` is the single approved patch. CI clones upstream at the pinned commit, applies the patch and requires the result to equal the copy byte for byte. CI also requires every changed line in the patch to equal its original with `pub ` added in front of the item, or `pub(crate) ` replaced by `pub `, and nothing else. A change inside an attribute, a literal or a body fails the check.
- **Measure first.** No step code is written until one profiling run records compute units per FRI layer and per answers batch, and the heap peak, for the full-strength fixture and for a malformed proof at the largest witness sizes the first step allows (the review computed 188,160 bytes for one cloned first-layer witness at `log_n_rows = 20`). If a bound makes a step too large, lower the bound or the largest supported statement; do not raise a limit to fit.
- **One heap frame size** for every step, set from that measurement.
- **Rejection is not recorded.** A state reaches Accepted only through the final step. A step whose check fails returns the error and changes nothing.
- **Steps are permissionless.** Anyone may submit the next step; only the creator may close. A client reads the step counter before each submission and treats a counter mismatch as progress made by someone else, with a bounded number of retries.
- **What is claimed.** Accepted implies the native verifier accepts the sealed bytes. The converse holds only if every step is submitted and the buffer stays open. Per-layer calls must carry query positions and evaluations with exactly the lengths upstream's `decommit` would hold, because its last check zips without a length test.

## D7. Limits of the one-transaction path (6 December 2026)

`verify` decodes the whole proof and runs upstream in one call. That path keeps two limits, and they are the same natively and on chain so the two always give the same verdict.

- **Allocation budget.** The zero-allocation walk rejects, with an ordinary error, any proof whose decoded size is above `MAX_DECODE_ALLOC_BYTES` (147,456). The constant was measured in the VM on four worst-case families of the full-strength fixture: peak heap was decoded size plus 106,072 bytes inside a 256 KiB frame. That overhead is a measurement on one statement, not a proved bound. If another admitted shape makes upstream allocate more, the transaction fails on heap exhaustion and no verdict exists. D5's "ordinary error" therefore holds for everything the walk checks; heap exhaustion past it fails closed.
- **Statement size.** With 70 queries the largest valid proof under the budget is `log_n_rows = 14`. The statement's advertised maximum is to be lowered to match (follow-up for the main builder). A valid proof above the budget gets the budget error, natively as well.

Both limits belong to this path only. The split path of D6 does no full decode and sets its heap frame from its own measurement.

Correction, 7 December 2026: `log_n_rows = 14` does not always fit. Decoded size depends on which positions the queries land on. One valid full-strength proof at 14 decoded to 144,024 bytes and passed; the fixture `wide_fib_cairo_log14` decodes to 147,800 bytes, 344 over the budget, and gets the budget error on this path. So the one-transaction path is reliable up to 13 as far as measured, and at 14 only for some proofs. The statement maximum stays 14 because the split path verifies those proofs.

## D8. Gate 0.2 result (6 December 2026)

Gate 0.2 is met. CI run 47685630687 on a clean runner ran the rejection corpus against `aten_verifier::verify`: 12 named wrong proofs, 10,525 corpus mutants, 2,585 coverage mutants, and every single-bit flip of `wide_fib_small` (46,560) and `wide_fib_cairo_log5` (190,304). The sound core accepted none and panicked on none; 50 of them change the configuration together with the proof and have no sound-core verifier to ask, because the configuration is a constant. Two fuzz targets ran 36,518 and 125,160 inputs from the three valid proofs with no wrong acceptance. The bite check failed as required in all three broken configurations (upstream without proof of work, upstream without the Merkle check, and raw upstream standing in for the sound core).

Known blind spot, being closed in step 0.4a: the corpus cannot tell whether the out-of-domain check works, because a changed sampled value always fails the replayed proof of work first. A proof made by the real prover from a false trace is the test for that.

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

## D9. The split schedule after measurement (7 December 2026)

D6 allowed no step code before one profiling run. The run is `NOTES-0.4a.md`; the figures below are from CI run 47689253115 on a clean runner at `d97f366`. Solana's limit is 1,400,000 compute units per transaction.

**The schedule in the design does not fit.** At `log_n_rows = 14`: the trace Merkle tree alone costs 882,451 (894,760 on a malformed proof with the largest witnesses), so the three trees cannot share a step. One call of `fri_answers` costs 1,286,989 for a single row, because every call repeats a fixed setup of about 1.2M (627,060 of it in `mask_points`). The first FRI layer costs 1,360,183 and the first inner layer 1,276,828.

Decisions:

- **Merkle.** The trace tree is its own step. The preprocessed and composition trees share one.
- **Answers.** The setup runs once in its own step and stores its 108 line-coefficient triples (5,184 bytes) in the state account. Later steps compute the rows in batches by calling upstream's public `accumulate_row_quotients`. The other option, calling `fri_answers` on 8 rows at a time, was estimated at 950,000 per step over 9 steps and is rejected for its thin margin.
- **FRI layers.** Each layer too heavy for one step becomes two: one runs upstream's Merkle check for the layer, the next folds. Both call the functions the visibility patch made public. The fold step rebuilds its inputs from the sealed bytes, so nothing extra is stored between the two.
- **Heap.** Every step requests 256 KiB, the maximum, which is also what the one-transaction path uses. The largest peak measured is 190,272 bytes, on the malformed proof. Running out of heap fails the transaction and changes nothing.
- **Budget rule.** The step costs in `NOTES-0.4a.md` are partly sums of measured parts, and the malformed input keeps the fixture's query positions, which are not the costliest possible (review G, finding 3). So no schedule is final until every step in it has been run as one transaction in the VM on three inputs: a valid proof at 14, the malformed proof with the largest witnesses, and query positions chosen to maximise the step's work (injected in the profiling program, which returns no verdict). The target is 1,000,000 per step. A step above 1,200,000 on any of the three is split again, or the largest statement is lowered. A step that runs out of compute changes nothing, so it cannot cause a false acceptance; it would leave an honest proof stuck, which is why the margin is required.
- **Step count.** About 28 steps at 14 and 19 at 10. The count is a function of the statement and the configuration and is stored in the state header (`crates/aten-vstate`).

**What this changes about the claim.** D6 assumed Aten's own code would only sequence upstream's per-layer calls. Three pieces of Aten code now stand where one upstream call stood: the batch loop over answer rows, the construction of the sample points without `mask_points`, and the two halves of a FRI layer. Conditions, each a test that must be shown to bite:

1. The sample points come from the sealed `Statement` and equal upstream's `mask_points` for every admitted statement size and for random out-of-domain points.
2. The batch loop returns exactly the vector `fri_answers` returns, on every fixture and on random query positions.
3. For every layer, the two halves leave the same query positions and evaluations as upstream's single `verify_and_fold`, and the last step checks their lengths before upstream's final comparison, which zips without a length test.
4. The rejection corpus of D8 runs through the split path with the same accept or reject outcome as `verify` on every mutant. Where the error code differs because the checks run in another order, the difference is listed.

**Open.** The numbers in `NOTES-0.4a.md` (taken in WSL) differ from the CI numbers for the same commit by up to 7 percent in both directions. The cause is being found; until then only CI numbers are quoted. The out-of-domain blind spot of D8 stays open: the unmodified prover refuses a false trace (`prover/mod.rs:123-132`), so the fixture needs a prover with that self-check removed, kept in the fixture tool and never in the verifier's build.

## D10. Proof upload: limits and accepted risks (7 December 2026)

From the measurements of step 0.3b (CI run 47721570788) and `REVIEW-0.3b-upload.astra.md`.

- **Largest upload.** `MAX_PROOF_LEN` is 196,608 bytes (192 KiB), down from 1 MiB. InitBuffer checks that the new account is all zero, at about 5 compute units per byte, so it cannot run above 279,527 bytes in one transaction; a limit nobody can reach is a false claim. The largest valid proof today is 147,516 bytes. Cairo proofs may need more. The route to a larger limit is a scan over machine words instead of bytes, to be done when those sizes are known.
- **Chunk size.** One Write carries at most 1,023 bytes in a 1,232-byte transaction and costs 1,745 compute units.
- **A fresh address for every upload.** A signed Write or CloseBuffer that was never sent stays valid until its blockhash expires. If its buffer is closed and a new buffer is created at the same address by the same authority, the old transaction applies to the new upload. Only someone holding the authority's own signed transaction can do this, and Seal fixes the bytes' hash before anything is verified, so it cannot cause a false acceptance. Accepted: clients create each buffer at a new address, and the client documentation will say so. A per-upload nonce in the header would close it and is not worth its cost now.
- **Verdict logs name their instruction.** VerifyRaw and VerifySealed logged the same verdict line, so a client reading logs could take a raw verification for a sealed one. The two lines are made distinct. Logs are a convenience; the durable record of an accepted proof will be the verification state account of step 0.4.
- **VerifySealed is not usable on a cluster yet.** It costs 4,874,699 compute units on the `log_n_rows = 5` proof against a limit of 1,400,000. It runs in the test VM only, until split verification is wired in. Whether the two one-transaction instructions stay in the deployed program is decided at that wiring.

## D11. What the split library promises on its own, and what the program adds (7 December 2026)

From `REVIEW-0.4c-split.astra.md` (review I), the fix round at `753a74b`, `REVIEW-0.4c-fix.astra.md` (review K, partial) and `REVIEW-0.4d-wiring.astra.md` (review J).

- **The library enforces its own step order.** The payload carries a step counter. Step 0 requires an all-zero payload, every step requires its index to equal the counter and advances it only on success. From an all-zero payload, any sequence of calls that returns a verdict ran every step once, in order. Both call sequences of review I are refused with `StepOutOfOrder` (code 21), and the tests for them fail when the check is removed.
- **The library does not authenticate its inputs, and cannot.** Review K's point stands: a caller that lets someone else edit the payload, or that passes different proof bytes to different steps, can be led to a verdict for bytes that were never fully checked. A counter stored in the payload does not change that, because whoever can write the payload can write the counter. The contract of `split::step` is therefore: the same proof bytes for every step, and a payload that is all zero at step 0 and afterwards holds exactly what the previous successful step left. On any error the payload is discarded.
- **The program meets that contract, and this is where soundness rests.** The payload is the body of a state account that only this program writes, begun all zero. The proof is a sealed buffer, which no instruction can change, and its address and sealed hash are in the state's binding, checked on every step. A failed step's transaction is rolled back. On the last step the verdict's proof hash, computed over the bytes read in that transaction, must equal the sealed hash. `aten_vstate::step` checks the index before any work, independently of the library's counter. Review J found no route to a false acceptance through the program.
- **Not done: hashing the proof on every step inside the library.** It would bind the payload to the proof for callers that keep the payload safe but not the proof, at about 74,000 compute units a step on the largest proof. The program does not need it. Anyone using the library outside this program must meet the contract above themselves; the module documentation says so.
- **Corrupt payloads fail closed.** The two panics of review I now return `SplitStateCorrupt`. Review K was tracing one more panic route, through payload-held proof offsets, when its runner stopped; it is unconfirmed. A panic aborts the transaction and changes nothing, and the program never hands the library a payload it did not write, so this is a robustness item for the library and not a soundness one. It stays on the follow-up list.
- **The final FRI comparison is now tested.** The fixture `wide_fib_cairo_log5_bad_last_layer` passes every step before the last and is rejected only by the last-layer check, in raw upstream, `verify`, the split path and the VM. Deleting that one call fails three tests.
- **The one-transaction instructions stay for now.** VerifyRaw and VerifySealed run the same full verification, write no state and log lines that name them. Neither fits a real cluster's compute limit on any proof we have. They stay through milestone 0 because the differential tests in the VM drive them; whether a deployed mainnet build carries them is decided before any mainnet deploy.

## D12. The program is built as SBPF v3 (7 December 2026)

The first devnet deploy on 7 December was refused: `Detected sbpf_version required by the executable which are not enabled`. Devnet runs Agave 4.5.0-rc.1, which no longer deploys programs of the older versions (v0 to v2). Programs already deployed keep running, new ones must be v3. The same rule is planned for mainnet.

- **Build.** Every script builds with `cargo-build-sbf --arch v3 --tools-version v1.56`. Platform-tools v1.52, the default of Solana CLI 3.1.10, ships no v3 standard library. The build tool of 3.1.10 and of Agave 4.4.2 give the same `aten.so` (527,632 bytes, SHA-256 `ef85b353fd4c33af06c6f9b4c049b72cb49093737566e7a2a78281a3399957f5`), in WSL and in CI.
- **CI.** CI installs Agave 4.4.2. Solana CLI 3.1.10 cannot parse a v3 program (`Failed to parse ELF file: invalid file header`), so its `solana program deploy` and its test validator are of no use here.
- **No source change.** The verifier, the program and the tests are unchanged. In the VM (CI run 47748582147) every suite passes on the v3 build and both mutation checks kill all their mutants (47 and 43). The largest step is 1,007,879 compute units; the v0 build measured 1,039,728 on a validator. D9's ceiling of 1,200,000 holds.
- **Syscalls.** A v3 program calls syscalls by a hash fixed at link time. A syscall the linker could not resolve would be a `call -1`. The built program has none: it calls eight distinct syscalls, each by a resolved hash, and the VM tests run on that build.
- **Stack frames.** On v3 every call moves the frame pointer up by a fixed 4,096 bytes and frames have no gap between them (`solana-sbpf` 0.24.0, `interpreter.rs` and `program.rs`: gaps exist in V0 only, dynamic frames in V1 and V2 only). A function that needs more than 4,096 bytes is still compiled, with a warning, and its extra bytes lie outside its frame: above the frame pointer they are the frame of whatever it calls, below `r10 - 4096` they are its caller's. Nothing faults until an access leaves the stack region. The build warns about twelve such functions: upstream's Blake3 hasher (4,160 bytes) and lambdaworks pairing and Pedersen-constant functions (up to 96,704 bytes). None of them is in the linked program: the symbol table of the unstripped build holds no `blake3`, `lambdaworks`, `pedersen` or `pairing` symbol. This must be checked again whenever the dependency set or the hash changes, and before milestone 1 links any Pedersen or Blake code. CI now checks the built programs themselves with `scripts/check-stack-frames.sh`: every access through the frame pointer must lie inside the function's own frame, except the stores of arguments past the fifth, which the calling convention places at the bottom of the callee's frame. On the deployed program that is 15,308 accesses, the deepest at offset 4,096, the highest argument store at offset 40, and none outside. The same check on the first build of upstream's Cairo verifier (spike 1.1, run 47763347764) finds 35,288 accesses outside the frame, so that build must not be measured or run as it is.
- **Older figures.** Compute figures in notes dated before this decision were measured on the v0 build and are left as written.

# Design 0.4: one verification split across transactions

Author: sub builder (Opus), 6 December 2026. Design only: nothing here was compiled or run. Status: accepted with the changes in `DECISIONS.md` D6. The schedule in section 2 and the heap figure in section 6 are superseded by D9, which records what was measured.

Sources. Upstream paths are under `crates/stwo/src/core/` in `starkware-libs/proving@303c0167` (read at a local reference checkout (`_ref/proving-ref` beside the repo)). Aten paths marked "branch" are on `t3/s-two-vm-spike`. Costs are the syscall column of `SPIKE-0.1.md` for `wide_fib_cairo_defaults` (70,076 bytes, 67 distinct queries, 9 FRI inner layers). An estimate is a number derived from those measurements by arithmetic shown next to it; anything else is UNVERIFIED.

## Summary

- Route for cut points: **(b)**, a vendored copy of `stwo` at the pinned commit with visibility-only patches (about 20 `pub` tokens), driven by a short Aten step loop. Route (a) cannot cut FRI decommitment; route (c) means porting about 160 lines of private FRI logic.
- Proof format: **(i)**, keep the bincode bytes. Step 0 walks them once without allocating, runs every check of `decode_checked`, and stores an offset table in the state account.
- Schedule: 15 to 17 verification transactions under 1.0M units each, plus 71 for upload. State account 4,608 bytes.

## 1. Phases of upstream `verify`

Entry: `verify` (`verifier.rs:19`) calls `verify_ex` (`verifier.rs:29`), which ends in `CommitmentSchemeVerifier::verify_values` (`pcs/verifier.rs:56`). Aten wraps it in `verify_inner` (branch `crates/aten-verifier/src/lib.rs:249`). The profile program (branch `programs/aten-profile/src/profile.rs:65`) already calls the public pieces in this order; its phase labels are the cost rows.

| # | Phase | Source | Reads from proof | Channel | Allocates | Cost |
|---|---|---|---|---|---|---|
| P0 | `decode_checked` | branch `decode.rs:185`, walk at `:115` | all bytes | none | whole `StarkProof`, about 87 KiB | 1,151,415 (`decode`) |
| P1 | bind, commit trees 0 and 1 | branch `lib.rs:271-276`, `transcript.rs:24`; `pcs/verifier.rs:40-54` | `commitments[0..2]` | mix tag, config, statement id; `mix_hash` x2 | `MerkleVerifierLifted` per tree with a column size `Vec` | in `commit_trees` 193,061 |
| P2 | composition commit | `verifier.rs:71-78` | `commitments[2]` | draw `random_coeff`; `mix_hash` | none | in `commit_trees` |
| P3 | OODS proof of work, OODS point | `verifier.rs:82-88` | `oods_proof_of_work` | `verify_pow_nonce`, `mix_u64`, draw point | none | in `oods_check` 541,912 |
| P4 | mask points, DEEP-ALI check | `verifier.rs:90-117`; `air/components.rs:27,54`; `proof.rs:27` | `sampled_values` | none | sample point `TreeVec` | in `oods_check` |
| P5 | mix samples, FRI commit | `pcs/verifier.rs:62-70`; `fri.rs:159-247` | `sampled_values`, every FRI layer commitment, `last_layer_poly` | `mix_felts`, draw quotient coefficient, `mix_hash` and a draw per layer, `mix_felts` | `FriVerifier` owning every layer proof | in `fri_commit_and_pow` 93,390 |
| P6 | FRI proof of work, queries | `pcs/verifier.rs:73-79`; `fri.rs:343-359`; `queries.rs:11,41` | `fri_proof.proof_of_work` | `verify_pow_nonce`, `mix_u64`, `draw_u32s` | positions `Vec`, `BTreeSet` | in `fri_commit_and_pow` |
| P7 | Merkle trees 0, 1, 2 | `pcs/verifier.rs:97-107`; `vcs_lifted/verifier.rs:107-200` | `decommitments[t]`, `queried_values[t]` | none | position-to-row `HashMap`, level vectors | 37,998 + 422,868 + 211,688 |
| P8 | `fri_answers` | `pcs/verifier.rs:109-124`; `pcs/quotients.rs:115-151` | `queried_values`, `sampled_values` | none | samples with powers, batches, line coefficients | 3,203,903 |
| P9 | FRI decommit | `fri.rs:260-337` | each layer's `fri_witness` and `decommitment`, `last_layer_poly` | none | sparse evaluations, Merkle inputs per layer | 4,948,726 |

Two facts shape the design. The channel is last used at P6: nothing after query sampling touches it. And P4 neither reads nor writes the channel, so it can run after P6 without changing the transcript. Aten's `check_exact_queried_value_counts` (branch `lib.rs:166`) replays P1 to P6 a second time today; the split path does that check inside its single transcript step.

## 2. Cut points

### Schedule for the Cairo-default fixture

| Step | Work | Estimate |
|---|---|---|
| S0 Begin | init state; check buffer; zero-allocation walk with every `decode_checked` check; write offset table | UNVERIFIED, expected under 250K: no allocation, about 10,800 canonical checks |
| S1 Transcript | P1, P2, P3, P5, P6; exact queried-value counts; store `random_coeff`, OODS point, quotient coefficient, channel digest before FRI commit, query positions | about 350K: 193K + the PoW and point share of 542K + 93K |
| S2 OODS | P4: mask points, composition eval, compare | at most 542K |
| S3 Merkle | P7 for trees 0, 1, 2 | 673K measured + reading 27 KB of queried values; UNVERIFIED |
| S4-S8 Answers | P8 in 5 batches of at most 14 rows | 3,203,903 / 67 = 47.8K per row, 14 rows = 669K + per-batch setup |
| S9-S15 FRI | P9: first layer (1 or 2 steps), inner layers grouped to fit, last-layer check in the final step | 4.95M over 6 to 8 steps |

The schedule is a pure function of the statement and the configuration, fixed at build time from measured worst cases, never chosen by the submitter.

**FRI answers.** Rows are independent: the loop at `pcs/quotients.rs:139-149` uses only row `idx` and constants computed at `:127-137`. Calling the public `fri_answers` with `&query_positions[a..b]` and rows `a..b` of every column returns rows `a..b` of the full answer, and the assert at `:124` holds because the lengths match. Each batch recomputes the setup (sample powers, batches, line coefficients; no field inverse at `constraints.rs:119-134`). Its cost is UNVERIFIED; measure one batch of 1 row and one of 14.

**FRI decommitment.** Layers are sequential: each layer's folded evaluations feed the next (`fri.rs:296-318`). A layer's Merkle multi-proof covers all queries at once, and its witness is consumed level by level across all queries (`vcs_lifted/verifier.rs:163-188`), so it cannot be cut per query batch. Cuts go per layer, and if one layer is over budget, per Merkle level inside it. Per-layer cost is not measured. Spreading 4,948,726 over 1,798 hashes gives 2,752 units per hash, against 535 per hash in Merkle tree 2, so most FRI cost is outside hashing, probably the field inverse and `domain.at` in each fold (`fri.rs:795-797`, `:820-824`). The first layer holds the largest share of hashes (about a quarter by a random-position count), so it is estimated at 0.6M to 1.3M units. UNVERIFIED; this is risk 1.

Each FRI step rebuilds the layer verifiers by replaying `FriVerifier::commit` (`fri.rs:159`) on a channel set to the stored digest with `update_digest` (`channel/keccak256.rs:32`, branch `syscall_keccak.rs:129`). `commit` starts with `mix_hash`, which resets the draw counter, so the digest alone fixes every folding alpha and domain. The replay gets a `FriProof` skeleton: every commitment and `last_layer_poly` from the buffer, and real witness and decommitment only for the layers this step verifies; `commit` reads nothing else (`fri.rs:165-236`). Cost is under the 93,390 of P5 and P6 together.

### What each step must enter, and whether it can today

| Function | Source | Needed for | Today |
|---|---|---|---|
| `CommitmentSchemeVerifier::commit` | `pcs/verifier.rs:40` | rebuild tree verifiers (replay on a throwaway channel) | public |
| `Components` and `mask_points`, `eval_composition_polynomial_at_point` | `air/components.rs:13,27,54` | S2, S4-S8 | public |
| `StarkProof::extract_composition_oods_eval` | `proof.rs:27` | S2 | `pub(crate)`; Aten copy in branch `profile.rs:35` |
| `FriVerifier::commit`, `verify_proof_of_work`, `sample_query_positions` | `fri.rs:159,343,352` | S1, replay | public |
| `draw_queries`, `Queries::new`, `Queries::fold` | `queries.rs:11,41,50` | S1, FRI | public |
| `MerkleVerifierLifted::new`, `verify` | `vcs_lifted/verifier.rs:61,107` | S3, FRI | public, whole tree only |
| `fri_answers` | `pcs/quotients.rs:115` | S4-S8 | public |
| `verify_ex`, `verify_values` | `verifier.rs:29`, `pcs/verifier.rs:56` | none (the driver replaces them) | public, run to the end |
| `FriVerifier::decommit` | `fri.rs:260` | per layer | public, but consumes `self` and runs every layer |
| `FriVerifier` fields | `fri.rs:134-146` | layer verifiers, set `queries` | private |
| `FriFirstLayerVerifier::verify`, `FriInnerLayerVerifier::verify_and_fold` | `fri.rs:473,497,549,572` | one layer | private |
| `SparseEvaluation` and `fold_circle` | `fri.rs:709,745` | fold after the first layer | private |
| `decommit_last_layer` | `fri.rs:321` | final step | private |
| `compute_decommitment_positions_and_rebuild_evals`, `build_merkle_verification_inputs` | `fri.rs:639,681` | only a level split inside a FRI layer | private |

### Routes

- **(a) Public pieces as they are.** Works for S0 to S8. Fails at P9: `decommit` runs every layer in one call (4.95M), and its parts are private. Not viable alone.
- **(b) Vendored copy, visibility only.** Add `pub` to the private items in the table (fri.rs and `proof.rs:27`), nothing else. The driver then calls upstream's own layer code: `first_layer.verify`, `fold_circle`, `inner_layers[k].verify_and_fold`, `decommit_last_layer`, in the order of `fri.rs:268-318`. Aten writes only sequencing plus the bookkeeping that `verify_ex` and `verify_values` already show (`verifier.rs:36-69`, `pcs/verifier.rs:83-95,109-115`, about 30 lines, the same as branch `profile.rs:98-238`). Needs a `[patch."https://github.com/starkware-libs/proving"]` entry so `stwo-constraint-framework` uses the same copy. A CI script strips `pub` and `pub(crate)` from both trees and requires an empty diff.
- **(c) Aten driver on upstream leaf functions.** No change to upstream. Aten re-implements the private items above: rebuild of evaluations and positions (`fri.rs:639-674`), Merkle inputs (`:681-701`), both folds (`:730-774`), layer domains and fold steps from `commit` (`:181-222`), last-layer check (`:321-337`), composition OODS extraction (`proof.rs:27-57`). About 160 lines of verifier logic that would have to track upstream by hand.

**Recommendation: (b).** It keeps upstream logic byte for byte and makes the patch mechanically checkable. It needs a DECISIONS entry and a line in `docs/UPSTREAM-PATCHES.md` (AGENTS.md hard rule). If the advisor refuses vendoring, (c) is the fallback, with a differential test of each ported function against the upstream original called through the public `decommit` on whole proofs.

**If a FRI layer is over budget.** Neither (a) nor (b) can stop inside `MerkleVerifierLifted::verify`. Two options for the advisor: (b1) an Aten level walker that mirrors `vcs_lifted/verifier.rs:151-197` (about 40 lines), resumable at a level boundary, tested against upstream `verify` on random trees at every split level; or (b2) a vendored logic patch splitting that function in two, which is no longer visibility-only. I recommend (b1), built only if the per-layer measurement asks for it. For a FRI layer a split falls at a level of at least `fold_step`, so at most 70 nodes are carried.

## 3. State account

Fixed offsets, little-endian, read and written with `from_le_bytes` and `copy_from_slice` in the style of `crates/aten-buffer`. Field elements are stored as four `u32` limbs. `n_queries = 70` caps every query-sized array.

| Bytes | Field |
|---|---|
| 0..8 | tag `ATENVST\0` |
| 8 | version, 1 |
| 9 | status: 1 InProgress, 2 Accepted |
| 10..12 | `next_step`, u16 |
| 12..44 | creator: paid the rent, may close |
| 44..76 | buffer address |
| 76..108 | sealed proof hash |
| 108..140 | statement id |
| 140..172 | config id |
| 172..176 | statement parameters (`wide_fibonacci`: `log_n_rows`) |
| 176..178 | `q`, distinct trace queries |
| 178, 179 | Merkle walk: next level, nodes held |
| 180..184 | Merkle walk: next `hash_witness` index |
| 184..312 | offset table: 32 x u32 byte offsets into the proof (26 used at the largest statement) |
| 312..328 | `random_coeff` (DEEP-ALI) |
| 328..360 | OODS point (x, y) |
| 360..376 | quotient random coefficient |
| 376..408 | channel digest before FRI commit |
| 408..688 | trace query positions, 70 x u32 |
| 688..968 | current layer positions, 70 x u32 |
| 968..2088 | current evaluations, 70 x QM31 (first written by S4-S8 as FRI answers) |
| 2088..4608 | Merkle walk nodes, 70 x (u32 position, 32-byte hash) |

Total 4,608 bytes. No channel state crosses a step after S1 except the one digest. Sample points are recomputed from the OODS point in each step that needs them (cost inside the S2 and S4-S8 estimates; UNVERIFIED).

## 4. Reading the proof without a full decode

**(i) Keep bincode and store offsets.** S0 extends the existing zero-allocation walk (branch `decode.rs:115-181`) to check every prefix exactly: equal to the shape where the statement fixes it, within the bounds of `decode.rs:242-325` where it depends on queries, the same `q` for every queried column (`:266-293`), `LinePoly.log_size` (`:45-57`), config bytes equal to the constant (`:208`), every field element canonical (`:334-356`), regions tiling the buffer with no trailing byte. It records where each query-dependent region starts. Later steps index slices directly and allocate only what upstream functions take by value.

**(ii) Flat converter format.** Witness lengths depend on query positions, so a truly fixed layout needs padding to the bound: 70 x 11 x 32 = 24,640 bytes per trace tree against about 10,500 used (329 hashes), with every pad byte then needing a zero check under D5. It adds a second format with its own parser, its own exhaustive bit-flip run, and a proof hash that no longer matches the testkit's bytes.

**Recommendation: (i).** The 1.15M decode cost is serde building nested `Vec`s, which the walk avoids.

**D5 with no step seeing the whole proof.** Every byte lies in one region, and S0 proves the regions tile the buffer. Every byte is then covered by exactly one consumer: length prefixes, config bytes and `log_size` are compared in S0; commitments, both proof-of-work nonces, sampled values and `last_layer_poly` go into the transcript in S1; queried values become Merkle leaves in S3; trace Merkle witnesses must be consumed exactly (`vcs_lifted/verifier.rs:174,190`); FRI witnesses exactly (`fri.rs:526,593`) and FRI Merkle witnesses exactly. The exhaustive bit-flip test runs through the split path (section 7).

| `decode_checked` check | Step |
|---|---|
| size bound, prefix bounds, trailing bytes, config, commitment count, sampled-values shape, decommitment tree count, empty preprocessed tree, query-dependent bounds, uniform `q`, FRI layer count, last-layer shape, canonical field elements | S0 |
| exact queried-value count against sampled queries (branch `lib.rs:166`) | S1, right after `draw_queries` |
| exact witness consumption | the step that verifies that tree or layer (upstream errors) |

## 5. Soundness of the split

Claim: a state account reaches Accepted if and only if `verify_syscall(bytes, statement)` returns `Ok` for the sealed bytes, whatever transactions are submitted in whatever order.

1. **Each step is a deterministic function** of the sealed bytes, the state and program constants. Every step checks: state owned by the program, tag, version, status InProgress, `next_step` equal to its own index; buffer owned by the program, Sealed, at the address in the state, with stored hash equal to the state's (NOTES-0.3a rules 1, 4, 5). The config id is recomputed from the constant and compared. No step reads remaining compute units or the clock.
2. **Order.** A step succeeds only at `next_step = k` and writes `k + 1` with its outputs. A failed transaction reverts every write, so the successful steps on one state are exactly 0, 1, ..., N once each. Repeats and out-of-order steps fail with no change.
3. **The canonical sequence equals `verify_inner`.** It differs only in: values carried in exact bytes; P4 moved after P6 (no channel access, so the transcript is unchanged; only which error comes first can change); row batches of `fri_answers` (rows independent); layer verifiers rebuilt by replaying `commit` from the same digest; at most a level split of one Merkle verification with its exact walk state. The differential test checks this.
4. **Accepted** is written only by the final step, after the last-layer check, by one function. No other path writes status 2.
5. **Who may submit.** Anyone, for every step including Begin. Steps are deterministic, so the submitter changes nothing but who pays the fee. Only the creator may close the state.
6. **A failed check is not recorded.** The step returns the `VerifierError` code, the state stays at step k, and since step k fails the same way every time, Accepted is unreachable. An upstream panic behaves the same. This keeps one writer of status and one write per step. The client learns the reason from the failed transaction's error code.
7. **Compute or heap exhaustion** aborts and reverts; resubmit. Steps are sized for the worst shape S0 allows (70 distinct queries, longest witnesses), so a valid proof cannot get stuck. A proof that exhausts a step only harms its own uploader.
8. **Two verifications of one buffer** use two state accounts that only read the buffer, and both reach the same verdict. Two submitters of the same step on one state are serialized by the account write lock; the second fails on the counter.
9. **Closing the buffer mid-verification** zeroes it (NOTES-0.3a rule 6), so the next step fails on owner, tag or state and the verification never finishes. Re-created at the same address, it continues only if its sealed hash is the same, which means the same bytes.
10. **A forged state** cannot exist: Begin initialises only an all-zero, program-owned account, created in the same transaction (the buffer's rule 7).

Accepted holds the proof hash, statement id and config id, the same three values as `Verdict` (branch `lib.rs:76`). If the creator closes an Accepted state, the verdict is gone; milestone 2's verdict account has to settle that.

## 6. Heap

Peak today is 175,424 bytes of bump allocation with the freeing allocator (`SPIKE-0.1.md`), driven by the full decode. Estimates per step from data sizes, all UNVERIFIED:

- S0: no allocation. Fits 32 KiB.
- S1: sampled values as `QM31` (about 3.4 KB) plus a copy for `mix_felts`, 70 positions, a 70-entry `BTreeSet`. About 16 KiB; may fit 32 KiB.
- S2: sampled values in nested `Vec`s and sample points; the cost of `EvalAtRow` over 98 constraints is unknown. Likely under 32 KiB.
- S3, tree 1: 100 columns x 67 values x 4 bytes = 26,800 bytes, a `HashMap` of 67 rows of 100 values (about 29 KB), level vectors. About 64 KiB. Does not fit 32 KiB.
- S4-S8: 14 rows x 108 columns, plus about 310 entries each of samples, batch data and line coefficients at 48 to 64 bytes. About 48 KiB.
- FRI steps: at most 140 leaves of 4 limbs, one skeleton `FriProof`. Under 32 KiB.

Recommendation: keep the freeing allocator and request one heap frame for every step, set at the largest measured peak plus 32 KiB. The heap request costs little, and one size gives one less thing to get wrong. Measure with the allocator counters already in branch `programs/aten-profile/src/heap.rs`.

## 7. Tests for 0.4

Build the step functions as a library that compiles for host and SBF, so host tests run the same code as the program.

- **Differential, host.** For every fixture in `tests/fixtures` and `fixtures/*.proof`: run S0 to SN on host; Accepted if and only if native `verify_syscall` (or `verify_syscall_test_small`) is `Ok`, with equal hash, statement id and config id. Then the whole rejection corpus, streamed one mutant at a time (D3, `prlimit`), and the exhaustive single-bit flips of `wide_fib_small` (51,296 flips) through the split path. Record the failing step per mutant.
- **Differential, VM.** In LiteSVM: every valid fixture, plus one mutant per corpus region. Every step's units recorded with a CI threshold of 1.0M. Worst-case budget: inject states at each step with `set_account` (in the test harness only) using a max-shape proof, and assert the cost stays under 1.0M even when the step rejects.
- **Interleaving.** Random schedules over Begin, step k for random k, repeats, two states on one buffer, closing the buffer, re-creating it with the same or other bytes, closing the state. Assert: Accepted if and only if the native verdict is Ok and steps 0..N each succeeded once in order; no Accepted after the buffer changed; every failed transaction leaves every state byte unchanged (the `rejects` helper of 0.3a).
- **Model test.** Header, counter and binding rules as a pure `no_std` library with a reference model, 200,000 random sequences with a `corrupt` operation, and a mutation script in the style of `scripts/bite-buffer.sh`. The verifier math stays covered by the differential tests.
- **Patch check** for route (b): the visibility-only diff script in CI.
- Each new test shown to bite (AGENTS.md): break the counter check, the hash binding and one carried value, and record the failure.

## 8. Cost

**Transactions.** Upload: one transaction with a top-level `CreateAccount` and `init`, 69 writes, one seal: 71. A write fits about 1,023 payload bytes: 1,232 minus 209 bytes for one signature, header, three keys, blockhash and an instruction carrying a 1-byte tag and a 4-byte offset; 70,076 / 1,023 = 68.5. UNVERIFIED: serialise one real write transaction to confirm. Verification: S0 to S3 (4), S4-S8 (5), FRI (6 to 8): 15 to 17. Total 86 to 88, plus two closes to recover rent. S0 and S1 may merge if their measured sum is under 0.9M.

The buffer at 70,154 bytes is above 10 KiB (`MAX_PERMITTED_DATA_INCREASE`, `solana-account-info-2.3.0/src/lib.rs:17` in the local cargo registry). That this limit also caps an account created through CPI is UNVERIFIED; check with a LiteSVM test that creates a 70,154-byte account by CPI. If it does, the create must be a top-level instruction in the same transaction as `init`. NOTES-0.3a rule 7 says "one instruction"; the same transaction is what the wiring can do. The state account (4,608 bytes) can be created by CPI.

**Rent.** From `solana-rent 4.4.0` (the version in `tests/vm-tests/Cargo.lock`), `src/lib.rs:58,86,187`: minimum balance = (128 + data length) x 6,960 lamports, where 128 is `ACCOUNT_STORAGE_OVERHEAD` and 6,960 is `DEFAULT_LAMPORTS_PER_BYTE` (the earlier 3,480 per byte-year times a threshold of 2 years).

| Account | Data bytes | Rent-exempt minimum |
|---|---|---|
| Buffer, 78 + 70,076 | 70,154 | 70,282 x 6,960 = 489,162,720 lamports (0.489 SOL) |
| State | 4,608 | 4,736 x 6,960 = 32,962,560 lamports (0.033 SOL) |

Both come back on close. The rate is the library default; the live value is the cluster's Rent sysvar, UNVERIFIED. Check with `solana rent 70154` and `solana rent 4608` against devnet. Signature fees are not counted here.

## Biggest risks and the cheapest test for each

1. **A step over budget, above all the first FRI layer or a 14-row answers batch.** A valid proof would never verify. Cheapest test: with the visibility patch, add one `on_phase` per FRI layer and one per answers batch to `aten-profile`, and run the Cairo-default fixture once in LiteSVM.
2. **The split path differs from the native verifier** through a carried value written in the wrong order, a wrong row slice or a wrong replay digest, which could accept a false proof. Cheapest test: the host differential over all fixtures plus the 51,296 bit flips of the small fixture, before any VM work.
3. **Binding and lifecycle holes**: a step accepted against a changed buffer, a forged or reused state, a repeated step. Cheapest test: the pure model test of the state rules, run before the program is wired.

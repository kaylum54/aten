# Notes 0.2c: the rejection corpus against the sound core

Builder: Opus, branch `t3/step-02c-rejection-corpus-gate`. Written 6 December 2026. Nothing was run locally, as the brief requires. Every figure below comes from CI run 47683459779 on commit `24cd62e` (log `gate-24cd62e-full.log`, sent by the advisor), unless marked otherwise.

## Result of the first run

Gate totals, copied from the `GATE` lines of the log. No `GATE FAILURE` line appears anywhere in it: the sound core accepted no mutant and panicked on none. All three base fixtures were accepted. The only failures were `COUNT DRIFT` against the placeholder expected files, which this commit fills.

| Test | Mutants | Sound-core gate failures | Sound core n/a |
|---|---:|---:|---:|
| `named` | 12 | 0 | 5 |
| `corpus` | 10,525 | 0 | 27 |
| `coverage` | 2,585 | 0 | 18 |
| `flips-small` | 46,560 | 0 | 0 |
| `flips-cairo-log5` (one bit per byte) | 23,788 | 0 | 0 |

`CRASH REPRODUCERS: 0`. The one-bit-per-byte run on `wide_fib_cairo_log5` took 7.2 s, so the next commit made it exhaustive (190,304 flips).

## Result of the second run

CI run 47684769381 on merge commit `64da204` (the sound core with the main builder's second fix round: allocation budget, error code 16; log `gate-64da204.log`). `named`, `corpus`, `coverage` and `flips-small` passed with their class tables unchanged: the fix round moved no count, and no mutant is rejected with code 16. The exhaustive `wide_fib_cairo_log5` flips ran for the first time, in 87.8 s. No `GATE FAILURE` line appears.

| Test | Mutants | Sound-core gate failures | Sound core n/a |
|---|---:|---:|---:|
| `named` | 12 | 0 | 5 |
| `corpus` | 10,525 | 0 | 27 |
| `coverage` | 2,585 | 0 | 18 |
| `flips-small` | 46,560 | 0 | 0 |
| `flips-cairo-log5` (exhaustive) | 190,304 | 0 | 0 |

Its class table is now `testkit/tests/expected/flips-cairo-log5.md`, copied from this log; the mutant column sums to 190,304. Raw upstream accepts the 256 `config` flips and panics on 419 (26 at `core/poly/line.rs:147`, 1 at `core/fields/m31.rs:82`, 392 at `:98`); the sound core rejects all 190,304 with an ordinary error.

## What changed

- **One set of fixtures.** The kit reads `tests/fixtures/` (made by `tools/gen-fixture`, transcript bound). Base proofs: `wide_fib_small`, `wide_fib_cairo_log5`, `wide_fib_cairo_defaults`. Named wrong proofs: `_unbound`, `_wrong_stmt_id`, `_pow0`, `_nqueries4`, `_blowup2`, `_fold2`, `_lastlayer1`. `load_fixtures` fails if the folder holds anything else.
- **Deleted:** `fixtures/*.proof` and `.json` (eight files, made without `bind_transcript`), the kit's generator `testkit/src/bin/gen-fixtures.rs` with `prove_wide_fib`, the trace generator and test inputs in `wide_fibonacci.rs`, `precheck` and `N_COMMITMENTS`, the `sha2` dependency, and the old gap list (`GAPS`, `known_class`). `fixtures/crashes/` was not present; the fuzz targets still write there.
- **Two columns for every mutant** (`testkit/src/gate.rs`):
  - Raw upstream (`verify_native`): strict bincode decode, the channel bound with `aten_verifier::bind_transcript`, then upstream `verify` with no other check. The sound core's component is sealed, so the kit keeps its own copy of upstream's component for this column.
  - Sound core (`verify_sound_core`): `aten_verifier::verify_test_small` for the small configuration, `aten_verifier::verify` for the production one. A rejection is `<error_code> <kind>`.
- **The gate as assertions.** `gate::run` fails on any `GATE FAILURE` and on any `COUNT DRIFT` between the class tables and `testkit/tests/expected/<test>.md`.
- **Fuzz.** `verify_strict` runs the sound core and crashes on accepting anything but a base fixture's exact bytes, or on a panic.
- **Bite check.** Runs `--test corpus --test coverage` clean, with `no-pow`, with `no-merkle`, and with the `raw-as-core` feature.

## Which classes show n/a in the sound core column, and why

n/a means the mutant exists only in the verifier's parameters, and the sound core takes no parameters: its configuration is a program constant, so there is no verifier to ask. The raw-upstream column stays as evidence of what the constant prevents.

- `coverage`, all fixtures: every `config:` class (`pow_bits = 0`, `pow_bits - 1`, `n_queries - 1`, `n_queries + 1`, `log_blowup_factor + 1`, `log_last_layer_degree_bound + 1`). 6 per fixture, 18 in all. Raw upstream rejects all 18 with `OodsProofOfWork`, because `bind_transcript` mixes the changed parameters into the channel. Before 0.2c, `pow_bits = 0` was accepted on every fixture.
- `corpus`, all fixtures: the nine `statement:` classes that change only FRI parameters (`fold_step + 1`, `log_blowup_factor + 1`, `log_last_layer_degree_bound + 1`, `n_queries + 1`, `n_queries - 1`, `n_queries / 2`, `pow_bits - 1`, `pow_bits / 2`, `pow_bits = 0`). 9 per fixture, 27 in all. Raw upstream rejects all of them.
- `named`: the five `under its own parameters` rows (`blowup2`, `fold2`, `lastlayer1`, `nqueries4`, `pow0`). Raw upstream accepts each under the parameters it was made with, which shows each fixture is valid apart from its configuration. Under the pinned small configuration the sound core rejects all five with `2 ConfigMismatch`.

## Former gap list, by the code that now rejects each class

From the `coverage` and `flips-*` tables of the log. Raw upstream is the bound-transcript column.

| Former class (NOTES-0.2b) | Raw upstream | Sound core |
|---|---|---|
| `shape:sampled_values[1] emptied`, `last column removed` | panic at `core/pcs/utils.rs:151` | `7 SampledValuesShapeMismatch` |
| `shape:sampled_values[1][0] shortened`, `lengthened` | panic at `point.rs:50` | `7 SampledValuesShapeMismatch` |
| `shape:queried_values[1]` and `[2]`: `emptied`, `last column removed`, `column added` | panic at `core/vcs_lifted/verifier.rs:117` | `9 QueriedValuesShapeMismatch` |
| `shape:queried_values[1][0]` and `[2][0] shortened` | panic at `core/vcs_lifted/verifier.rs:119` | `9 QueriedValuesShapeMismatch` |
| `shape:queried_values[1][0]` and `[2][0] lengthened` | panic at `core/vcs_lifted/verifier.rs:119` | `13 QueryDependentLengthExceeded` on `wide_fib_small` (4 values, 3 queries); `9 QueriedValuesShapeMismatch` on both Cairo fixtures |
| `shape:decommitments: empty entry appended`, `last entry removed` | panic at `zip_eq_impl.rs:50` | `8 DecommitmentShapeMismatch` |
| `shape:decommitments[0] witness: 1 digest appended` | accepted | `10 PreprocessedNotEmpty` |
| `shape:decommitments[0] witness: 1000 digests appended` | accepted | `10 PreprocessedNotEmpty` on both Cairo fixtures; `6 ProofTooLarge` on `wide_fib_small` |
| `shape:fri last_layer_poly log_size = 64` | panic at `core/poly/line.rs:147` | `12 LastLayerPolyShapeMismatch` |
| `config:` (all six) | `OodsProofOfWork` | n/a (see above) |
| `flip:[fri.last_layer_poly]` on `wide_fib_small` (224 flips) | 26 panics at `core/poly/line.rs:147` | `12 LastLayerPolyShapeMismatch` x96; `14 NonCanonicalFieldElement` x4; `4 Verify(Fri(ProofOfWork))` x124 |

Raw upstream still accepts, and the sound core rejects: every flip and structural change inside the proof's `config` field (`2 ConfigMismatch`, 260 per fixture in `corpus`), and an extra commitment root before the last (`3 CommitmentCountMismatch`). Raw upstream still panics, and the sound core does not, on non-canonical sampled values (`core/fields/m31.rs:82` and `:98`, 394 of the `flip:[sampled_values]` mutants on `wide_fib_small`).

## Observations for the main builder

1. **Out-of-domain failures are reported as FRI proof of work.** A changed sampled value is rejected by the sound core with `4 Verify(Fri(ProofOfWork))` (398 of 400 `value:sampled_values[1] changed` on `wide_fib_small`, 13,378 of the `flip:[sampled_values]` flips), where raw upstream reports `OodsNotMatching`. Reading `check_exact_queried_value_counts`: it replays the transcript, mixing the sampled values, and checks the FRI nonce before upstream's OODS comparison runs. Only mutants whose new transcript passes the 10-bit nonce by chance reach upstream (2 of 400). Under the 26-bit production configuration, the OODS check practically never decides. The rejection is sound.

   **Known blind spot (confirmed by the advisor):** the corpus cannot see a broken out-of-domain check upstream, because every mutant that would reach it fails the replayed proof of work first. Closing it needs a new fixture kind: a proof made by the unmodified prover from a trace that breaks one constraint, which only the out-of-domain check can reject. That needs the prover, so it is with the main builder; the kit adds those fixtures when they arrive.
2. **Chance passes of the 10-bit nonce reach later checks.** One `flip:[sampled_values]` gives `15 QueriedValuesCountMismatch` and one `flip:[fri.first_layer.commitment]` gives `4 Verify(Merkle(WitnessTooShort))`. Both fit a changed transcript whose nonce still passes 10 bits and whose redrawn queries no longer match the proof.
3. **Truncation is reported as a size limit.** Every `byte:truncate` mutant gives `1 Decode(SizeLimit)`, where raw bincode reports `UnexpectedEof`. The code is right; the kind may mislead a reader of a rejection.
4. **A corrupted length prefix is reported by a later field's check.** For example `flip:[fri.first_layer.decommitment]` gives `11 FriInnerLayerCountMismatch`, and `flip:[decommitments]` gives `9 QueriedValuesShapeMismatch`. This is the walker reading the following bytes under a wrong length, as expected.

## Bite check: what each break should show (UNVERIFIED, not yet run)

| Configuration | Expected failure | Why |
|---|---|---|
| `no-pow` (FRI PoW check off upstream) | `COUNT DRIFT` | The sound core replays both PoW checks before upstream runs, so its column should not change. Raw upstream's rejections of changed nonces move from `Fri(ProofOfWork)` to later checks. |
| `no-merkle` (trace Merkle check off upstream) | `GATE FAILURE` | The sound core has no Merkle check of its own, so altered decommitment nodes should be accepted. |
| `raw-as-core` (feature `raw-as-core`) | `GATE FAILURE` | Raw upstream accepts config-field flips and an extra root (see above). |

The gate cannot see a broken upstream PoW check, because the sound core does not depend on it.

## Tables

The full class tables are `testkit/tests/expected/*.md`, copied from the logs line for line; each fixture's mutant column sums to the total the log printed for it. Below: the summary by group for every test and fixture, the `named` and `flips-small` class tables, the one-bit-per-byte `flips-cairo-log5` class table from the first run, and the exhaustive one from the second.

#### named: wide_fib_small by group

| group | mutants | raw accepted | raw panicked | raw rejected by | sound core |
|---|---:|---:|---:|---|---|
| named | 12 | 5 | 0 | OodsProofOfWork x7 | 2 ConfigMismatch x5; 4 Verify(OodsProofOfWork) x2; n/a x5 |

#### corpus: wide_fib_cairo_defaults by group

| group | mutants | raw accepted | raw panicked | raw rejected by | sound core |
|---|---:|---:|---:|---|---|
| byte | 3459 | 256 | 1 | Decode(Custom()) x6; Decode(Io(Kind(UnexpectedEof))) x236; Fri(FirstLayerCommitmentInvalid) x225; Fri(InnerLayerCommitmentInvalid) x350; Fri(ProofOfWork) x80; Merkle(RootMismatch) x1450; OodsNotMatching x23; OodsProofOfWork x832; panicked at core/fields/m31.rs:98 x1 | 1 Decode(Custom()) x4; 1 Decode(SizeLimit) x104; 10 PreprocessedNotEmpty x8; 13 QueryDependentLengthExceeded x30; 14 NonCanonicalFieldElement x30; 2 ConfigMismatch x256; 3 CommitmentCountMismatch x64; 4 Verify(Fri(FirstLayerCommitmentInvalid)) x224; 4 Verify(Fri(InnerLayerCommitmentInvalid)) x349; 4 Verify(Fri(ProofOfWork)) x103; 4 Verify(Merkle(RootMismatch)) x1423; 4 Verify(OodsProofOfWork) x832; 7 SampledValuesShapeMismatch x32 |
| statement | 11 | 0 | 0 | OodsProofOfWork x11 | 2 ConfigMismatch x2; n/a x9 |
| struct | 89 | 5 | 1 | Fri(FirstLayerCommitmentInvalid) x5; Fri(InnerLayerCommitmentInvalid) x35; Fri(InvalidNumFriLayers) x2; Fri(ProofOfWork) x15; Merkle(RootMismatch) x12; Merkle(WitnessTooLong) x2; Merkle(WitnessTooShort) x2; OodsNotMatching x4; OodsProofOfWork x6; panicked at core/fields/m31.rs:82 x1 | 11 FriInnerLayerCountMismatch x2; 14 NonCanonicalFieldElement x4; 2 ConfigMismatch x4; 3 CommitmentCountMismatch x2; 4 Verify(Fri(FirstLayerCommitmentInvalid)) x5; 4 Verify(Fri(InnerLayerCommitmentInvalid)) x35; 4 Verify(Fri(ProofOfWork)) x18; 4 Verify(Merkle(RootMismatch)) x10; 4 Verify(Merkle(WitnessTooLong)) x2; 4 Verify(Merkle(WitnessTooShort)) x2; 4 Verify(OodsProofOfWork) x5 |

#### corpus: wide_fib_cairo_log5 by group

| group | mutants | raw accepted | raw panicked | raw rejected by | sound core |
|---|---:|---:|---:|---|---|
| byte | 3449 | 256 | 7 | Decode(Custom()) x11; Decode(Io(Kind(UnexpectedEof))) x334; Fri(FirstLayerCommitmentInvalid) x48; Fri(ProofOfWork) x80; Merkle(RootMismatch) x1733; OodsNotMatching x148; OodsProofOfWork x832; panicked at core/fields/m31.rs:98 x7 | 1 Decode(Custom()) x4; 1 Decode(SizeLimit) x103; 10 PreprocessedNotEmpty x8; 13 QueryDependentLengthExceeded x103; 14 NonCanonicalFieldElement x61; 2 ConfigMismatch x256; 3 CommitmentCountMismatch x64; 4 Verify(Fri(FirstLayerCommitmentInvalid)) x47; 4 Verify(Fri(ProofOfWork)) x228; 4 Verify(Merkle(RootMismatch)) x1680; 4 Verify(OodsProofOfWork) x832; 7 SampledValuesShapeMismatch x62; 9 QueriedValuesShapeMismatch x1 |
| statement | 11 | 0 | 0 | OodsProofOfWork x11 | 2 ConfigMismatch x2; n/a x9 |
| struct | 55 | 5 | 0 | Fri(FirstLayerCommitmentInvalid) x5; Fri(InnerLayerCommitmentInvalid) x6; Fri(InvalidNumFriLayers) x2; Fri(ProofOfWork) x11; Merkle(RootMismatch) x12; Merkle(WitnessTooLong) x2; Merkle(WitnessTooShort) x2; OodsNotMatching x4; OodsProofOfWork x6 | 11 FriInnerLayerCountMismatch x2; 14 NonCanonicalFieldElement x4; 2 ConfigMismatch x4; 3 CommitmentCountMismatch x2; 4 Verify(Fri(FirstLayerCommitmentInvalid)) x5; 4 Verify(Fri(InnerLayerCommitmentInvalid)) x6; 4 Verify(Fri(ProofOfWork)) x13; 4 Verify(Merkle(RootMismatch)) x10; 4 Verify(Merkle(WitnessTooLong)) x2; 4 Verify(Merkle(WitnessTooShort)) x2; 4 Verify(OodsProofOfWork) x5 |

#### corpus: wide_fib_small by group

| group | mutants | raw accepted | raw panicked | raw rejected by | sound core |
|---|---:|---:|---:|---|---|
| byte | 3379 | 256 | 12 | Decode(Custom()) x19; Decode(Io(Kind(UnexpectedEof))) x824; Fri(FirstLayerCommitmentInvalid) x42; Fri(InnerLayerCommitmentInvalid) x89; Fri(ProofOfWork) x149; Merkle(RootMismatch) x552; OodsNotMatching x604; OodsProofOfWork x832; panicked at core/fields/m31.rs:98 x12 | 1 Decode(Custom()) x4; 1 Decode(SizeLimit) x104; 11 FriInnerLayerCountMismatch x1; 12 LastLayerPolyShapeMismatch x11; 13 QueryDependentLengthExceeded x288; 14 NonCanonicalFieldElement x34; 2 ConfigMismatch x256; 3 CommitmentCountMismatch x64; 4 Verify(Fri(FirstLayerCommitmentInvalid)) x42; 4 Verify(Fri(InnerLayerCommitmentInvalid)) x88; 4 Verify(Fri(ProofOfWork)) x750; 4 Verify(Merkle(RootMismatch)) x534; 4 Verify(OodsProofOfWork) x832; 7 SampledValuesShapeMismatch x324; 8 DecommitmentShapeMismatch x16; 9 QueriedValuesShapeMismatch x31 |
| statement | 11 | 0 | 0 | InvalidStatement x1; OodsProofOfWork x10 | 2 ConfigMismatch x1; 5 InvalidStatement x1; n/a x9 |
| struct | 61 | 5 | 1 | Fri(FirstLayerCommitmentInvalid) x5; Fri(InnerLayerCommitmentInvalid) x13; Fri(InvalidNumFriLayers) x2; Fri(ProofOfWork) x9; Merkle(RootMismatch) x12; Merkle(WitnessTooLong) x2; Merkle(WitnessTooShort) x2; OodsNotMatching x4; OodsProofOfWork x6; panicked at core/fields/m31.rs:82 x1 | 11 FriInnerLayerCountMismatch x2; 14 NonCanonicalFieldElement x4; 2 ConfigMismatch x4; 3 CommitmentCountMismatch x2; 4 Verify(Fri(FirstLayerCommitmentInvalid)) x5; 4 Verify(Fri(InnerLayerCommitmentInvalid)) x13; 4 Verify(Fri(ProofOfWork)) x12; 4 Verify(Merkle(RootMismatch)) x10; 4 Verify(Merkle(WitnessTooLong)) x2; 4 Verify(Merkle(WitnessTooShort)) x2; 4 Verify(OodsProofOfWork) x5 |

#### coverage: wide_fib_cairo_defaults by group

| group | mutants | raw accepted | raw panicked | raw rejected by | sound core |
|---|---:|---:|---:|---|---|
| config | 6 | 0 | 0 | OodsProofOfWork x6 | n/a x6 |
| shape | 62 | 2 | 17 | Fri(FirstLayerCommitmentInvalid) x1; Fri(FirstLayerEvaluationsInvalid) x2; Fri(InnerLayerEvaluationsInvalid) x16; Fri(InvalidNumFriLayers) x2; Fri(LastLayerDegreeInvalid) x1; Fri(ProofOfWork) x13; InvalidStructure() x5; OodsProofOfWork x3; panicked at core/pcs/utils.rs:151 x2; panicked at core/poly/line.rs:147 x1; panicked at core/vcs_lifted/verifier.rs:117 x6; panicked at core/vcs_lifted/verifier.rs:119 x4; panicked at point.rs:50 x2; panicked at zip_eq_impl.rs:50 x2 | 10 PreprocessedNotEmpty x3; 11 FriInnerLayerCountMismatch x2; 12 LastLayerPolyShapeMismatch x5; 4 Verify(Fri(FirstLayerEvaluationsInvalid)) x2; 4 Verify(Fri(InnerLayerEvaluationsInvalid)) x16; 4 Verify(Fri(ProofOfWork)) x8; 4 Verify(OodsProofOfWork) x3; 7 SampledValuesShapeMismatch x11; 8 DecommitmentShapeMismatch x2; 9 QueriedValuesShapeMismatch x10 |
| value | 853 | 0 | 0 | Fri(FirstLayerCommitmentInvalid) x13; Fri(InnerLayerCommitmentInvalid) x78; Fri(ProofOfWork) x4; Merkle(RootMismatch) x326; OodsNotMatching x432 | 4 Verify(Fri(FirstLayerCommitmentInvalid)) x13; 4 Verify(Fri(InnerLayerCommitmentInvalid)) x78; 4 Verify(Fri(ProofOfWork)) x436; 4 Verify(Merkle(RootMismatch)) x326 |

#### coverage: wide_fib_cairo_log5 by group

| group | mutants | raw accepted | raw panicked | raw rejected by | sound core |
|---|---:|---:|---:|---|---|
| config | 6 | 0 | 0 | OodsProofOfWork x6 | n/a x6 |
| shape | 46 | 2 | 17 | Fri(FirstLayerCommitmentInvalid) x1; Fri(FirstLayerEvaluationsInvalid) x2; Fri(InnerLayerEvaluationsInvalid) x5; Fri(InvalidNumFriLayers) x2; Fri(LastLayerDegreeInvalid) x1; Fri(ProofOfWork) x8; InvalidStructure() x5; OodsProofOfWork x3; panicked at core/pcs/utils.rs:151 x2; panicked at core/poly/line.rs:147 x1; panicked at core/vcs_lifted/verifier.rs:117 x6; panicked at core/vcs_lifted/verifier.rs:119 x4; panicked at point.rs:50 x2; panicked at zip_eq_impl.rs:50 x2 | 10 PreprocessedNotEmpty x3; 11 FriInnerLayerCountMismatch x2; 12 LastLayerPolyShapeMismatch x5; 4 Verify(Fri(FirstLayerEvaluationsInvalid)) x2; 4 Verify(Fri(InnerLayerEvaluationsInvalid)) x5; 4 Verify(Fri(ProofOfWork)) x3; 4 Verify(OodsProofOfWork) x3; 7 SampledValuesShapeMismatch x11; 8 DecommitmentShapeMismatch x2; 9 QueriedValuesShapeMismatch x10 |
| value | 783 | 0 | 0 | Fri(FirstLayerCommitmentInvalid) x13; Fri(InnerLayerCommitmentInvalid) x8; Fri(ProofOfWork) x4; Merkle(RootMismatch) x326; OodsNotMatching x432 | 4 Verify(Fri(FirstLayerCommitmentInvalid)) x13; 4 Verify(Fri(InnerLayerCommitmentInvalid)) x8; 4 Verify(Fri(ProofOfWork)) x436; 4 Verify(Merkle(RootMismatch)) x326 |

#### coverage: wide_fib_small by group

| group | mutants | raw accepted | raw panicked | raw rejected by | sound core |
|---|---:|---:|---:|---|---|
| config | 6 | 0 | 0 | OodsProofOfWork x6 | n/a x6 |
| shape | 45 | 2 | 17 | Fri(FirstLayerCommitmentInvalid) x1; Fri(FirstLayerEvaluationsInvalid) x2; Fri(InnerLayerEvaluationsInvalid) x5; Fri(InvalidNumFriLayers) x2; Fri(LastLayerDegreeInvalid) x1; Fri(ProofOfWork) x7; InvalidStructure() x5; OodsProofOfWork x3; panicked at core/pcs/utils.rs:151 x2; panicked at core/poly/line.rs:147 x1; panicked at core/vcs_lifted/verifier.rs:117 x6; panicked at core/vcs_lifted/verifier.rs:119 x4; panicked at point.rs:50 x2; panicked at zip_eq_impl.rs:50 x2 | 10 PreprocessedNotEmpty x2; 11 FriInnerLayerCountMismatch x2; 12 LastLayerPolyShapeMismatch x5; 13 QueryDependentLengthExceeded x2; 4 Verify(Fri(FirstLayerEvaluationsInvalid)) x2; 4 Verify(Fri(InnerLayerEvaluationsInvalid)) x5; 4 Verify(Fri(ProofOfWork)) x2; 4 Verify(OodsProofOfWork) x3; 6 ProofTooLarge x1; 7 SampledValuesShapeMismatch x11; 8 DecommitmentShapeMismatch x2; 9 QueriedValuesShapeMismatch x8 |
| value | 778 | 0 | 0 | Fri(FirstLayerCommitmentInvalid) x5; Fri(InnerLayerCommitmentInvalid) x11; Fri(ProofOfWork) x4; Merkle(RootMismatch) x326; OodsNotMatching x432 | 4 Verify(Fri(FirstLayerCommitmentInvalid)) x5; 4 Verify(Fri(InnerLayerCommitmentInvalid)) x11; 4 Verify(Fri(ProofOfWork)) x434; 4 Verify(Merkle(RootMismatch)) x326; 4 Verify(OodsNotMatching) x2 |

#### flips-small: wide_fib_small by group

| group | mutants | raw accepted | raw panicked | raw rejected by | sound core |
|---|---:|---:|---:|---|---|
| flip | 46560 | 256 | 420 | Decode(Custom()) x3; Decode(Io(Kind(UnexpectedEof))) x15293; Fri(FirstLayerCommitmentInvalid) x896; Fri(InnerLayerCommitmentInvalid) x1792; Fri(LastLayerDegreeInvalid) x6; Fri(ProofOfWork) x1215; Merkle(RootMismatch) x12416; Merkle(WitnessTooShort) x1; OodsNotMatching x13430; OodsProofOfWork x832; panicked at core/fields/m31.rs:82 x2; panicked at core/fields/m31.rs:98 x392; panicked at core/poly/line.rs:147 x26 | 1 Decode(SizeLimit) x9; 10 PreprocessedNotEmpty x129; 11 FriInnerLayerCountMismatch x68; 12 LastLayerPolyShapeMismatch x97; 13 QueryDependentLengthExceeded x7315; 14 NonCanonicalFieldElement x777; 15 QueriedValuesCountMismatch x1; 2 ConfigMismatch x256; 3 CommitmentCountMismatch x64; 4 Verify(Fri(FirstLayerCommitmentInvalid)) x892; 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1784; 4 Verify(Fri(ProofOfWork)) x14589; 4 Verify(Merkle(RootMismatch)) x12092; 4 Verify(Merkle(WitnessTooShort)) x1; 4 Verify(OodsNotMatching) x13; 4 Verify(OodsProofOfWork) x832; 7 SampledValuesShapeMismatch x7168; 8 DecommitmentShapeMismatch x64; 9 QueriedValuesShapeMismatch x409 |

#### flips-cairo-log5: wide_fib_cairo_log5 by group

| group | mutants | raw accepted | raw panicked | raw rejected by | sound core |
|---|---:|---:|---:|---|---|
| flip | 23788 | 32 | 200 | Decode(Custom()) x1; Decode(Io(Kind(UnexpectedEof))) x1927; Fri(FirstLayerCommitmentInvalid) x352; Fri(InnerLayerCommitmentInvalid) x32; Fri(LastLayerDegreeInvalid) x1; Fri(ProofOfWork) x184; Merkle(RootMismatch) x19424; OodsNotMatching x1531; OodsProofOfWork x104; panicked at core/fields/m31.rs:82 x1; panicked at core/fields/m31.rs:98 x196; panicked at core/poly/line.rs:147 x3 | 1 Decode(SizeLimit) x4; 10 PreprocessedNotEmpty x16; 11 FriInnerLayerCountMismatch x9; 12 LastLayerPolyShapeMismatch x12; 13 QueryDependentLengthExceeded x842; 14 NonCanonicalFieldElement x2531; 2 ConfigMismatch x32; 3 CommitmentCountMismatch x8; 4 Verify(Fri(FirstLayerCommitmentInvalid)) x316; 4 Verify(Fri(InnerLayerCommitmentInvalid)) x28; 4 Verify(Fri(ProofOfWork)) x1694; 4 Verify(Merkle(RootMismatch)) x17156; 4 Verify(OodsProofOfWork) x104; 7 SampledValuesShapeMismatch x896; 8 DecommitmentShapeMismatch x8; 9 QueriedValuesShapeMismatch x132 |

#### named: wide_fib_small (12 mutants)

| class | mutants | raw accepted | raw panicked | raw rejected by | sound core |
|---|---:|---:|---:|---|---|
| named:wide_fib_small_blowup2 | 1 | 0 | 0 | OodsProofOfWork x1 | 2 ConfigMismatch x1 |
| named:wide_fib_small_blowup2 under its own parameters | 1 | 1 | 0 | - | n/a x1 |
| named:wide_fib_small_fold2 | 1 | 0 | 0 | OodsProofOfWork x1 | 2 ConfigMismatch x1 |
| named:wide_fib_small_fold2 under its own parameters | 1 | 1 | 0 | - | n/a x1 |
| named:wide_fib_small_lastlayer1 | 1 | 0 | 0 | OodsProofOfWork x1 | 2 ConfigMismatch x1 |
| named:wide_fib_small_lastlayer1 under its own parameters | 1 | 1 | 0 | - | n/a x1 |
| named:wide_fib_small_nqueries4 | 1 | 0 | 0 | OodsProofOfWork x1 | 2 ConfigMismatch x1 |
| named:wide_fib_small_nqueries4 under its own parameters | 1 | 1 | 0 | - | n/a x1 |
| named:wide_fib_small_pow0 | 1 | 0 | 0 | OodsProofOfWork x1 | 2 ConfigMismatch x1 |
| named:wide_fib_small_pow0 under its own parameters | 1 | 1 | 0 | - | n/a x1 |
| named:wide_fib_small_unbound | 1 | 0 | 0 | OodsProofOfWork x1 | 4 Verify(OodsProofOfWork) x1 |
| named:wide_fib_small_wrong_stmt_id | 1 | 0 | 0 | OodsProofOfWork x1 | 4 Verify(OodsProofOfWork) x1 |

#### flips-small: wide_fib_small (46560 mutants)

| class | mutants | raw accepted | raw panicked | raw rejected by | sound core |
|---|---:|---:|---:|---|---|
| flip:[commitments] | 832 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x64; OodsProofOfWork x768 | 3 CommitmentCountMismatch x64; 4 Verify(OodsProofOfWork) x768 |
| flip:[config] | 256 | 256 | 0 | - | 2 ConfigMismatch x256 |
| flip:[decommitments] | 2304 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x256; Merkle(RootMismatch) x2048 | 10 PreprocessedNotEmpty x65; 13 QueryDependentLengthExceeded x124; 4 Verify(Merkle(RootMismatch)) x2048; 8 DecommitmentShapeMismatch x64; 9 QueriedValuesShapeMismatch x3 |
| flip:[fri.first_layer.commitment] | 256 | 0 | 0 | Fri(ProofOfWork) x255; Merkle(WitnessTooShort) x1 | 4 Verify(Fri(ProofOfWork)) x255; 4 Verify(Merkle(WitnessTooShort)) x1 |
| flip:[fri.first_layer.decommitment] | 832 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x64; Fri(FirstLayerCommitmentInvalid) x768 | 1 Decode(SizeLimit) x1; 11 FriInnerLayerCountMismatch x4; 13 QueryDependentLengthExceeded x59; 4 Verify(Fri(FirstLayerCommitmentInvalid)) x768 |
| flip:[fri.first_layer.fri_witness] | 192 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x64; Fri(FirstLayerCommitmentInvalid) x128 | 13 QueryDependentLengthExceeded x63; 14 NonCanonicalFieldElement x5; 4 Verify(Fri(FirstLayerCommitmentInvalid)) x124 |
| flip:[fri.inner_layers] | 3008 | 0 | 0 | Decode(Custom()) x2; Decode(Io(Kind(UnexpectedEof))) x446; Fri(InnerLayerCommitmentInvalid) x1792; Fri(ProofOfWork) x768 | 1 Decode(SizeLimit) x8; 11 FriInnerLayerCountMismatch x64; 12 LastLayerPolyShapeMismatch x1; 13 QueryDependentLengthExceeded x371; 14 NonCanonicalFieldElement x12; 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1784; 4 Verify(Fri(ProofOfWork)) x768 |
| flip:[fri.last_layer_poly] | 224 | 0 | 26 | Decode(Custom()) x1; Decode(Io(Kind(UnexpectedEof))) x63; Fri(LastLayerDegreeInvalid) x6; Fri(ProofOfWork) x128; panicked at core/poly/line.rs:147 x26 | 12 LastLayerPolyShapeMismatch x96; 14 NonCanonicalFieldElement x4; 4 Verify(Fri(ProofOfWork)) x124 |
| flip:[fri.proof_of_work] | 64 | 0 | 0 | Fri(ProofOfWork) x64 | 4 Verify(Fri(ProofOfWork)) x64 |
| flip:[oods_proof_of_work] | 64 | 0 | 0 | OodsProofOfWork x64 | 4 Verify(OodsProofOfWork) x64 |
| flip:[queried_values] | 17536 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x7168; Merkle(RootMismatch) x10368 | 10 PreprocessedNotEmpty x64; 13 QueryDependentLengthExceeded x6698; 14 NonCanonicalFieldElement x324; 4 Verify(Merkle(RootMismatch)) x10044; 9 QueriedValuesShapeMismatch x406 |
| flip:[sampled_values] | 20992 | 0 | 394 | Decode(Io(Kind(UnexpectedEof))) x7168; OodsNotMatching x13430; panicked at core/fields/m31.rs:82 x2; panicked at core/fields/m31.rs:98 x392 | 14 NonCanonicalFieldElement x432; 15 QueriedValuesCountMismatch x1; 4 Verify(Fri(ProofOfWork)) x13378; 4 Verify(OodsNotMatching) x13; 7 SampledValuesShapeMismatch x7168 |

#### flips-cairo-log5: wide_fib_cairo_log5 (23788 mutants, one bit per byte, run 47683459779)

| class | mutants | raw accepted | raw panicked | raw rejected by | sound core |
|---|---:|---:|---:|---|---|
| flip:[commitments] | 104 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x8; OodsProofOfWork x96 | 3 CommitmentCountMismatch x8; 4 Verify(OodsProofOfWork) x96 |
| flip:[config] | 32 | 32 | 0 | - | 2 ConfigMismatch x32 |
| flip:[decommitments] | 1312 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x32; Merkle(RootMismatch) x1280 | 10 PreprocessedNotEmpty x8; 13 QueryDependentLengthExceeded x15; 4 Verify(Merkle(RootMismatch)) x1280; 8 DecommitmentShapeMismatch x8; 9 QueriedValuesShapeMismatch x1 |
| flip:[fri.first_layer.commitment] | 32 | 0 | 0 | Fri(ProofOfWork) x32 | 4 Verify(Fri(ProofOfWork)) x32 |
| flip:[fri.first_layer.decommitment] | 72 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x8; Fri(FirstLayerCommitmentInvalid) x64 | 1 Decode(SizeLimit) x1; 11 FriInnerLayerCountMismatch x1; 13 QueryDependentLengthExceeded x6; 4 Verify(Fri(FirstLayerCommitmentInvalid)) x64 |
| flip:[fri.first_layer.fri_witness] | 296 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x8; Fri(FirstLayerCommitmentInvalid) x288 | 13 QueryDependentLengthExceeded x7; 14 NonCanonicalFieldElement x37; 4 Verify(Fri(FirstLayerCommitmentInvalid)) x252 |
| flip:[fri.inner_layers] | 232 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x72; Fri(InnerLayerCommitmentInvalid) x32; Fri(ProofOfWork) x128 | 1 Decode(SizeLimit) x3; 11 FriInnerLayerCountMismatch x8; 13 QueryDependentLengthExceeded x57; 14 NonCanonicalFieldElement x8; 4 Verify(Fri(InnerLayerCommitmentInvalid)) x28; 4 Verify(Fri(ProofOfWork)) x128 |
| flip:[fri.last_layer_poly] | 28 | 0 | 3 | Decode(Custom()) x1; Decode(Io(Kind(UnexpectedEof))) x7; Fri(LastLayerDegreeInvalid) x1; Fri(ProofOfWork) x16; panicked at core/poly/line.rs:147 x3 | 12 LastLayerPolyShapeMismatch x12; 14 NonCanonicalFieldElement x2; 4 Verify(Fri(ProofOfWork)) x14 |
| flip:[fri.proof_of_work] | 8 | 0 | 0 | Fri(ProofOfWork) x8 | 4 Verify(Fri(ProofOfWork)) x8 |
| flip:[oods_proof_of_work] | 8 | 0 | 0 | OodsProofOfWork x8 | 4 Verify(OodsProofOfWork) x8 |
| flip:[queried_values] | 19040 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x896; Merkle(RootMismatch) x18144 | 10 PreprocessedNotEmpty x8; 13 QueryDependentLengthExceeded x757; 14 NonCanonicalFieldElement x2268; 4 Verify(Merkle(RootMismatch)) x15876; 9 QueriedValuesShapeMismatch x131 |
| flip:[sampled_values] | 2624 | 0 | 197 | Decode(Io(Kind(UnexpectedEof))) x896; OodsNotMatching x1531; panicked at core/fields/m31.rs:82 x1; panicked at core/fields/m31.rs:98 x196 | 14 NonCanonicalFieldElement x216; 4 Verify(Fri(ProofOfWork)) x1512; 7 SampledValuesShapeMismatch x896 |

#### flips-cairo-log5: wide_fib_cairo_log5 (190304 mutants, exhaustive, run 47684769381)

| class | mutants | raw accepted | raw panicked | raw rejected by | sound core |
|---|---:|---:|---:|---|---|
| flip:[commitments] | 832 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x64; OodsProofOfWork x768 | 3 CommitmentCountMismatch x64; 4 Verify(OodsProofOfWork) x768 |
| flip:[config] | 256 | 256 | 0 | - | 2 ConfigMismatch x256 |
| flip:[decommitments] | 10496 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x256; Merkle(RootMismatch) x10240 | 10 PreprocessedNotEmpty x64; 13 QueryDependentLengthExceeded x118; 4 Verify(Merkle(RootMismatch)) x10240; 8 DecommitmentShapeMismatch x64; 9 QueriedValuesShapeMismatch x10 |
| flip:[fri.first_layer.commitment] | 256 | 0 | 0 | Fri(ProofOfWork) x256 | 4 Verify(Fri(ProofOfWork)) x256 |
| flip:[fri.first_layer.decommitment] | 576 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x64; Fri(FirstLayerCommitmentInvalid) x512 | 1 Decode(SizeLimit) x6; 11 FriInnerLayerCountMismatch x4; 13 QueryDependentLengthExceeded x54; 4 Verify(Fri(FirstLayerCommitmentInvalid)) x512 |
| flip:[fri.first_layer.fri_witness] | 2368 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x64; Fri(FirstLayerCommitmentInvalid) x2304 | 1 Decode(SizeLimit) x1; 13 QueryDependentLengthExceeded x60; 14 NonCanonicalFieldElement x75; 4 Verify(Fri(FirstLayerCommitmentInvalid)) x2232 |
| flip:[fri.inner_layers] | 1856 | 0 | 0 | Decode(Custom()) x1; Decode(Io(Kind(UnexpectedEof))) x575; Fri(InnerLayerCommitmentInvalid) x256; Fri(ProofOfWork) x1024 | 1 Decode(SizeLimit) x45; 11 FriInnerLayerCountMismatch x64; 13 QueryDependentLengthExceeded x454; 14 NonCanonicalFieldElement x21; 4 Verify(Fri(InnerLayerCommitmentInvalid)) x248; 4 Verify(Fri(ProofOfWork)) x1024 |
| flip:[fri.last_layer_poly] | 224 | 0 | 26 | Decode(Custom()) x1; Decode(Io(Kind(UnexpectedEof))) x63; Fri(LastLayerDegreeInvalid) x6; Fri(ProofOfWork) x128; panicked at core/poly/line.rs:147 x26 | 12 LastLayerPolyShapeMismatch x96; 14 NonCanonicalFieldElement x4; 4 Verify(Fri(ProofOfWork)) x124 |
| flip:[fri.proof_of_work] | 64 | 0 | 0 | Fri(ProofOfWork) x64 | 4 Verify(Fri(ProofOfWork)) x64 |
| flip:[oods_proof_of_work] | 64 | 0 | 0 | OodsProofOfWork x64 | 4 Verify(OodsProofOfWork) x64 |
| flip:[queried_values] | 152320 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x7168; Merkle(RootMismatch) x145152 | 10 PreprocessedNotEmpty x64; 13 QueryDependentLengthExceeded x6270; 14 NonCanonicalFieldElement x4536; 4 Verify(Merkle(RootMismatch)) x140616; 9 QueriedValuesShapeMismatch x834 |
| flip:[sampled_values] | 20992 | 0 | 393 | Decode(Io(Kind(UnexpectedEof))) x7168; OodsNotMatching x13431; panicked at core/fields/m31.rs:82 x1; panicked at core/fields/m31.rs:98 x392 | 14 NonCanonicalFieldElement x432; 4 Verify(Fri(ProofOfWork)) x13392; 7 SampledValuesShapeMismatch x7168 |

# Notes 0.2b: coverage for the sound core

Builder: Opus, branch `t3/widen-rejection-corpus`. Written 6 December 2026. Nothing here was compiled or run: the brief forbids local runs. Every count below is a PREDICTION from reading the pinned upstream source, to be replaced by the figures in the first CI log.

## What was added

- `testkit/src/mutate.rs`
  - `for_each_coverage_mutant`: shape (`shape:`), targeted value (`value:`) and coordinated configuration (`config:`) mutants.
  - `for_each_bit_flip`: every bit of every byte (`flip:`).
  - A label is `<class>` or `<class> | <detail>`. The gap list counts per class.
- `testkit/src/lib.rs`
  - `verify_sound_core`: the third verdict column. It returns `None` ("not available") until the integration step points it at `aten-verifier`.
  - `quietly` and `PANIC_AT` moved here from `tests/corpus.rs` so both test files share them. `limb` moved to `mutate.rs` for the same reason. `corpus.rs` behaves as before.
- `testkit/tests/coverage.rs`
  - `coverage_gap_list`: shape, value and configuration mutants on all four fixtures.
  - `exhaustive_bit_flips_small_log5` and `_small_log8`: exhaustive flips, one test per fixture so they run in parallel. Each prints its time.
  - `saved_panic_reproducers_are_rejected`: every file in `fixtures/crashes/` under every fixture's statement.
  - Each mutant gets three verdicts: upstream, `precheck` then upstream, and sound core. Per fixture and label group, the log prints the counts of each column.
  - `GAPS` asserts the exact gap counts per fixture and class. On drift, the test prints paste-ready rows from the observed counts.
  - When the sound-core hook returns `Some`, the test also fails on any verdict from it other than an ordinary error, and on a rejected fixture.

## Gap list (PREDICTED, replace from the CI log)

These are the classes that `precheck` then upstream accepts (A) or rejects only by an upstream panic (P). Counts are per fixture.

| Class | Fixtures | A | P | Closed by |
|---|---|---|---|---|
| `shape:sampled_values[1] emptied`, `last column removed`, `[1][0] shortened`, `[1][0] lengthened` | all | 0 | 1 each | D5 `decode_checked`: exact vector lengths. The panics are `get_chunk(..).unwrap()` in `sub_tree` and `assert_eq!(mask.len(), N)` in the constraint framework's point evaluator. |
| `shape:queried_values[1]` and `[2]`: `emptied`, `last column removed`, `column added`, `[t][0] shortened`, `[t][0] lengthened` | all | 0 | 1 each | D5 `decode_checked`: exact vector lengths. The panics are the `assert_eq!` calls in `vcs_lifted/verifier.rs`. |
| `shape:decommitments: empty entry appended`, `last entry removed` | all | 0 | 1 each | D5 `decode_checked`: one decommitment per tree. The panic is itertools `zip_eq`. |
| `shape:decommitments[0] witness: 1 digest appended`, `1000 digests appended` | all | 1 each | 0 | D5 `decode_checked` and "every byte covered": the preprocessed tree has height 0, so `MerkleVerifierLifted::verify` returns `Ok` before reading the witness. Its witness must be empty. |
| `shape:fri last_layer_poly log_size = 64` | all | 0 | 1 | D5 `decode_checked`: `log_size` equals `log_last_layer_degree_bound` and `coeffs.len()` equals `1 << log_size`. The panic is the shift overflow at `core/poly/line.rs:146`. |
| `config:pow_bits = 0` | all | 1 | 0 | D1 and D5: the configuration is a program constant and `bind_transcript` mixes it into the channel. |
| `config:n_queries - 1` | all | 0 | 1 | Same as above. |
| `config:n_queries + 1` | small-log5, small-log8, default-log8 | 0 | 1 | Same as above. |
| `config:n_queries + 1` | default-log5 | 1 | 0 | Same as above. The 71st query repeats a position on the 64-position domain. |
| `config:log_blowup_factor + 1` | default-log5, default-log8 | 0 | 1 | Same as above. On the small fixtures the 3 queries stay distinct on the larger domain, so I expect a Merkle error instead. |
| `flip:[fri.last_layer_poly]` | small-log5, small-log8 | 0 | 26 | Same rule as `log_size = 64`. Bits 6 to 31 of `log_size` give a shift of 64 or more. Bits 0 to 5 give a length over the bound, which upstream rejects with an error. |

Reasoning behind the `config:log_blowup_factor + 1` split: NOTES-0.1b recorded 13 release panics, all at `vcs_lifted/verifier.rs:119`. The breakdown that fits that total is:

- `n_queries - 1`: 4
- `n_queries / 2`: 4
- `n_queries + 1`: 3
- `log_blowup_factor + 1`: 2, on the default fixtures only

The coordinated mutants give upstream the same parameters, and upstream never reads `proof.config`, so their verdicts should match the statement-level ones.

## Could not be expressed as a mutant

- For the last-layer polynomial, "shortened" and "emptied" are the same mutant. Every fixture has `log_last_layer_degree_bound = 0`, so a single coefficient. Both labels are kept.
- `n_queries = 0` is left out. Upstream's `draw_queries` loops forever (D1). The program's compile-time assertion covers it.
- Statement binding (D2) cannot be mutated. wide_fibonacci has no public inputs, and the AIR and its column count are fixed.
- `fixtures/crashes/` is not in the repository. The fuzz runs write reproducers there on the CI runner. The test reads whatever the folder holds at run time. With an empty or missing folder it prints `CRASH REPRODUCERS: 0` and passes. To make it bite, commit the reproducers from the fuzz job.
- `bite-check.sh` still runs only `--test corpus`, unchanged. The coverage test has not been shown to bite. Two cheap checks: delete precheck's `config` comparison, and `flip:[config]` becomes 256 accepted on each small fixture. Or run it under `no-merkle`, and the `value:` decommitment classes should show up as accepted gaps. Both are UNVERIFIED.

## UNVERIFIED

All of it: compilation, every count, and the time of the exhaustive flip tests. That is 53,472 flips on small-log5 and 70,368 on small-log8, computed as bytes times 8. If either test takes more than two minutes, switch to one bit per byte in rotation, as the brief says.

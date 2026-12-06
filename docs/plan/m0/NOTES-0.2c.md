# Notes 0.2c: the rejection corpus against the sound core

Builder: Opus, branch `t3/step-02c-rejection-corpus-gate`. Written 6 December 2026. Nothing was compiled or run, as the brief requires. Every count below is a PLACEHOLDER or a PREDICTION until the first CI log fills it.

## What changed

- **One set of fixtures.** The kit reads `tests/fixtures/` (made by `tools/gen-fixture`, transcript bound). Base proofs: `wide_fib_small`, `wide_fib_cairo_log5`, `wide_fib_cairo_defaults`. Named wrong proofs: `_unbound`, `_wrong_stmt_id`, `_pow0`, `_nqueries4`, `_blowup2`, `_fold2`, `_lastlayer1`. `load_fixtures` fails if the folder holds anything else, so a new fixture cannot be skipped.
- **Deleted:** `fixtures/*.proof` and `.json` (eight files, made without `bind_transcript`), the kit's generator `testkit/src/bin/gen-fixtures.rs` with `prove_wide_fib`, the trace generator and test inputs in `wide_fibonacci.rs`, `precheck` and `N_COMMITMENTS`, the `sha2` dependency, and the old gap list (`GAPS`, `known_class`). `fixtures/crashes/` was not present; the fuzz targets still write there.
- **Two columns for every mutant** (`testkit/src/gate.rs`):
  - Raw upstream (`verify_native`): strict bincode decode as before, the channel bound with `aten_verifier::bind_transcript` (statement identifier from `WideFibonacciStatement::id`), then upstream `verify` with no other check. It needs the AIR, and the sound core's component is sealed, so the kit keeps its own copy of the component (upstream's code, unchanged).
  - Sound core (`verify_sound_core`): `aten_verifier::verify_test_small` for the small configuration, `aten_verifier::verify` for the production one. Verdicts are `<error_code> <kind>`, for example `2 ConfigMismatch` or `4 Verify(Fri(ProofOfWork))`.
  - Each verdict is accepted, panicked (with location), or rejected with its kind or code.
- **The gate as assertions.** `gate::run` fails on any `GATE FAILURE` (the sound core accepts a mutant, panics, or rejects the base fixture) and on any `COUNT DRIFT` between the printed class tables and `testkit/tests/expected/<test>.md`. The five expected files hold a placeholder now, so the first run fails and prints the real tables.
- **Tests.** `tests/corpus.rs`: base fixtures accepted, named fixtures rejected (`named`), byte/struct/statement mutants (`corpus`), non-canonical values give `14 NonCanonicalFieldElement` in every container, plus the two raw-oracle checks kept from before. `tests/coverage.rs`: shape/value/config mutants (`coverage`), bit flips (`flips-small`, `flips-cairo-log5`), saved reproducers (gate only, no expected table: the folder depends on the machine's fuzz runs).
- **Labels** are `<class> | <detail>`. Byte-level labels changed to that form (`byte:flip [region] | pos.bit`), so a class is countable.
- **Fuzz.** `verify_strict` now runs the sound core: crash on accepting anything but a base fixture's exact bytes, or on a panic. `verify_native` is raw upstream as above, invariant unchanged.
- **Bite check.** Copies the tracked files (the kit now needs the sound core and `tests/fixtures`), runs `--test corpus --test coverage` in four configurations. See below.

## What the sound core's public surface makes impossible

- A coordinated configuration mutant (`config:` in `coverage`, and `statement:` mutants that change only FRI parameters in `corpus`). The configuration is a constant and `verify` takes none, so there is no such verifier to ask. The sound core column shows `n/a` for these; the raw-upstream column stays as evidence of what the constant prevents.
- Nothing else was missing. `test-params` gives `verify_test_small`; `WideFibonacciStatement::id` and `bind_transcript` give the raw column its binding.

## Bit flips

- `wide_fib_small`: exhaustive, 5,820 x 8 = 46,560 flips.
- `wide_fib_cairo_log5`: one bit per byte in rotation (bit `byte % 8`), 23,788 flips. Exhaustive would be 190,304 flips with two full verifications each. I estimate that well past five minutes from the 70-query verification cost, UNVERIFIED; if the CI time for the rotation run is under 40 seconds, exhaustive fits and the test should switch.

## Bite check: what each break should show

| Configuration | Expected failure | Why |
|---|---|---|
| `no-pow` (FRI PoW check off upstream) | `COUNT DRIFT` | The sound core replays both PoW checks in `check_exact_queried_value_counts` before upstream runs, so its column should not change. Raw upstream's rejections of changed nonces move from `Fri(ProofOfWork)` to later checks. With the transcript bound, no mutant should be accepted. |
| `no-merkle` (trace Merkle check off upstream) | `GATE FAILURE` | The sound core has no Merkle check of its own, so altered decommitment nodes should be accepted. |
| `raw-as-core` (feature `raw-as-core`) | `GATE FAILURE` | Raw upstream ignores the proof's `config` field and reads only the last commitment root, so config-region flips and an extra root are accepted. |

The `no-pow` row is a finding worth knowing: the gate cannot see a broken upstream PoW check, because the sound core does not depend on it.

## Former gap list, by the code that should now reject each class (PREDICTED)

| Former class (NOTES-0.2b) | Predicted sound core verdict |
|---|---|
| `shape:sampled_values[1]` emptied, last column removed, `[1][0]` shortened, lengthened | `7 SampledValuesShapeMismatch` |
| `shape:queried_values[1]`, `[2]`: emptied, last column removed, column added | `9 QueriedValuesShapeMismatch` |
| `shape:queried_values[1][0]`, `[2][0]` shortened, lengthened | `9 QueriedValuesShapeMismatch` (column lengths not uniform) |
| `shape:decommitments: empty entry appended`, `last entry removed` | `8 DecommitmentShapeMismatch` |
| `shape:decommitments[0] witness: 1 digest appended`, `1000 digests appended` | `10 PreprocessedNotEmpty` |
| `shape:fri last_layer_poly log_size = 64` | `12 LastLayerPolyShapeMismatch` |
| `config:` (all) | `n/a`: no such verifier exists |
| `flip:[fri.last_layer_poly]` | `12` for the `log_size` bits, `14` or `4` for coefficient bits |

## Tables

PLACEHOLDER: copied from the CI log in the second commit. The full class tables are `testkit/tests/expected/*.md`.

## For the advisor (files I do not own)

- `.github/workflows/ci.yml` seeds the fuzzers with `cp ../fixtures/*.proof`, which no longer exist. It should copy the three base `.bincode` files from `../tests/fixtures/`, and `-max_len=65536` is below `wide_fib_cairo_defaults` (72,220 bytes). `testkit/fuzz/README.md` has the corrected command.
- `testkit/Cargo.lock` is not updated for the new `aten-verifier` path dependency (no local cargo run). CI runs without `--locked`, so cargo adds it; `sha3 0.11.0` and `keccak 0.2.2` are already in the lock through `stwo`.
- The bite check now runs both test files four times, each including 70,000 bit flips. Its time inside the job's 60-minute limit is UNVERIFIED.

## UNVERIFIED

All of it: compilation, every count, the predicted codes, the timings, and each bite-check expectation.

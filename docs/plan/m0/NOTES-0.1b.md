# Notes 0.1b: test kit

Builder: Opus, branch `t3/add-test-kit`. Written 6 December 2026.

Every figure below comes from command output saved before WSL became unavailable at about 15:16. Anything that still needs a run is marked UNVERIFIED with the command that settles it. From now on the heavy runs happen in GitHub Actions (advisor's instruction), so nothing in this file was produced after that.

## What is in the kit

- `testkit/` is its own workspace on `nightly-2026-01-15`. It depends on `stwo` and `stwo-constraint-framework` at `303c0167b2cfaab57d1e4eb9e22bb76b605a6e28` with `prover` and without `parallel`.
- `testkit/src/wide_fibonacci.rs` is a copy of upstream `crates/examples/src/wide_fibonacci/mod.rs` (component, trace generator, test inputs). I copied it because depending on `stwo-examples` turns on upstream's `parallel` feature through `stwo-constraint-framework`.
- `verify_native(statement, fri_params, proof_bytes)` (`testkit/src/lib.rs`) sets up the verifier like upstream's `test_wide_fib_prove_with_blake`, on the Keccak channel. It wraps the call in `catch_unwind`, so an upstream panic comes back as an `Err` that starts with `upstream panicked:`. It decodes with bincode 1.x fixint little-endian (the same layout as `bincode::serialize`) and rejects trailing bytes. The wire layout is unchanged.
- The statement is `log_n_rows` alone. wide_fibonacci has no public inputs, and its 100 columns are a constant (`FIB_SEQUENCE_LENGTH`).
- `testkit/src/mutate.rs` provides `for_each_mutant`, which builds one mutant at a time and hands it to a callback. The corpus test checks each one and keeps only its label and verdict.
- `testkit/src/bin/gen-fixtures.rs` proves, verifies natively, writes `.proof` and `.json`, and prints whether the bytes match the file already on disk.
- `testkit/fuzz/` holds the cargo-fuzz target and a README with the exact command.

## Fixtures

Generator run: `cargo run --release --bin gen-fixtures` in WSL.

| Name | log_n_rows | FRI params (pow, log blowup, log last layer, queries, fold) | Bytes | Proving time | SHA-256 |
|---|---|---|---|---|---|
| wf-keccak-small-log5 | 5 | 10, 1, 0, 3, 1 | 6,684 | 17 ms | 6d576ccab3f4936cce6591bde51bd900029f974161ecdad1076c2f848041f4b7 |
| wf-keccak-small-log8 | 8 | 10, 1, 0, 3, 1 | 8,796 | 19 ms | d4f833b89be0e22ce7c44e9b60ca760ce89daf0b588ea0a158f013cf3887d168 |
| wf-keccak-default-log5 | 5 | 26, 1, 0, 70, 1 | 23,996 | 9,223 ms | 4910a95977b557b250580b2623efaa7411e3c4e58e6d89844c981fb93dbefd89 |
| wf-keccak-default-log8 | 8 | 26, 1, 0, 70, 1 | 49,788 | 7,266 ms | 87fdba1e7f3d8d8f96e8ee0fa90936679336999879297f51913be629c1bca047 |

The four proofs total 89,264 bytes, well under 2 MB. The "small" row is upstream's `FriParams::test_params()`. The "default" row is the Cairo prover's production `FriParams` (`crates/prover/src/prover.rs`): 26 PoW bits, log blowup 1 (blowup factor 2), 70 queries, last layer degree bound 1, fold step 1.

On determinism: the trace and the Fiat-Shamir channel are deterministic. Without `parallel`, the Keccak grind (`prover/backend/simd/grind.rs:127`) tries nonces 0, 1, 2, ... in order, so it returns the smallest valid one. UNVERIFIED that two runs give identical bytes: I ran the generator only once. Rerun it. Every line should end in `identical to previous file`.

**Not yet decided.** DECISIONS.md D1 says the prover side of every fixture must mix the full configuration into the channel. These fixtures do not: they follow upstream's test exactly, with no mixing. They have to be regenerated once the program's mixing rule (which fields, in what order, plus the statement identifier from D2) is fixed. The oracle needs the same change at the same time.

## Corpus results (debug build, measured)

Command: `cargo test --test corpus -- --nocapture --test-threads 1` (dev profile, dependencies at opt-level 3, overflow checks on). It ran twice with identical counts. That was before the switch to streaming, so the streaming version has not run yet.

| Fixture | Mutants | byte / struct / statement | Accepted | Rejected by an upstream panic |
|---|---|---|---|---|
| wf-keccak-default-log5 | 3,523 | 3,457 / 55 / 11 | 263 | 12 |
| wf-keccak-default-log8 | 3,550 | 3,466 / 73 / 11 | 262 | 7 |
| wf-keccak-small-log5 | 3,438 | 3,360 / 67 / 11 | 262 | 19 |
| wf-keccak-small-log8 | 3,510 | 3,414 / 85 / 11 | 262 | 15 |

The test printed `PROOFS ACCEPTED: 4 of 4`, `MUTANTS CHECKED: 14021 across 4 proofs`, `MUTANTS ACCEPTED: 1049` and `MUTANTS REJECTED BY AN UPSTREAM PANIC: 53`. By subtraction, 12,919 were rejected with an ordinary error. The new test prints that number as `MUTANTS REJECTED BY AN ERROR`.

Release-build corpus run: UNVERIFIED. Run `cargo test --release` in `testkit/`; the counts go to stderr in every run.

## Accepted mutants

All 1,049 accepted mutants fall into the five classes below. The test (`known_class` and `expected_count` in `testkit/tests/corpus.rs`, since the fix round after 213c90f) merges the two config rows into one class. A mutant counts there only if every changed byte lies inside the 32-byte config field. The test asserts the exact count of each class per fixture and fails on any accepted mutant outside the classes. The per-class counts come from the full accepted list in the first run's output. That list was cut off partway through the last fixture (wf-keccak-small-log8), so its 262 is split the same way as the other two small and default-log8 fixtures (256 + 4 + 1 + 1). The class sum 1,024 + 16 + 4 + 4 + 1 = 1,049 matches the printed total.

| Class (label pattern) | Count | Why it is accepted | What the program must check |
|---|---|---|---|
| `byte:flip ... [config]`: any bit of the proof's first 32 bytes | 1,024 (256 per fixture) | `verify` and `CommitmentSchemeVerifier` use the verifier's `PcsConfig`. Nothing in the verification path reads `proof.config`. | Take the configuration from program constants only. Reject a proof whose `config` field is not byte-equal to them, so one proof has one encoding. |
| `struct:config (inside the proof): ...` (n_queries + 1, pow_bits - 1, log_blowup_factor + 1, trace_lifting_log_size + 1) | 16 (4 per fixture) | Same as above. | Same as above. |
| `struct:commitments: extra root inserted before the last` | 4 (1 per fixture) | The caller commits `commitments[0]` and `[1]`, and `verify` reads `commitments.last()` (`core/verifier.rs:75`). A root in between is never read or mixed. | Require exactly 3 commitment roots (preprocessed, trace, composition) for this AIR. Check the exact length of every other vector against the statement before verifying. |
| `statement:pow_bits = 0` | 4 (1 per fixture) | A 0-bit check passes any nonce, and nothing mixes `FriParams` into the channel (`FriParams::mix_into` exists at `core/fri.rs:75`, but `verify` never calls it). A verifier configured more weakly than the prover accepts the stronger proof. | Use the pinned constants only. Mix the full `FriParams` and the statement into the channel before the first commitment, on both prover and verifier (D1, D2). |
| `default-log5: statement:n_queries + 1` | 1 | `n_queries` is not in the transcript. With 70 queries on a 64-position domain (log_n_rows 5 plus log blowup 1), the 71st query landed on a position already drawn, so the deduplicated query set did not change. | Same as above: bind `n_queries` into the channel, and take it from constants. |

The other statement-level mutants were rejected: log_n_rows ± 1, n_queries − 1 and / 2, pow_bits − 1 and / 2, log_blowup_factor + 1, fold_step + 1 and log_last_layer_degree_bound + 1. But n_queries ± 1, n_queries / 2 and log_blowup_factor + 1 were rejected only by an upstream panic (next section), not by a clean error.

The decoder rejects trailing bytes. `plain_bincode_ignores_trailing_bytes` shows why: plain `bincode::deserialize` accepts a proof with 8 zero bytes appended. **Program check:** decode strictly (fixint, little endian, reject trailing bytes) and reject any M31 word at or above P = 2^31 − 1 before verifying. The decoder accepts any u32 for a field element.

## Upstream panics

All 53 panics came from the debug run. Locations are from the panic hook, and I read each line at the pinned commit to decide release behaviour.

| Location | Code | Triggered by | Count | Also in a release build? |
|---|---|---|---|---|
| `core/fields/m31.rs:98` | `impl Sub for M31`: `self.0 + P - rhs.0` | Bit 7 of the top byte of a `sampled_values` word flipped, giving a non-canonical M31 of 2^31 or more | 36 | Not as a panic in the default release profile: plain `+` wraps when overflow checks are off. The verdict on those inputs in release is UNVERIFIED. If the program's profile sets `overflow-checks = true`, it panics on chain too. |
| `core/fields/m31.rs:82` | `impl Add for M31`: `self.0 + rhs.0` | `sampled_values[2][0][0]` written as `x + P` (non-canonical) | 4 | Same as above. |
| `core/vcs_lifted/verifier.rs:119` | `assert_eq!(values.len(), query_positions.len())` | The verifier's `n_queries` or `log_blowup_factor` differs from the prover's (n_queries ± 1, / 2, log_blowup_factor + 1) | 13 | Yes. `assert_eq!` is not compiled out in release. The `assert_eq!` on line 117 and the `zip_eq` calls nearby behave the same way. |

Found outside the corpus:

- **`n_queries = 0` in the verifier's config never terminates.** `draw_queries` (`core/queries.rs:11`) pushes a position before comparing the count with `n_queries`, so it never sees 0 and keeps allocating. Under a 1.8 GB cap it aborted with `memory allocation of 2147483648 bytes failed`. It sat in the same test binary as the corpus test, so it is the likely cause of the 3.3 GB the advisor saw before WSL failed. `n_queries` comes from the verifier's config, not from the proof, so the fix is a pinned constant greater than 0. The case is left out of `oracle_does_not_panic_on_hostile_statement_or_parameters`, with a comment.
- `log_n_rows = 0`, `log_blowup_factor = 0` and `fold_step = 0` returned under the cap without hanging. The process aborted on `n_queries = 0` before the test's asserts ran, so whether each returned an error, and how `pow_bits = u32::MAX` behaves, is UNVERIFIED.
- `log_n_rows = 31` and `u32::MAX` are left out because they have not been run under a cap. UNVERIFIED.

On chain, a panic aborts the transaction, which rejects the proof (D1 row 5). Validating shapes and M31 ranges up front, as in the table above, keeps all three locations out of reach.

## Bite check

UNVERIFIED: not run, because WSL went down first. The plan:

1. Copy the pinned upstream into a scratch directory.
2. In `crates/stwo/src/core/pcs/verifier.rs`, `verify_values`, replace `.collect::<Result<(), _>>()?;` after the decommitment checks with `let _ = ....collect::<Result<(), _>>();`. This ignores every trace-tree Merkle check.
3. Run `cargo test --release --test corpus --config 'patch."https://github.com/starkware-libs/proving".stwo.path="<copy>/crates/stwo"' --config 'patch."https://github.com/starkware-libs/proving".stwo-constraint-framework.path="<copy>/crates/constraint-framework"'`.
4. Expected result: `every_mutant_is_rejected` fails with `UNEXPLAINED ACCEPTED` lines for `struct:decommitments[1] node 0 changed`, `... last node changed` and `... extra node appended`. Hash witnesses are never mixed into the channel, so the Merkle check is the only thing that catches them.

The patch lives only in the scratch copy, so nothing reaches the commit.

Disabling the FRI proof-of-work check would not bite. The nonce is mixed into the channel right after the check (`core/fri.rs:347`), so a changed nonce moves the query positions and the Merkle checks reject it anyway.

## Fuzz run

UNVERIFIED: the target (`testkit/fuzz/fuzz_targets/verify_native.rs`) has never been compiled or run. The command is in `testkit/fuzz/README.md`. It runs 600 s with `-rss_limit_mb=1024`, `-fork=1 -ignore_crashes=1`, and writes crashing inputs to `fixtures/crashes/`. The target fails on any upstream panic, and on any accepted input that differs from a fixture outside its 32-byte `config` field.

## CI results at 8ca4da5 (advisor's GitHub Actions run, 16 GB runner)

- `cargo test --release` in `testkit/` passed. It printed: PROOFS ACCEPTED 4 of 4; MUTANTS CHECKED 14021; ACCEPTED 1049, all in the five known classes; REJECTED BY AN ERROR 12959; REJECTED BY AN UPSTREAM PANIC 13. All 13 panics are the `assert_eq!` at `vcs_lifted/verifier.rs:119`.
- This settles the release question. The two `m31.rs` overflows do not panic in a release build, and those 40 mutants are rejected with an ordinary error (12,919 + 40 = 12,959).
- Fuzz, empty corpus, 600 s: 1,165,901 runs, no crash, coverage 856. It never got past decoding.
- Fuzz, seeded with the fixtures: it crashed after about 250 runs on the known `m31.rs:98` overflow. cargo-fuzz builds with overflow checks, and libfuzzer-sys aborts on any panic, even one that `verify_native` catches.

## Changes after that run (commit after 8ca4da5)

- Both fuzz targets now replace libfuzzer-sys's panic hook on the first input (`fuzz/fuzz_targets/common.rs`). A caught panic counts as a rejection, and each distinct location is printed once. The only crash left is a wrong acceptance, and it aborts explicitly.
- `precheck` (`testkit/src/lib.rs`) holds the D1 checks that work on bytes alone, for the program builder to copy:
  - strict decode with no trailing bytes;
  - `config` field equal to `pcs_config(statement, fri_params)`;
  - exactly 3 commitment roots;
  - every M31 below P, across queried values, sampled values, FRI witnesses and last-layer coefficients.

  Because the config field is compared with the verifier's own parameters, `precheck` also rejects the statement-level mutants.
- New test `every_mutant_is_rejected_with_precheck`: with `precheck` in front of the oracle, no mutant may be accepted. New fuzz target `verify_strict`: accepted bytes must equal a fixture exactly. Neither has run yet: UNVERIFIED.
- `testkit/scripts/bite-check.sh` replaces the manual bite check above. It clones upstream at the pinned commit and makes two copies:
  - one with the FRI proof-of-work check disabled (`if false && ...` in `core/fri.rs`);
  - one with the trace-tree Merkle checks ignored (`.unwrap_or(())` in `core/pcs/verifier.rs`).

  It runs the corpus test against the clean copy and each patched copy through `--config patch...`. It exits 0 only if the clean copy passes and each patched copy fails by accepting mutants, and it prints the classes that caught each patch. Not run yet: UNVERIFIED.
- Expected catches:
  - The proof-of-work patch should be caught by `statement:pow_bits - 1` and `pow_bits / 2`. Nothing mixes `pow_bits` into the channel, so only the nonce check notices them.
  - The Merkle patch should be caught by `struct:decommitments[t] ...` and by byte flips in `[decommitments]`.

## CI results at 213c90f (advisor's GitHub Actions run)

- **Corpus:** 4 of 4 proofs accepted. 14,021 mutants checked: 1,049 accepted (the five known classes), 12,959 rejected by an error, 13 rejected by an upstream panic.
- **With precheck:** 14,021 checked. 3,500 rejected by precheck, 10,521 rejected by an error after precheck, 0 panics after precheck, none accepted.
- **Fuzz, seeded, 601 s each:** `verify_native` made 219,263 runs and `verify_strict` 221,538 runs. Neither made a wrong acceptance, and the panic hook worked.
- **Bite check:**
  - The clean copy passes.
  - `no-pow` fails on `statement:pow_bits - 1` and `pow_bits / 2`, 4 each.
  - `no-merkle` fails on 880 decommitment bit flips, 30 zeroed ranges and the structural decommitment mutants.

**New upstream panic at `core/poly/line.rs:146`.** Both fuzz targets found it, including after precheck. It is in `LinePoly::len`: `debug_assert_eq!(self.coeffs.len(), 1 << self.log_size)`.
- `log_size` is deserialized separately from `coeffs`, so a proof can claim a last-layer size that does not match its coefficients.
- Column 9 is the `debug_assert_eq!` itself, which is compiled out in release.
- Column 45 is the shift `1 << self.log_size`. It panics under overflow checks when `log_size` is 64 or more, which includes release builds with `overflow-checks = true`.
- What the program must check: `log_size` equals `fri_params.log_last_layer_degree_bound`, and `coeffs.len()` equals `1 << log_size`. This is part of precheck shape validation, which is deferred to the next step with Astra's finding 1.

## Fix round after 213c90f (Astra review on main: REVIEW-0.1b-testkit.astra.md)

- **Exact allowlist (Astra 4).** See "Accepted mutants" above. Per fixture the expected counts are: 260 config-only (256 bit flips + 4 structural), 1 extra root, 1 `pow_bits = 0`, and 1 `n_queries + 1` on wf-keccak-default-log5 only.
- **Direct precheck tests (Astra 3).** `precheck_rejects_non_canonical_values_in_every_container` sets each limb to P, then to u32::MAX, in the first element of:
  - sampled values;
  - queried values;
  - the FRI first-layer witness;
  - the first inner-layer witness;
  - the last-layer coefficients.

  It requires precheck's own non-canonical error for each, and fails if no fixture has a given container. The strict corpus test now also asserts 0 panics after precheck.
- **Fuzz reproducers and overflow checks (Astra 5).** The first time the fuzz hook sees a panic location, it saves the input as `fixtures/crashes/panic-<file>-<line>.bin`. `overflow-checks = true` is now set in the release profiles of `testkit/Cargo.toml` and `testkit/fuzz/Cargo.toml`. Expected effect on the corpus: about 40 mutants with non-canonical sampled values move from "rejected by an error" to "rejected by an upstream panic" at `m31.rs:82` and `:98`. Accepted counts do not change. UNVERIFIED until CI runs.
- **Memory warnings (Astra 7).** `bite-check.sh` runs `cargo test -j 2`, and the fuzz README uses `CARGO_BUILD_JOBS=2`. Both start with a note that they are for CI or a machine with more than 8 GB.
- **Acceptance comment (Astra 6).** Both fuzz targets now say why a byte-different accepted proof is treated as a finding, and that this changes once the statement has public inputs.
- **Deferred to the next brief, as the advisor directed:** precheck shape validation (Astra 1, which also covers `line.rs:146`), coordinated configuration mutants (Astra 2), and the wider targeted mutation coverage.

## Against DECISIONS.md D1 (main at 488b435)

The findings agree with every row. Three corrections:

1. Row 1 cites `core/proof.rs:75` (`config: _`) as the reason the config is never read. That line is in `size_breakdown_estimate`, a size report. The real evidence is that `verify` and `CommitmentSchemeVerifier::{commit, verify_values}` read `commitment_scheme.config` / `self.config` and never `proof.config`. The conclusion stands.
2. Row 2 says "fewer queries are not noticed by the transcript". That is true of the transcript, but in the run fewer queries were never accepted. All three cases (n_queries − 1 and / 2 on every fixture) were rejected by the `assert_eq!` panic at `vcs_lifted/verifier.rs:119`. The one accepted query mutant was n_queries + 1, on the 64-position domain.
3. Row 5 says the `m31.rs` overflow happens "in debug builds". The run found two lines (`m31.rs:82` in `add` and `m31.rs:98` in `sub`). Whether release builds reject those inputs cleanly is UNVERIFIED. Release does not panic there unless the profile enables overflow checks.

Two things D1 does not cover yet: the `n_queries = 0` loop in `draw_queries` (pin `n_queries > 0`), and the fact that the existing fixtures do not mix the configuration into the channel. They will need regenerating under the D1 rule.

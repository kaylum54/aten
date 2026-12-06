# Review E: the sound core (GPT Astra, read-only)

Reviewed on 6 December 2026 by source inspection only, branch `t3/s-two-vm-spike` at `4ad21e3`. Fixes are tracked in `NOTES-0.2.md`.

Reviewed `t3/s-two-vm-spike` at `4ad21e3`, against initial `main` at `36c22a3`. No files changed. Findings below are source-derived; runtime reproductions are **UNVERIFIED**.

1. **Severity 1: callers can mint a verdict under another AIR’s identifier.** [statement.rs:198](../../../crates/aten-verifier/src/statement.rs:198), [lib.rs:263](../../../crates/aten-verifier/src/lib.rs:263). **Steps:** implement public `Statement` with weaker constraints, retain the target’s shape/configuration, return its `id()`, and generate a proof using that identifier. **Expected:** callers cannot impersonate a registered statement. **Actual:** verification trusts the supplied component and identifier independently, then returns a `Verdict` bearing the target identifier. The two AIRs have identical transcript prefixes without a hash collision. This affects the public library API; the current program constructs its own concrete statement.

2. **Severity 2: prevalidation still permits allocations exceeding the entire SBF heap.** [decode.rs:129](../../../crates/aten-verifier/src/decode.rs:129), [decode.rs:201](../../../crates/aten-verifier/src/decode.rs:201). **Steps:** in `wide_fib_cairo_log5`, replace the zero column count at byte 152 with 12,000 and insert 12,000 empty-vector encodings. **Expected:** reject the impossible shape before allocation. **Actual:** the 119,788-byte input passes the 162,304-byte cap and byte-footprint walk; deserialization requests 288,000 bytes for the column vector alone, exceeding the 262,144-byte heap before shape checks. These sizes were computed from the committed fixture and source. The transaction aborts instead of returning the specified error.

3. **Severity 2: profiling still reaches the known query-count panic after checked decoding.** [profile.rs:202](../../../programs/aten-profile/src/profile.rs:202). **Steps:** remove the last value from every queried column in trees 1 and 2 of a valid proof; invoke its matching profiling instruction. **Expected:** ordinary query-count rejection. **Actual:** uniform, bounded lengths pass `decode_checked`; profiling omits the production path’s exact-count check and reaches upstream `vcs_lifted/verifier.rs:119`. The assertion aborts. Profiling cannot return a successful verdict, so this is a rejection-path defect.

4. **Severity 3: production/test feature isolation is unenforced.** [aten-profile/Cargo.toml:18](../../../programs/aten-profile/Cargo.toml:18). **Steps:** build both workspace programs together. **Expected:** `aten` cannot acquire `test-params`. **Actual:** the profiler enables it on their shared normal dependency, allowing Cargo feature unification to expose the weak verification helpers to `aten`. No compile-time prohibition exists. The current handler still calls the production verifier, so this alone does not demonstrate false-proof acceptance.

5. **Severity 3: the bite record does not cover every decoder rule.** [decode.rs:254](../../../crates/aten-verifier/src/decode.rs:254), [aten_vm.rs:957](../../../tests/vm-tests/tests/aten_vm.rs:957). **Steps:** independently delete the trace-witness upper bound, FRI hash-witness bounds, or inner-layer FRI-witness bound. **Expected:** a targeted decoder test fails for each deletion. **Actual:** no corresponding oversized-container cases or bite records exist; code-13 coverage exercises queried values and the first FRI value witness. Later upstream rejection can conceal missing decoder checks. All-tests-still-pass outcomes require mutation runs and remain **UNVERIFIED**.

For the built-in statement, domain/configuration/identifier mixing matches the prover, and the replay matches upstream’s channel operations. I found no unchecked accepted-proof bytes on that path: upstream enforces exact witness consumption. The listed panic sites are guarded in production verification; no production `catch_unwind` rejection path exists.

The program reads proof data without persistent state and returns success only after full verification, logging all verdict identifiers. The allocator still assumes sufficient mapped heap; smaller frames fail by VM fault. VM rejection tests now require exact errors and a successful baseline, closing the earlier CU-exhaustion false positive.

Skipped: builds, tests, fuzzing, exploit execution and runtime measurements, as requested. Validate the reproductions and independent rule deletions under the repository memory cap; soundness approval remains open.


# Re-review E2: the fix round (GPT Astra, read-only)

Reviewed on 6 December 2026 by source inspection only, commits `9ad2471` and `f3a33c7`.

Reviewed `t3/s-two-vm-spike`, `4ad21e3..f3a33c7`, including both fix commits. No files changed; checkout stayed on `main`. References below use `f3a33c7` line numbers.

- **Severity 2; finding 2 partly fixed: bounded witnesses still exceed the heap.** [decode.rs:279](../../../crates/aten-verifier/src/decode.rs:279), [decode.rs:311](../../../crates/aten-verifier/src/decode.rs:311). **Steps:** take `wide_fib_cairo_defaults`, replace the first FRI hash witness with 1,540 zero hashes and inner-layer witness `i` with `140 × (10−i)` hashes, preserving everything else; invoke `[10]`. **Expected:** ordinary rejection. **Actual, source-derived:** every length passes the walker. Computed from the fixture, serialization becomes **346,908 bytes**, below its **392,704-byte cap**, while those hash vectors alone require **291,200 bytes**, exceeding the **262,144-byte heap** before verification. The original 12,000-column case is fixed by the exact check at [decode.rs:182](../../../crates/aten-verifier/src/decode.rs:182).

- **Severity 2; residual profiler allocation bypass.** [profile.rs:82](../../../programs/aten-profile/src/profile.rs:82). **Steps:** submit the original 12,000-empty-column mutation of `wide_fib_cairo_log5` to profiling instruction `[3,5]`. **Expected:** `Custom(7)` before allocation. **Actual, source-derived:** raw bincode runs before the walker and requests **288,000 bytes** for the column vector alone, causing heap exhaustion. Neither the proof cap nor the new validation protects this first decode. No verdict is produced.

- **Severity 3; newly public count checker panics on unchecked structure.** [lib.rs:194](../../../crates/aten-verifier/src/lib.rs:194). **Steps:** enable `test-params`, decode a valid fixture, clear `proof.commitments.0`, then call public `check_exact_queried_value_counts` with its matching statement ID/configuration/shape. **Expected:** rejection from the public validation helper. **Actual:** `[..shape.n_trees−1]` panics. Current production callers validate first, so this affects the newly exposed helper.

**Finding 1: fixed.** [statement.rs:240](../../../crates/aten-verifier/src/statement.rs:240), [lib.rs:293](../../../crates/aten-verifier/src/lib.rs:293). No safe public route found to a verdict under caller-chosen constraints. Re-exports, generic bounds and trait objects do not bypass sealing; `Clone`/`Copy` preserve existing values, and there is no `Default` or deserialization constructor for `Verdict`. Test verifiers retain the sealed AIR and record their distinct configuration ID. Nothing in the listed surface enables verdict forgery; the public count helper needs the qualification above.

**Finding 3: fixed.** [profile.rs:97](../../../programs/aten-profile/src/profile.rs:97) calls the same exact-count implementation as production before upstream verification. Uniformly shortened queried columns now reach error 15. The separate raw-decode problem remains.

**Finding 4: fixed.** [program lib.rs:11](../../../programs/aten/src/lib.rs:11) rejects unified `test-params` at compile time. Building both programs together intentionally fails; the existing CI script builds them separately.

**Finding 5: fixed by inspection.** [decode.rs:690](../../../crates/aten-verifier/src/decode.rs:690) directly asserts error 13 for each previously missing witness bound; corresponding VM cases are present. [NOTES-0.2.md:130](../../../docs/plan/m0/NOTES-0.2.md:130) records independent deletions and failures. These tests do not cover combined, individually permitted allocations.

**Walker audit:** against upstream `303c0167`, no unchecked length prefix, field-start disagreement, or reachable 32-/64-bit `usize` overflow was found for the sealed configurations and concrete Keccak hash types. Nested vector prefixes are checked before allocation; casts follow bounds, cursor arithmetic is checked, and shifts use pinned parameters. Returned offsets correctly identify region starts, including vector prefixes; independent fixture parsing reached exact EOF. However, [decode.rs:371](../../../crates/aten-verifier/src/decode.rs:371) assumes `size_of::<H::Hash>()` equals its serialized width: this conclusion does not extend to arbitrary public generic hash implementations. As the sole D5 boundary, the walker still lacks allocation-budget protection.

**UNVERIFIED:** runtime reproductions, compile-fail execution and recorded mutation results were not rerun. Confirm the reported failures with capped host/VM tests; ordinary-error rejection remains incomplete.


# Re-review E3: the second fix round (GPT Astra, read-only)

Reviewed on 6 December 2026 by source inspection only, `f3a33c7..b33c6e3`. Item 1 (the heap bound of the whole verifier is measured, not proved) and item 5 (the budget also limits native verification) are accepted limits of the one-transaction path, recorded in `DECISIONS.md` D7.

Reviewed `t3/s-two-vm-spike`, `f3a33c7..b33c6e3`. No files changed; checkout stayed on `main`. References use `b33c6e3` line numbers.

1. **Allocation budget: partly fixed.** [decode.rs:82](../../../crates/aten-verifier/src/decode.rs:82) uses checked multiplication/addition and accounts for every decoded vector, including nested `Vec` headers and FRI-layer structures. The pinned serde implementation preallocates these bounded lengths exactly. The E2 combined-witness case is rejected before deserialization.
   **The whole-verifier heap bound remains UNVERIFIED.** [decode.rs:33](../../../crates/aten-verifier/src/decode.rs:33) extrapolates from one statement/transcript. Upstream allocates query-dependent rows/maps, a depth-dependent FRI-verifier vector, and copies variable-length witnesses; allocator padding and fragmentation also sit outside the sum. The measured `+106,072` is not established as an input-independent upper bound. I did **not** establish an under-budget OOM reproducer.

2. **Profiler ordering: fixed.** [profile.rs:86](../../../programs/aten-profile/src/profile.rs:86) completes the walk before raw bincode at line 90. Both E2 allocation reproducers now encounter validation first.

3. **Count-checker indexing: fixed.** [lib.rs:196](../../../crates/aten-verifier/src/lib.rs:196) validates commitment count before slicing/indexing and validates queried-tree count. Clearing commitments returns `CommitmentCountMismatch`; the reported E2 panic is closed.

4. **Keccak constraint: fixed.** [decode.rs:469](../../../crates/aten-verifier/src/decode.rs:469) requires `Hash = Keccak256Hash`; [line 51](../../../crates/aten-verifier/src/decode.rs:51) asserts hash width and concrete container sizes. Callers use the fixed wire width.

5. **Severity 2, new native-verification regression.** [decode.rs:100](../../../crates/aten-verifier/src/decode.rs:100) applies the SBF budget unconditionally, including host `verify`.
   **Steps:** generate a valid default-configuration size-15 proof and call native `verify` with `WideFibonacciStatement::new(15)`.
   **Expected:** full verification for this accepted statement size. **Actual:** valid proofs exceeding the cap return `AllocBudgetExceeded`; the builder records such a proof in [NOTES-0.2.md:116](../../../docs/plan/m0/NOTES-0.2.md:116). The API still advertises sizes through 20. The SBF restriction is documented, but it also removes native support.

Skipped builds, tests and runtime reproductions. Heap safety across admitted shapes and the recorded valid-proof measurements remain **UNVERIFIED**; check with capped VM shape sweeps and native verification of the size-15 fixture.

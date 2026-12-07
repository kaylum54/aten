# Review H: proof upload in the program

Reviewer: GPT Astra, read-only, 7 December 2026. Branch `t3/proof-upload-program` at `f878d45` against `main`. Line numbers are those of `f878d45`. Local paths removed.

Advisor's handling: the two severity 2 findings are decided in `DECISIONS.md` D10 (fresh address per upload; the two verdict log lines made distinct). The test gaps went to a fix round for the sub builder. `NOTES-0.3b.md` was written after the reviewed commit.

Reviewed `t3/proof-upload-program@f878d45` against `main`. No files changed. No false-proof acceptance or stranger-authority bypass found by inspection.

- **Severity 2: reused addresses accept stale authorisations** ([program:160](../../../programs/aten/src/lib.rs), [program:186](../../../programs/aten/src/lib.rs)).
  Steps: retain an unsent signed Write or Close; close the buffer; recreate that address with the same authority; submit the retained transaction before its blockhash expires.
  Expected: authorisation applies only to the original upload. Actual: it can overwrite or close the replacement upload, including transferring its new rent. This is the documented address-reuse limitation; fresh addresses avoid it.

- **Severity 2: verdict logs cannot establish that sealing occurred** ([program:133](../../../programs/aten/src/lib.rs), [program:246](../../../programs/aten/src/lib.rs)).
  Steps: call VerifyRaw on valid proof bytes in an externally owned account and feed its verdict log to a client identifying sealed verdicts by that log.
  Expected: raw verification is distinguishable. Actual: the verdict line is identical to VerifySealed's, without instruction kind or buffer identity. Full verification still runs. This follows the brief's shared-log requirement, but contradicts the requested log-level distinction.

- **Severity 3: full close zeroing lacks a regression test** ([program:187](../../../programs/aten/src/lib.rs)).
  Steps: weaken `bytes.fill(0)` to clear only the tag. Expected: upload tests fail. Actual by inspection: tests observe account deletion or `BadTag`, so remaining bytes escape detection.
  Missing test: Close followed by funding the same account in the same transaction; assert every retained byte is zero. Current implementation correctly clears everything.

- **Severity 3: checked close arithmetic lacks a regression test** ([program:191](../../../programs/aten/src/lib.rs)).
  Steps: replace checked addition with ordinary addition. Expected: upload tests fail. Actual by inspection: no recipient approaches overflow.
  Missing test: inject a recipient near `u64::MAX`; assert `ArithmeticOverflow` and unchanged balances/data.

Other answers, in question order:

1. All five buffer handlers check ownership; VerifyRaw intentionally accepts arbitrary ownership. Required signatures are checked. `buffer == authority` and `authority == recipient` introduce no bypass; `buffer == recipient` is rejected. Extra duplicate accounts fail cardinality checks. Existing non-buffer tags fail library validation. There are no explicit executable, rent-exemption or positive-lamport checks.
2. Init requires the buffer's signature in the current transaction, including after creation in an earlier transaction. The tests cover that case. Recreation has the limitation above.
3. Close clears all bytes and checks credit arithmetic. Funding it afterward cannot restore the old tag or proof. One-call VerifySealed has no inter-instruction window for another transaction to close it.
4. VerifySealed verifies the exact returned proof slice and compares its computed hash with the stored hash before logging. No current instruction provides a route to forge a Sealed header without hashing.
5. Error families do not collide; both missing-signature checks intentionally use 201. No new reachable unchecked offset arithmetic, slicing panic or successful verification bypass found.
6. The 21 upload tests also omit exact-code coverage for mappings **101, 102, 104, 105 and 110** ([program:39](../../../programs/aten/src/lib.rs)). Missing cases include invalid lengths/version/state and overflowing/out-of-bounds writes. The required `NOTES-0.3b.md` is absent.

UNVERIFIED: no tests or mutations run; predicted surviving mutations need bite checks. Executable, rent-paying, zero-lamport and revival arrangements need VM cases.
The verification tests use a **5,000,000-CU emulator allowance**; green CI does not establish operation within the documented 1,400,000-CU transaction limit.

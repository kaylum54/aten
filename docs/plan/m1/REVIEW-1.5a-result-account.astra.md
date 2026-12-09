# Review N: version 2 Cairo result account (step 1.5a)

Reviewer: Astra (read-only), on t3/m1-vstate at 73bde6d.

Reviewed `t3/m1-vstate@73bde6d` against `origin/main`. No currently reachable false-acceptance or unauthorized-close path found. Two findings concern consumer guidance.

1. **Severity 2: proof-hash replay tracking permits repeated actions.** [READING-A-VERDICT.md:91](docs/READING-A-VERDICT.md:91).
   **Steps:** follow the permitted `proof_hash` tracking option; consume proof P authorizing `(user, nonce, action)`; submit another valid proof P′ for the same statement, using another qualifying proof-of-work nonce and regenerated openings.
   **Expected:** the application nonce is already consumed, so reject.
   **Actual:** P′ has a different proof hash and passes a proof-hash-only spent set. The verifier checks nonce validity, not canonical uniqueness. Embedding an application nonce does not consume it. Require atomic consumption of an application action ID/nonce; `statement_id` suffices only when it uniquely identifies that action. Two-proof execution is **UNVERIFIED**; confirm with two proofs and a consumer replay test.

2. **Severity 2: pinning identifiers does not prevent silent verifier upgrades.** [READING-A-VERDICT.md:90](docs/READING-A-VERDICT.md:90).
   **Steps:** pin Aten’s program ID and configuration ID; upgrade Aten while retaining both identifiers but changing verification or configuration semantics; submit a record with matching fields.
   **Expected under the guide’s claim:** the changed verifier cannot pass silently.
   **Actual:** every illustrated comparison still passes. Consumers must explicitly trust the upgrade authority/policy or an immutable deployment. Upgrade execution is **UNVERIFIED**; a local upgrade test would confirm it.

**Binding deviation:** [cairo.rs:105](crates/aten-vstate/src/cairo.rs:105) accepts zeroed bytes, `n_steps=1`, arbitrary `Binding` and arbitrary hashes, then writes Accepted without verification. This is a future integration hazard; there is no program caller today. I recommend requiring `Verdict` plus buffer before step 1.5. That catches an omitted acceptance gate and substitution of instruction-supplied proof/statement/config IDs. A written rule alone catches neither mechanically.

`Verdict` still does not authenticate its source bytes or prove Cairo verification: `accepted()` currently reads v1. It also cannot bind independently supplied program/output hashes. Step 1.5 must authenticate the source state and sealed buffer, require final verification success, match buffer address and sealed proof hash, derive statement/config/program/output identifiers from that same verified claim, authenticate the result creator, and propagate errors.

The remaining requested checks:
- **Forgery:** v1 remains version 1 even at length 238 with arbitrary bytes at `174..238`; the Cairo reader rejects it. No resize/reallocation handler exists. The writer’s zero check rejects an existing v1 header, including InProgress. Ownership cannot be transferred with forged nonzero data under [Solana’s account rules](https://solana.com/developers/docs/core/accounts/account-structure).
- **Close/re-create:** [close_state](programs/aten/src/state.rs:168) clears every byte while retaining owner and allocation. Refunding preserves zeroes; System CreateAccount cannot recreate that still-allocated account in the same transaction under [Agave’s allocation checks](https://raw.githubusercontent.com/anza-xyz/agave/v4.4.2/programs/system/src/system_processor.rs). Zero checks enforce one write per initialized lifetime, not permanent uniqueness of an address.
- **Reader edges:** with matching owner and a valid available prefix, lengths `0..9`, `173`, `174`, `237`, `239` return `BadLength`. Wrong tag/version can take precedence once readable. At length 238, statuses `0/3/255` return `BadStatus`, `1` returns `NotAccepted`, and `2` proceeds. Zero steps returns `BadStepCount`; unequal counters return `BadNextStep`. No indexing panic found. The reader validates counters structurally, matching the guide.
- **Property test:** [spec_is_valid_v2](crates/aten-vstate/tests/cairo_record.rs:332) repeats the implementation’s acceptance predicate and constants. Checking length earlier changes no boolean result. It exercises parsing and field extraction, but is not independent evidence of provenance or verification.
- **Compatibility/funds:** v1 `header`/`accepted`, execution handlers and CLI reader refuse v2 before interpreting its body. `can_close` intentionally permits v2; the handler additionally requires Aten ownership and the recorded creator’s signature. Duplicate writes return `NotZeroed`.
- **Scope/guide:** only the four listed files changed. Owner and claim comparison guidance is sound; no endorsement language found. The opening description presents future Cairo integration as current behavior.

Skipped: builds, tests, mutations, VM runs and independent CI/artifact verification; those results remain **UNVERIFIED**. No files changed.
Open risk: step 1.5 must establish writer provenance; consumer replay and upgrade policies need the corrections above.

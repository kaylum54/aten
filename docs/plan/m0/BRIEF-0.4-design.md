# Brief 0.4-design: how to split one verification across transactions

BRIEF FOR: sub builder (Opus)
Read first: `AGENTS.md`, `ROADMAP.md`, `docs/plan/m0/DECISIONS.md`, `docs/plan/m0/FACTS.md`, `docs/plan/m0/SPIKE-0.1.md`, `docs/plan/m0/NOTES-0.3a.md`.

## Goal

A design document, no code. A full-strength proof costs about 11M compute units to verify and one transaction has 1.4M, so verification has to run as several steps that share state in an account. Work out how, from the upstream source, so the main builder can implement step 0.4 without discovering the hard parts halfway.

## Rules for this step

- You own `docs/plan/m0/DESIGN-0.4-split.md` and nothing else. At most 250 lines.
- Run nothing. Read only.
- Upstream `stwo` at the pinned commit is checked out for reading at a local reference checkout (`_ref/proving-ref` beside the repo). The sound core in progress is on branch `t3/s-two-vm-spike` (read it with `git show t3/s-two-vm-spike:<path>`; do not switch branches).
- Every claim about upstream carries a file and line. Anything you could not confirm from source is marked UNVERIFIED with how to check it.
- AGENTS.md forbids editing upstream verifier logic without a recorded decision. If the design needs that, say exactly which lines and why, as an option for the advisor to decide.

## Questions the document must answer

1. **Phases.** The upstream `verify` call graph as an ordered list of phases. For each: file and line, what it reads from the proof, what it draws from or mixes into the channel, what it allocates, and its measured cost (the per-phase numbers are in `SPIKE-0.1.md` and `ROADMAP.md`).
2. **Cut points.** A split into steps that each stay under 1.0M compute units for the Cairo-default fixture. FRI decommitment (5.1M) and the FRI answers (3.2M) need cuts inside them: per query batch, per layer, or per tree. For each upstream function a step would have to enter or resume, say whether its visibility and signature allow that today. Then compare three routes and recommend one: (a) call public upstream pieces as they are; (b) a vendored copy with visibility-only patches; (c) Aten's own driver loop that calls upstream leaf functions.
3. **State between steps.** The exact contents and byte size of a verification state account: phase counter, channel state, drawn values (random coefficient, out-of-domain point, query positions), partial FRI results, and the bindings (sealed proof hash, statement id, config id). It must be readable and writable without a heavy serialiser.
4. **Reading the proof without a full decode.** Decoding costs 1.1M compute units, and paying it in every step is too much. `decode_checked` already fixes every length that the statement and configuration determine. Compare: (i) keep the bincode format and compute offsets from the shape, with an offset table for the lengths that depend on query positions, stored once in the state account; (ii) a flat fixed-offset format produced off chain by a converter. Say how each keeps rule D5 (every bit of an accepted proof is covered by a check) when no single step sees the whole proof, and which checks from `decode_checked` move into which step.
5. **Soundness of the split.** Argue that the verdict equals the native verifier's for any ordering of submitted transactions: step order enforced by the counter, state bound to a sealed buffer whose bytes cannot change, who may submit a step, what happens when a step's check fails (a failed transaction reverts its state changes, so decide whether rejection is recorded or simply never reaches a verdict), compute exhaustion mid-step, two verifications of one buffer at once, and closing the buffer during a verification.
6. **Heap.** Full verification needs a 192 KiB heap frame. Estimate each step's need and whether any step fits the default 32 KiB.
7. **Tests for 0.4.** The differential test through the split path for every fixture and the rejection corpus, an interleaving test (random order, repeats, parallel verifications, close in the middle), and a pure model test in the style of 0.3a for the state machine.
8. **Cost.** The number of transactions for one proof (upload plus verification), and the rent for the buffer and state accounts from Solana's rent formula, with the formula shown. Mark the rate UNVERIFIED if you cannot confirm it from a source in the repo.

## Done when

The document answers all eight, recommends one route for (2) and one for (4), and lists the three biggest risks with the cheapest test for each.

## Return

At most 12 lines: commit hash, the two recommendations, the biggest risk.

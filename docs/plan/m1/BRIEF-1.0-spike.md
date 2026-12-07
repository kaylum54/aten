# Brief 1.0: can a Cairo proof use the Keccak channel, and how big is it

BRIEF FOR: sub builder (Opus), second thread
Read first: `AGENTS.md`, `docs/plan/m1/FINDINGS.md`, `docs/plan/m0/DECISIONS.md` D9 and D10 (the limits a proof must fit).

## Goal

Milestone 1 is to verify a proof of a real Cairo program on Solana. Before any verifier code, one spike answers with measurements: does the upstream Cairo prover produce a valid proof with `Keccak256MerkleChannel`, and what does that proof look like. Everything runs on GitHub Actions; you run nothing locally.

## Ownership

Branch `t3/m1-spike` from `main`. You own a new folder `spikes/m1-keccak/**` (its own Cargo workspace; add it to `exclude` in the root `Cargo.toml`), a new workflow file `.github/workflows/m1-spike.yml` (manual trigger only, `workflow_dispatch` with a `ref` input, not part of `ci.yml`), and `docs/plan/m1/NOTES-1.0.md`. Touch nothing else. No change to upstream code in `vendor/`. Upstream is consumed by git at the pinned commit `303c0167b2cfaab57d1e4eb9e22bb76b605a6e28`; if the prover's wiring must be patched, keep the patch as a file in the spike folder and apply it to a fresh clone in the workflow.

Note for the advisor: a new workflow file only becomes runnable once it is on `main`. Commit the workflow alone first and report, so it can be merged before the rest.

## Steps, each a workflow run with its numbers in the notes

1. **Baseline.** Build upstream's `run_and_prove` and `verify` on the runner. Prove the smallest Cairo program you can write (a few arithmetic steps, no builtins beyond what the prover requires) with the default Blake2s channel, parameters at upstream's defaults (26 proof-of-work bits, blowup 1, 70 queries, fold step 1) and `preprocessed_trace_variant = canonical_small`. Record: build time, prove time, peak memory (`/usr/bin/time -v`), proof size in bytes, and that upstream's `verify` accepts it.
2. **Keccak.** A small program in the spike folder that calls `prove_cairo::<Keccak256MerkleChannel>` as a library on the same input and writes the proof with bincode (the encoding Aten reads), then verifies it with `verify_cairo::<Keccak256MerkleChannel>`. If the generic bounds do not hold, report exactly which bound fails and the smallest patch that fixes it. Record the same numbers.
3. **Shape of that proof**, printed by the spike program from the proof and the claim: number of commitments; for each tree the number of columns and the set of column log sizes; number of components enabled; number of sampled values per tree (the mask points); number of FRI layers; sizes of each decommitment and of the queried values; the proof-of-work fields; the claim's size. Aten's milestone 0 statement has 100 trace columns of one size, 108 sampled values and at most 13 inner layers; say how many times larger each figure is.
4. **The preprocessed root.** For the variant used, compute the Keccak preprocessed commitment and record how long it takes and its value. The Rust verifier takes this root from the proof; say what an on-chain verifier must pin.
5. **The recursive route, to the first wall.** Find the smallest end-to-end command upstream gives for wrapping a Cairo proof in the circuit verifier and folding to a root proof (`crates/cairo_verifier`, `crates/stwo_run_and_prove_recursive_tree`). Run it with upstream's defaults on the baseline proof and record time, memory, and the root proof's size and shape as in step 3. Then say, from the source, exactly what assumes Blake2s or Poseidon in producing the root, and what a Keccak root would need. Do not attempt that fork in this spike.

## Rules

- Mark every figure with the workflow run it came from. If a step exceeds the runner's memory or six hours, record where and stop that step.
- Do not weaken security parameters to make something fit; record the failure.
- Commit small. After each commit report the hash and what the next run should show; the advisor triggers the workflow and returns the trimmed log.

## Return, at the end

At most 25 lines: whether a Keccak Cairo proof proves and verifies, the patch size if any, the table of step 3, the preprocessed root result, how far the recursive route got, and your recommendation between the direct proof and the recursive root with the numbers behind it.

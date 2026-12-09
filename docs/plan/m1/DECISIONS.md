# Decisions, milestone 1

Milestone 0's decisions (`docs/plan/m0/DECISIONS.md`) still hold, in particular D9 (a step targets 1,000,000 compute units, ceiling 1,200,000), D10 (upload rules), D11 (what the split library promises) and D12 (SBPF v3 build).

## D1. Route: verify the Cairo proof directly (7 December 2026)

From `NOTES-1.0.md`.

- **The direct proof works today.** Upstream's `prove_cairo` and `verify_cairo` at the pinned commit run with `Keccak256MerkleChannel` unchanged. Four proofs verified with upstream's own verifier (run 47734311603).
- **Its cost.** A proof is 596,164 to 1,131,364 bytes (bincode), against 147,516 in milestone 0. The on-chain verifier has to carry the Cairo AIR: 42 components and 422 constraints on the larger proof, 4 trees, 2,188 sampled values, 19 inner FRI layers. The cost grows with the program proven.
- **The recursive root is the route that keeps on-chain cost fixed, and it is not taken now.** Upstream's `leaf_prover` passed a 13 GB memory cap in 11 seconds on its smallest committed registry (run 47748312148), so no root was produced or measured. Upstream runs it on a machine labelled 32 CPUs and 128 GB. A Keccak root also needs a fork of `fold.rs`. The cheapest next test is one run of `leaf_prover` and the fold on a 64 GB machine; it is on the follow-up list for after this milestone's gate.
- **Chosen:** milestone 1 verifies the Cairo proof directly.

## D2. What the on-chain verifier pins (7 December 2026)

Upstream's `verify_cairo_ex` takes several things from the proof itself and trusts them (`crates/cairo-air/src/verifier.rs:256-329`): the preprocessed tree's root (`stark_proof.commitments[0]`), the preprocessed trace variant, the whole `PcsConfig` with its FRI parameters and lifting sizes, and the channel salt. A verifier that accepts those as given lets the prover choose the rules it is checked against.

- Aten accepts one configuration: the Keccak-256 channel, the variant `canonical_small`, 26 proof-of-work bits, blowup 1, 70 queries, fold step 1, last layer bound 0, and 24 interaction proof-of-work bits.
- The preprocessed root for that configuration is a constant in Aten: `53709e5d066246cf1364536d8d0bda0558c90c1eb6f0bf35bee013287b2362e3` (run 47738888457). CI recomputes it from upstream's code (4 seconds) and fails if it differs.
- Any proof whose root, variant, configuration or lifting sizes differ is rejected before any other work.
- Step 1.2 lists every field upstream reads from the proof unchecked and gives each one a rule. That list is reviewed before the split design starts.
- Upstream's claim checks are `assert!` calls. On chain a panic fails the transaction, which rejects. The native verifier must return an error for every input, because the differential tests compare verdicts.

## D3. What an accepted Cairo proof says (7 December 2026)

Milestone 0's statement id names only the size of a test statement. A Cairo verdict must say what was proven, so that another program can act on it.

- The result account records a statement id that binds the public data of the claim (the program in public memory, the output, the segment ranges, the initial and final state) together with the configuration.
- The program's hash and the output's hash are also recorded on their own, so a consumer can match on either without rebuilding the whole preimage.
- The exact preimage is proposed in step 1.2 and reviewed before it is fixed. Changing it later changes every statement id.

## D4. The prover (7 December 2026)

- Aten ships its own driver that takes a compiled Cairo program and produces a Keccak proof through upstream's library (`spikes/m1-keccak`, to become `tools/gen-cairo-fixture`). UNVERIFIED: whether `scarb prove` can select a Keccak channel. The roadmap's "from `scarb prove`" becomes "from a Scarb-built program" until that is checked.
- Keccak proving measured 23 to 30 times slower than Blake2s on tiny programs (54.88 s against 2.40 s, 76.38 s against 2.55 s), peak memory 2.0 to 2.8 GB. The notes attribute it to a single-threaded proof-of-work grind; that is UNVERIFIED. Timing the grind separately is a follow-up, because prover cost decides who can use this.

## D5. Upstream's compiled constraint code cannot run on SBPF v3 (7 December 2026)

Run 47766232401 built upstream's Cairo verifier for SBPF v3 three ways: `cairo-air` at opt-level `s`, at `z`, and at `s` with inlining off. The stack-frame gate of milestone 0's D12 fails on all three. The linked programs hold 33, 30 and 31 functions that need more than a 4,096-byte frame, and 35,667, 25,506 and 26,681 stack accesses outside the function's own frame.

- Two of the functions are whole-proof aggregates, about 160,000 bytes over: the spike's entry point and `CairoComponents::new`, which hold all the component slots by value. A split verifier never builds that value.
- The rest are the generated `evaluate` functions of the components, up to 13,248 bytes over. They include `mul_opcode` and the Blake components, which the proofs of spike 1.0 use. The frame is the function's own locals: the largest moved by under 1% across the three builds.

So step 1.1's measurement of the full upstream verifier in the VM is not run, and Aten does not link `CairoComponents` or upstream's generated `evaluate` functions into the program. Constraint evaluation reaches the chain by one of two routes, and spike 1.1b measures both before one is chosen:

- **A, interpreted.** Each component's constraints become a straight-line program over field elements, generated off chain from the pinned upstream (its AIR data under `outputs/compiled_casm_air`, or its expression evaluator run over the same `evaluate` functions). One small interpreter runs them on chain with its values on the heap. This has no large frames, a far smaller program than the 3.9 to 5.5 MB measured here, and it can stop between any two operations, which is what the split needs.
- **B, compiled in pieces.** The generated functions are split into pieces under the frame limit that share their values through the heap. This is a patch to generated upstream code for about thirty components.

The gate is the same for both. On the host, for every component, on random inputs and on the fixtures' real out-of-domain points, the result equals upstream's own evaluation exactly. The generated data or code is rebuilt from the pinned commit by a script in the repository, and CI fails if it differs.

Route A is preferred if its compute cost per constraint, measured in the VM, is within twice that of compiled code. The parts of verification that do not evaluate constraints (channel, proofs of work, FRI, Merkle decommitment) do not have this problem and are measured now, with the composition value supplied from the host.

## D6. How Cairo verification is split (8 December 2026)

From spike 1.1b (`NOTES-1.1.md` on `t3/m1-vm`, runs 48015959143 to 48046757453, the two Keccak proofs `cairo0_array_sum` and `cairo1_tiny_bootloader`). Without constraint evaluation, verification costs about 36 and 90 million compute units: the parts of run 48015959143 other than decoding and the measuring-only public sum, with `verify_values` and decoding as run 48046757453 measured them. Route A adds 1,415,299 and 3,997,309 (run 48060423508), so about 37.6 and 94.0 million in all: at least 38 and 95 transactions at D9's 1,000,000 a step. The compute is not the hard limit. The heap is: four upstream steps hold work for every column or every public memory entry at once and peak at up to 1.6 MB against 256 KiB.

- **The proof is never decoded whole.** It stays in the sealed buffer and every step reads the fields it needs in place, as spike items 2 and 3 (d) do. The claim is read the same way, which also removes decoding's bootloader peak (264,096 bytes).
- **Aten has its own resumable versions of five steps**, each checked against upstream's function on both proofs before it is used:
  - Merkle verify of each tree: leaves by query range, each row hashed straight from the buffer, then the walk up by level. Carries at most 2,816 bytes.
  - FRI answers: by column range, all queries each transaction. Upstream gives the random coefficient's powers in flattened column order (tree, then column), not in sample-batch order as first assumed, so the range follows that order and each range groups its own sample points. Carries 1,140 bytes: the column cursor, the current power and one accumulator per query. Checked on both fixtures against upstream's answers for range sizes from 1 column to all of them (step 1.4b).
  - FRI inner layer 0: by query range, then by level. Carries at most 6,752 bytes. The other layers already fit one per step.
  - The public-data lookup sum: by entry range, about 191 entries a step (17 for the bootloader). Carries 56 bytes.
  - The claim's `mix_into`: its three preimages are written into a scratch region by range, then each is hashed with one `sol_keccak256` call. About 370,000 bytes for the bootloader, so the region's size is set from the claim when verification begins.
- **One state account per verification** holds the shared context (channel, out-of-domain point, random coefficient, folding challenges, query positions: about 964 bytes), the step cursor, the largest per-step state above, and the scratch region. The client creates it at the size BeginVerify computes from the claim.
- **The program plans the steps**, from the validated claim and the measured cost per column, per query and per entry, as milestone 0's plan does. A step instruction carries only its index. Every planned step must measure at or under D9's ceiling of 1,200,000 on both fixtures, and a test fails if one does not.
- **Constraint evaluation** is route A (D7). It runs one component at a time and can stop between any two operations, so it splits by operation count. The worst component, the bootloader's `mul_opcode`, costs 612,673 units and peaks at 308,038 bytes of live heap on a base of 274,680, so its own work is about 33 KB.
- **The gate is the roadmap's:** the split path gives the same verdict and the same error as step 1.2's verifier on every altered proof in the testkit.

## D7. Route A for constraint evaluation (8 December 2026)

Spike 1.1b measured route A (run 48060423508, `NOTES-1.1.md` on `t3/m1-vm`). On the host, each component's interpreted result equals upstream's `PointEvaluator` on both proofs' real points and on 100 random inputs, with no mismatch, and the chained result equals the proof's composition value. In the VM, an interpreted secure-field multiplication costs 347 units against 321 compiled (8% more) and an addition 60 against 45 (33% more). D5's rule was "within twice compiled", so route A is chosen and route B's sample is not built.

Two things the spike does not yet do, which the build must:

- **The programs are pinned, never supplied.** In the spike a third account carries them. In Aten they are generated from the pinned upstream by a script in the repository, and the program accepts only programs whose hash it holds (or carries them in its own binary). CI regenerates them and fails if they differ.
- **One program per component.** The spike's programs differ per proof, because they name each column by its global index and bake in the row count. They are rewritten with indices relative to the component and the size as an input, so each component has one fixed program to pin.

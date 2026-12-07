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

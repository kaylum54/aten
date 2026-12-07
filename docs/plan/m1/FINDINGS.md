# Milestone 1 findings: Cairo proofs and the Keccak channel

7 December 2026. Source inspection only: nothing here was built or run. Paths are in `starkware-libs/proving` at the pinned commit `303c0167b2cfaab57d1e4eb9e22bb76b605a6e28` unless stated. VERIFIED means the source line was read; UNVERIFIED means inferred.

## The fact that decides the route

The Cairo prover is generic over the Merkle channel, and the Keccak channel Aten already verifies implements what it needs. A Cairo proof with Keccak needs a small fork of the prover's wiring, and nobody upstream has run one.

- VERIFIED: `prove_cairo<MC: MerkleChannel>` with the bound `SimdBackend: BackendForChannel<MC>` (`crates/prover/src/prover.rs:98-104`).
- VERIFIED: `impl BackendForChannel<Keccak256MerkleChannel> for SimdBackend` exists (`crates/stwo/src/prover/backend/simd/mod.rs:43`). It is a plain implementation and its proof-of-work grind is single-threaded.
- VERIFIED: the command line offers only `Blake2s` and `Poseidon252` (`crates/common/src/prover_params.rs:44-52`), and `CairoSerialize` exists only for those two hashes (`crates/cairo-serialize/src/serialize.rs:203,213`).
- The fork: one enum variant, its match arms in `prover.rs:405-430` and `verify.rs`, and one serialisation impl. Calling `prove_cairo::<Keccak256MerkleChannel>` as a library and writing bincode avoids the last.
- VERIFIED: `cairo-air` (the Cairo verifier's AIR) is generic over the channel (`crates/cairo-air/src/verifier.rs:218-266`).
- VERIFIED: the Poseidon252 option uses Starknet's field, which is not the field behind Solana's Poseidon syscall, so it gives no cheap route.
- UNVERIFIED: that a Keccak Cairo proof proves and verifies end to end.

## Repositories

- VERIFIED: `proving` is a monorepo holding stwo, stwo-cairo, stwo-circuits and their tools at one workspace version, 2.4.0. The older `stwo-cairo` repository says development moved there at the end of July 2026. So the stwo Aten pins is the same code line as the current Cairo prover.

## What the Cairo verifier checks beyond the generic verifier

Entry `verify_cairo` in `crates/cairo-air/src/verifier.rs` (339 lines), VERIFIED:

- Claim checks: initial and final program counter, stack pointers, largest memory id below the field prime.
- Builtin segments: ECDSA and Keccak segments empty, pointer ranges well formed, each non-empty segment matched by a claim.
- Program: the first and last words of the program are pinned.
- Relation use counts below the field prime.
- The claim, the output hash and the program hash are mixed into the channel.
- A second proof of work on the interaction phase (24 bits).
- The lookup argument: the sum over public data and every component's claimed sum must be zero.
- Four commitments: preprocessed, base trace, interaction trace, composition.
- Then the generic `verify_ex`.

Size: about 340 lines of Cairo-specific logic, about 2,800 lines of claims and component plumbing, and 25,417 generated constraint lines in 71 component files.

VERIFIED gap that matters for Aten: the Rust verifier takes the preprocessed commitment from the proof and does not pin it. The circuit verifier does pin it. A Keccak verifier needs its own pinned preprocessed root, computed by a generator upstream flags as very slow.

## Proof shape and size

- VERIFIED defaults: 26 proof-of-work bits, blowup 1, 70 queries, fold step 1, last layer bound 0, 96 bits. The same parameters as Aten's pinned configuration.
- Trace columns if every component were enabled: about 4,700 (a count over the source, not a measurement). One real workload enables 57 components.
- Preprocessed trace variants: 161 columns up to log size 25; 105 columns up to 25; 156 columns up to 20 (`canonical_small`).
- Proof files in the repository's test data (parameters not confirmed for the first two): 1,783,156 bytes and 1,536,806 bytes for all-opcode proofs; 763,573 bytes for a proof at blowup 8, 23 queries, fold step 4.
- Not found: the size or timing of a proof of a small program, the number of mask points, the number of distinct column sizes.

## A smaller proof by recursion

- VERIFIED: upstream's current path wraps a Cairo proof in a circuit. The circuit verifier (`crates/cairo_verifier`) checks the Cairo proof; circuit proofs are folded pairwise (`crates/stwo_run_and_prove_recursive_tree`); the root is one proof of fixed shape.
- VERIFIED figures: a recursive circuit proof is 263,788 bytes uncompressed, with blowup 4, 35 queries, 26 proof-of-work bits, fold step 4, 45 preprocessed columns and about 15 components.
- The inner proofs must stay Blake2s, because the circuit's Merkle check is Blake2s. Only the outermost proof could use Keccak.
- VERIFIED: the fold prover is generic over the channel. UNVERIFIED: that a Keccak root works; the root format, its serialisation and the circuit hash assume Blake2s or Poseidon. A medium fork.
- No Solidity verifier and no Groth16 wrap were found in the tree.

## What this means for Aten

Two routes, both needing a prover-side fork that upstream has not run:

| | Direct Cairo proof | Recursive root proof |
|---|---|---|
| Prover fork | Small | Medium |
| Proof size | 0.76 to 1.8 MB | About 264 KB |
| Verifier on chain | The whole Cairo AIR: dozens of components, thousands of columns, a pinned preprocessed root | One fixed circuit: about 15 components |
| Statement | One per program run | One for everything; any Cairo program folds into it |
| New for Aten | Lookup argument, interaction phase, 4 trees, many column sizes | The same, on a smaller AIR, plus fold step 4 and blowup 4 |
| Upload at 1,023 bytes per transaction | 750 to 1,750 transactions, and the 192 KiB upload limit must be raised | About 260 transactions, limit raised to about 264 KB |

The recursive root is the route that keeps on-chain cost fixed as the computation grows. The direct proof is the shorter road to a first Cairo proof verified at all. The spike measures both before either is chosen.

## Producing a proof (for the spike)

- Toolchain: the nightly Rust pinned in upstream's `rust-toolchain.toml`, and Scarb 2.18.0 to compile Cairo.
- `cargo build --release --bin run_and_prove --bin verify`, then `run_and_prove --program <compiled> --params_json p.json --proof_path out --proof_format binary --verify`, with `preprocessed_trace_variant` set to `canonical_small`.
- No memory or time figures exist in the repository.

## Licences

VERIFIED: `proving`, stwo and stwo-cairo are Apache-2.0.

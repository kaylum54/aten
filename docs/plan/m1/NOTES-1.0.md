# Notes for brief 1.0 (measurement spike)

Every figure names the workflow run it came from. Runs use `.github/workflows/m1-spike.yml` with `ref=t3/m1-spike` and the step named below. Upstream is `starkware-libs/proving` at `303c0167b2cfaab57d1e4eb9e22bb76b605a6e28`.

## Step 1: baseline (Blake2s)

Setup, from `spikes/m1-keccak/ci.sh baseline`:

- Program: `spikes/m1-keccak/cairo/tiny`, a Cairo executable with three field operations and no builtins, compiled with Scarb 2.18.0 (the version in upstream's `.tool-versions`).
- Binaries: upstream's `dev_utils` `run_and_prove` and `verify`, built with `cargo build --release` under upstream's pinned nightly and `RUSTFLAGS="-C target-cpu=native"` (upstream's advice for speed). No build cache, so the build time is cold.
- Parameters: `spikes/m1-keccak/params-baseline.json`: Blake2s, 26 proof-of-work bits, blowup 1 (log 1), 70 queries, fold step 1, last layer bound 0, `canonical_small`. These are upstream's defaults except the preprocessed variant; upstream's default without a params file is `canonical`.
- The proof is written as JSON (the format upstream's `verify` reads) and proved a second time in upstream's compressed binary format for its size. The bincode size Aten reads comes in step 2.
- Timing and peak memory are GNU `time -v` around each command.

### Run 47729022290 (`15c26e2`)

Build `9:24.91`, peak 2,930,476 KB. The Cairo program compiled to 53 bytecode words. The first prove failed on a flag spelling: `run_and_prove` takes `--proof-format`, with a hyphen.

### Run 47730665905 (`c448719`)

Build `9:12.70`, peak 2,861,284 KB. Prove `0:07.75`, peak 1,506,848 KB, 21 steps, JSON proof 7,930,675 bytes. Upstream's `verify` panicked at `crates/cairo-air/src/verifier.rs:134`: `ECDSA segment is not empty`, left 84, right 0.

Why, from the source at the pinned commit:

- `verify_builtins` (`verifier.rs:132-137`) requires the ECDSA and Keccak segments to be empty (start pointer equal to stop pointer), because the Cairo AIR has no component for either.
- `adapt` always uses `PublicSegmentContext::bootloader_context()` (`crates/adapter/src/adapter.rs:42`), which marks all 11 builtins present. `extract_public_segments` (`crates/prover/src/witness/cairo.rs:18-54`) then reads 11 start pointers at `initial_ap` and 11 stop pointers just below `final_ap`.
- A Scarb executable's standalone entry code declares only the builtins its function uses (`cairo-lang-runnable-utils` `builder.rs`; the `builtin_list` override exists in `cairo-lang-executable` but Scarb does not expose it). So the pointers read for ECDSA were unrelated stack cells, 84 and 0.
- Every upstream test program declares all 11 builtins (`%builtins output pedersen range_check ecdsa bitwise ec_op keccak poseidon range_check96 add_mod mul_mod`). Cairo 1 programs reach the prover through the simple bootloader, which declares all 11.

Fix, one run trying both (no verifier change):

- A: upstream's compiled Cairo 0 sample `crates/stwo_run_and_prove/resources/array_sum.json` (sums 3 numbers, declares all 11 builtins), proved with `dev_utils` `run_and_prove --program_type json`.
- B: the tiny Cairo 1 executable as the single task of upstream's simple bootloader, proved with `stwo-run-and-prove`.

Each is proved to JSON and to binary, and the JSON proof is checked by upstream's `verify`.

### Run 47732317390 (`55888e7`): both candidates verify

As printed by the run:

```
FIGURE build.wall 9:16.98
FIGURE build.peak_rss_kb 2815864
FIGURE program.bytecode_words 53
FIGURE cairo0_array_sum.prove_json.wall 0:06.31
FIGURE cairo0_array_sum.prove_json.peak_rss_kb 1504340
FIGURE cairo0_array_sum.proof_json.bytes 8033672
FIGURE cairo0_array_sum.prove_binary.wall 0:06.00
FIGURE cairo0_array_sum.prove_binary.peak_rss_kb 1486244
FIGURE cairo0_array_sum.proof_binary.bytes 500689
FIGURE cairo0_array_sum.verify.wall 0:00.02
FIGURE cairo0_array_sum.verify.peak_rss_kb 16824
FIGURE cairo0_array_sum.verified yes
FIGURE cairo1_tiny_bootloader.prove_json.wall 0:07.38
FIGURE cairo1_tiny_bootloader.prove_json.peak_rss_kb 2172604
FIGURE cairo1_tiny_bootloader.proof_json.bytes 11142934
FIGURE cairo1_tiny_bootloader.prove_binary.wall 0:06.83
FIGURE cairo1_tiny_bootloader.prove_binary.peak_rss_kb 2041148
FIGURE cairo1_tiny_bootloader.proof_binary.bytes 912923
FIGURE cairo1_tiny_bootloader.verify.wall 0:00.04
FIGURE cairo1_tiny_bootloader.verify.peak_rss_kb 22088
FIGURE cairo1_tiny_bootloader.verified yes
```

Upstream's `binary` format is bincode compressed with bzip2 (`cairo-air/src/utils.rs`, `binary_serialize_to_file`), so these binary sizes are compressed sizes.

## Step 2: Keccak through the library

Setup, from `spikes/m1-keccak/ci.sh keccak`:

- Driver: `spikes/m1-keccak/src/main.rs`, its own Cargo workspace (excluded in the root `Cargo.toml`), depending on upstream crates by git at the pinned commit, with no Aten patch applied. Upstream's `Cargo.lock` is copied in on the runner so third-party crates match upstream's.
- It runs each program with the configuration of `stwo_run_and_prove` (`cairo_run_program`, then `adapt`), calls `prove_cairo::<MC>`, converts to `CairoProofForRustVerifier`, writes plain bincode (Aten's encoding) and upstream's bzip2 binary, decodes the bincode bytes and verifies them with `verify_cairo::<MC>`. A panic in the verifier counts as a rejection. The driver exits 1 if the proof does not verify.
- Channels: `Blake2sMerkleChannel` as a control (its figures should match step 1) and `Keccak256MerkleChannel`. Same parameters file as step 1; `prove_cairo` ignores its `channel_hash` field.
- No patch to upstream: `prove_cairo` needs only `SimdBackend: BackendForChannel<MC>`, implemented for Keccak (`crates/stwo/src/prover/backend/simd/mod.rs:43`). The CLI's `serialize_proof_to_file` also needs `CairoSerialize` on the hash, which Keccak lacks, so the driver calls `binary_serialize_to_file` directly.
- Shape figures for step 3 are printed in the same run.

### Run 47734311603 (`faaeb70`): Keccak proves and verifies

All four proofs verify with upstream's `verify_cairo`, Keccak included, with no upstream edit and no patch. The Blake2s control reproduces step 1's binary sizes exactly (500,689 and 912,923 bytes). Driver build `6:34.06`, peak 3,378,016 KB.

Keccak against Blake2s on the same input: the proof shape is identical except for the hashes and nonces. Keccak proving is 22.9 times slower on `cairo0_array_sum` (54.88 s against 2.40 s) and 30.0 times slower on `cairo1_tiny_bootloader` (76.38 s against 2.55 s). FINDINGS says the SIMD backend's Keccak proof-of-work grind is single-threaded, which would account for it. UNVERIFIED: the time is not split by phase. To check, add tracing spans or time `grind` separately.

### Step 3: the shape of the Keccak proofs against milestone 0

Milestone 0 figures: 100 trace columns of one size, 108 sampled values, at most 13 inner FRI layers, 70 queries, largest proof 147,516 bytes. Computed from run 47734311603's figures with a script over the printed lines:

| Keccak proof | Base trace columns | Distinct base log sizes | Sampled values, all trees | Inner FRI layers | Queries | Bincode bytes | Binary (bzip2) bytes |
|---|---|---|---|---|---|---|---|
| `cairo0_array_sum` | 312 (3.12x) | 11 (against 1) | 801 (7.42x) | 19 (1.46x) | 70 (1.0x) | 596,164 (4.04x) | 494,371 (3.35x) |
| `cairo1_tiny_bootloader` | 1,114 (11.14x) | 13 (against 1) | 2,188 (20.26x) | 19 (1.46x) | 70 (1.0x) | 1,131,364 (7.67x) | 921,509 (6.25x) |

Other shape facts from the same run, both Keccak proofs:

- 4 trees: preprocessed (156 columns, 17 distinct log sizes from 4 to 20), base trace, interaction trace (320 and 836 columns), composition (8 columns).
- Components enabled: 30 (`cairo0_array_sum`) and 42 (`cairo1_tiny_bootloader`).
- Lifting log size 21 for both the trace trees and the preprocessed tree; blowup 1 (log), fold step 1, last layer bound 0, 26 proof-of-work bits.
- Three proof-of-work nonces: interaction (24 bits, `verify_cairo_ex`), OODS, and FRI.
- Bytes by part (`cairo1_tiny_bootloader`): queried values 608,872; FRI proof 228,060; trace decommitments 126,888; claim 114,629; sampled values 51,960; interaction claim 763; commitments 136. The claim is 10% of the proof for the bootloader run (2,485 bytes for `cairo0_array_sum`).
- From run 47736951271 (`702a225`, same proofs, all four verified again): 171 constraints (`cairo0_array_sum`) and 422 (`cairo1_tiny_bootloader`); composition log degree bound 21 for both. Mask points: tree 0 has 41 and 62 with 1 distinct point; tree 1 has 312 and 1,114 with 1 distinct point; tree 2 has 440 and 1,004 with 2 distinct points. Across all trees there are 2 distinct points (the OODS point and one offset), the same under Blake2s and Keccak.

Every line the run printed, as printed:

```
FIGURE program.bytecode_words 53
FIGURE driver_build.wall 6:34.06
FIGURE driver_build.peak_rss_kb 3378016
FIGURE cairo0_array_sum.blake2s.prove_seconds 2.40
FIGURE cairo0_array_sum.blake2s.proof_bincode.bytes 599748
FIGURE cairo0_array_sum.blake2s.proof_binary.bytes 500689
FIGURE cairo0_array_sum.blake2s.pow_bits 26
FIGURE cairo0_array_sum.blake2s.log_blowup_factor 1
FIGURE cairo0_array_sum.blake2s.n_queries 70
FIGURE cairo0_array_sum.blake2s.fold_step 1
FIGURE cairo0_array_sum.blake2s.log_last_layer_degree_bound 0
FIGURE cairo0_array_sum.blake2s.trace_lifting_log_size 21
FIGURE cairo0_array_sum.blake2s.preprocessed_lifting_log_size 21
FIGURE cairo0_array_sum.blake2s.components_enabled 30
FIGURE cairo0_array_sum.blake2s.trees 4
FIGURE cairo0_array_sum.blake2s.tree0.proof_columns 156
FIGURE cairo0_array_sum.blake2s.tree0.sampled_values 41
FIGURE cairo0_array_sum.blake2s.tree0.queried_values 10920
FIGURE cairo0_array_sum.blake2s.tree0.decommitment_hashes 978
FIGURE cairo0_array_sum.blake2s.tree0.claimed_columns 156
FIGURE cairo0_array_sum.blake2s.tree0.log_size_counts {4: 17, 5: 1, 6: 31, 7: 3, 8: 6, 9: 1, 10: 1, 11: 1, 12: 1, 13: 1, 14: 7, 15: 62, 16: 8, 17: 1, 18: 10, 19: 1, 20: 4}
FIGURE cairo0_array_sum.blake2s.tree1.proof_columns 312
FIGURE cairo0_array_sum.blake2s.tree1.sampled_values 312
FIGURE cairo0_array_sum.blake2s.tree1.queried_values 21840
FIGURE cairo0_array_sum.blake2s.tree1.decommitment_hashes 978
FIGURE cairo0_array_sum.blake2s.tree1.claimed_columns 312
FIGURE cairo0_array_sum.blake2s.tree1.log_size_counts {4: 253, 6: 27, 7: 1, 8: 3, 11: 1, 12: 1, 14: 2, 15: 1, 16: 3, 18: 12, 20: 8}
FIGURE cairo0_array_sum.blake2s.tree2.proof_columns 320
FIGURE cairo0_array_sum.blake2s.tree2.sampled_values 440
FIGURE cairo0_array_sum.blake2s.tree2.queried_values 22400
FIGURE cairo0_array_sum.blake2s.tree2.decommitment_hashes 978
FIGURE cairo0_array_sum.blake2s.tree2.claimed_columns 320
FIGURE cairo0_array_sum.blake2s.tree2.log_size_counts {4: 204, 6: 28, 7: 4, 8: 12, 11: 4, 12: 4, 14: 8, 15: 4, 16: 8, 18: 28, 20: 16}
FIGURE cairo0_array_sum.blake2s.tree3.proof_columns 8
FIGURE cairo0_array_sum.blake2s.tree3.sampled_values 8
FIGURE cairo0_array_sum.blake2s.tree3.queried_values 560
FIGURE cairo0_array_sum.blake2s.tree3.decommitment_hashes 978
FIGURE cairo0_array_sum.blake2s.fri.first_layer.witness 70
FIGURE cairo0_array_sum.blake2s.fri.first_layer.decommitment_hashes 908
FIGURE cairo0_array_sum.blake2s.fri.inner_layers 19
FIGURE cairo0_array_sum.blake2s.fri.inner_layers.witness 908
FIGURE cairo0_array_sum.blake2s.fri.inner_layers.decommitment_hashes 5533
FIGURE cairo0_array_sum.blake2s.pow.interaction 32486573
FIGURE cairo0_array_sum.blake2s.pow.oods 30899
FIGURE cairo0_array_sum.blake2s.pow.fri 72975228
FIGURE cairo0_array_sum.blake2s.bytes.claim 2485
FIGURE cairo0_array_sum.blake2s.bytes.interaction_claim 571
FIGURE cairo0_array_sum.blake2s.bytes.commitments 136
FIGURE cairo0_array_sum.blake2s.bytes.sampled_values 19224
FIGURE cairo0_array_sum.blake2s.bytes.decommitments 125224
FIGURE cairo0_array_sum.blake2s.bytes.queried_values 229288
FIGURE cairo0_array_sum.blake2s.bytes.fri_proof 222764
FIGURE cairo0_array_sum.blake2s.bytes.fri_last_layer_poly 28
FIGURE cairo0_array_sum.blake2s.verify_seconds 0.006
FIGURE cairo0_array_sum.blake2s.verified yes
FIGURE cairo0_array_sum.blake2s.wall 0:02.53
FIGURE cairo0_array_sum.blake2s.peak_rss_kb 1534900
FIGURE cairo1_tiny_bootloader.blake2s.prove_seconds 2.55
FIGURE cairo1_tiny_bootloader.blake2s.proof_bincode.bytes 1128596
FIGURE cairo1_tiny_bootloader.blake2s.proof_binary.bytes 912923
FIGURE cairo1_tiny_bootloader.blake2s.pow_bits 26
FIGURE cairo1_tiny_bootloader.blake2s.log_blowup_factor 1
FIGURE cairo1_tiny_bootloader.blake2s.n_queries 70
FIGURE cairo1_tiny_bootloader.blake2s.fold_step 1
FIGURE cairo1_tiny_bootloader.blake2s.log_last_layer_degree_bound 0
FIGURE cairo1_tiny_bootloader.blake2s.trace_lifting_log_size 21
FIGURE cairo1_tiny_bootloader.blake2s.preprocessed_lifting_log_size 21
FIGURE cairo1_tiny_bootloader.blake2s.components_enabled 42
FIGURE cairo1_tiny_bootloader.blake2s.trees 4
FIGURE cairo1_tiny_bootloader.blake2s.tree0.proof_columns 156
FIGURE cairo1_tiny_bootloader.blake2s.tree0.sampled_values 62
FIGURE cairo1_tiny_bootloader.blake2s.tree0.queried_values 10920
FIGURE cairo1_tiny_bootloader.blake2s.tree0.decommitment_hashes 984
FIGURE cairo1_tiny_bootloader.blake2s.tree0.claimed_columns 156
FIGURE cairo1_tiny_bootloader.blake2s.tree0.log_size_counts {4: 17, 5: 1, 6: 31, 7: 3, 8: 6, 9: 1, 10: 1, 11: 1, 12: 1, 13: 1, 14: 7, 15: 62, 16: 8, 17: 1, 18: 10, 19: 1, 20: 4}
FIGURE cairo1_tiny_bootloader.blake2s.tree1.proof_columns 1114
FIGURE cairo1_tiny_bootloader.blake2s.tree1.sampled_values 1114
FIGURE cairo1_tiny_bootloader.blake2s.tree1.queried_values 77980
FIGURE cairo1_tiny_bootloader.blake2s.tree1.decommitment_hashes 984
FIGURE cairo1_tiny_bootloader.blake2s.tree1.claimed_columns 1114
FIGURE cairo1_tiny_bootloader.blake2s.tree1.log_size_counts {4: 330, 6: 31, 7: 355, 8: 144, 9: 92, 10: 109, 11: 10, 12: 1, 14: 2, 15: 1, 16: 3, 18: 12, 20: 24}
FIGURE cairo1_tiny_bootloader.blake2s.tree2.proof_columns 836
FIGURE cairo1_tiny_bootloader.blake2s.tree2.sampled_values 1004
FIGURE cairo1_tiny_bootloader.blake2s.tree2.queried_values 58520
FIGURE cairo1_tiny_bootloader.blake2s.tree2.decommitment_hashes 984
FIGURE cairo1_tiny_bootloader.blake2s.tree2.claimed_columns 836
FIGURE cairo1_tiny_bootloader.blake2s.tree2.log_size_counts {4: 248, 6: 36, 7: 172, 8: 104, 9: 92, 10: 68, 11: 16, 12: 4, 14: 8, 15: 4, 16: 8, 18: 28, 20: 48}
FIGURE cairo1_tiny_bootloader.blake2s.tree3.proof_columns 8
FIGURE cairo1_tiny_bootloader.blake2s.tree3.sampled_values 8
FIGURE cairo1_tiny_bootloader.blake2s.tree3.queried_values 560
FIGURE cairo1_tiny_bootloader.blake2s.tree3.decommitment_hashes 984
FIGURE cairo1_tiny_bootloader.blake2s.fri.first_layer.witness 70
FIGURE cairo1_tiny_bootloader.blake2s.fri.first_layer.decommitment_hashes 914
FIGURE cairo1_tiny_bootloader.blake2s.fri.inner_layers 19
FIGURE cairo1_tiny_bootloader.blake2s.fri.inner_layers.witness 914
FIGURE cairo1_tiny_bootloader.blake2s.fri.inner_layers.decommitment_hashes 5631
FIGURE cairo1_tiny_bootloader.blake2s.pow.interaction 7094642
FIGURE cairo1_tiny_bootloader.blake2s.pow.oods 9362
FIGURE cairo1_tiny_bootloader.blake2s.pow.fri 69183493
FIGURE cairo1_tiny_bootloader.blake2s.bytes.claim 114629
FIGURE cairo1_tiny_bootloader.blake2s.bytes.interaction_claim 763
FIGURE cairo1_tiny_bootloader.blake2s.bytes.commitments 136
FIGURE cairo1_tiny_bootloader.blake2s.bytes.sampled_values 51960
FIGURE cairo1_tiny_bootloader.blake2s.bytes.decommitments 125992
FIGURE cairo1_tiny_bootloader.blake2s.bytes.queried_values 608872
FIGURE cairo1_tiny_bootloader.blake2s.bytes.fri_proof 226188
FIGURE cairo1_tiny_bootloader.blake2s.bytes.fri_last_layer_poly 28
FIGURE cairo1_tiny_bootloader.blake2s.verify_seconds 0.009
FIGURE cairo1_tiny_bootloader.blake2s.verified yes
FIGURE cairo1_tiny_bootloader.blake2s.wall 0:02.78
FIGURE cairo1_tiny_bootloader.blake2s.peak_rss_kb 2050584
FIGURE cairo0_array_sum.keccak.prove_seconds 54.88
FIGURE cairo0_array_sum.keccak.proof_bincode.bytes 596164
FIGURE cairo0_array_sum.keccak.proof_binary.bytes 494371
FIGURE cairo0_array_sum.keccak.pow_bits 26
FIGURE cairo0_array_sum.keccak.log_blowup_factor 1
FIGURE cairo0_array_sum.keccak.n_queries 70
FIGURE cairo0_array_sum.keccak.fold_step 1
FIGURE cairo0_array_sum.keccak.log_last_layer_degree_bound 0
FIGURE cairo0_array_sum.keccak.trace_lifting_log_size 21
FIGURE cairo0_array_sum.keccak.preprocessed_lifting_log_size 21
FIGURE cairo0_array_sum.keccak.components_enabled 30
FIGURE cairo0_array_sum.keccak.trees 4
FIGURE cairo0_array_sum.keccak.tree0.proof_columns 156
FIGURE cairo0_array_sum.keccak.tree0.sampled_values 41
FIGURE cairo0_array_sum.keccak.tree0.queried_values 10920
FIGURE cairo0_array_sum.keccak.tree0.decommitment_hashes 970
FIGURE cairo0_array_sum.keccak.tree0.claimed_columns 156
FIGURE cairo0_array_sum.keccak.tree0.log_size_counts {4: 17, 5: 1, 6: 31, 7: 3, 8: 6, 9: 1, 10: 1, 11: 1, 12: 1, 13: 1, 14: 7, 15: 62, 16: 8, 17: 1, 18: 10, 19: 1, 20: 4}
FIGURE cairo0_array_sum.keccak.tree1.proof_columns 312
FIGURE cairo0_array_sum.keccak.tree1.sampled_values 312
FIGURE cairo0_array_sum.keccak.tree1.queried_values 21840
FIGURE cairo0_array_sum.keccak.tree1.decommitment_hashes 970
FIGURE cairo0_array_sum.keccak.tree1.claimed_columns 312
FIGURE cairo0_array_sum.keccak.tree1.log_size_counts {4: 253, 6: 27, 7: 1, 8: 3, 11: 1, 12: 1, 14: 2, 15: 1, 16: 3, 18: 12, 20: 8}
FIGURE cairo0_array_sum.keccak.tree2.proof_columns 320
FIGURE cairo0_array_sum.keccak.tree2.sampled_values 440
FIGURE cairo0_array_sum.keccak.tree2.queried_values 22400
FIGURE cairo0_array_sum.keccak.tree2.decommitment_hashes 970
FIGURE cairo0_array_sum.keccak.tree2.claimed_columns 320
FIGURE cairo0_array_sum.keccak.tree2.log_size_counts {4: 204, 6: 28, 7: 4, 8: 12, 11: 4, 12: 4, 14: 8, 15: 4, 16: 8, 18: 28, 20: 16}
FIGURE cairo0_array_sum.keccak.tree3.proof_columns 8
FIGURE cairo0_array_sum.keccak.tree3.sampled_values 8
FIGURE cairo0_array_sum.keccak.tree3.queried_values 560
FIGURE cairo0_array_sum.keccak.tree3.decommitment_hashes 970
FIGURE cairo0_array_sum.keccak.fri.first_layer.witness 70
FIGURE cairo0_array_sum.keccak.fri.first_layer.decommitment_hashes 900
FIGURE cairo0_array_sum.keccak.fri.inner_layers 19
FIGURE cairo0_array_sum.keccak.fri.inner_layers.witness 900
FIGURE cairo0_array_sum.keccak.fri.inner_layers.decommitment_hashes 5465
FIGURE cairo0_array_sum.keccak.pow.interaction 31606531
FIGURE cairo0_array_sum.keccak.pow.oods 9623
FIGURE cairo0_array_sum.keccak.pow.fri 9907255
FIGURE cairo0_array_sum.keccak.bytes.claim 2485
FIGURE cairo0_array_sum.keccak.bytes.interaction_claim 571
FIGURE cairo0_array_sum.keccak.bytes.commitments 136
FIGURE cairo0_array_sum.keccak.bytes.sampled_values 19224
FIGURE cairo0_array_sum.keccak.bytes.decommitments 124200
FIGURE cairo0_array_sum.keccak.bytes.queried_values 229288
FIGURE cairo0_array_sum.keccak.bytes.fri_proof 220204
FIGURE cairo0_array_sum.keccak.bytes.fri_last_layer_poly 28
FIGURE cairo0_array_sum.keccak.verify_seconds 0.011
FIGURE cairo0_array_sum.keccak.verified yes
FIGURE cairo0_array_sum.keccak.wall 0:55.01
FIGURE cairo0_array_sum.keccak.peak_rss_kb 2006444
FIGURE cairo1_tiny_bootloader.keccak.prove_seconds 76.38
FIGURE cairo1_tiny_bootloader.keccak.proof_bincode.bytes 1131364
FIGURE cairo1_tiny_bootloader.keccak.proof_binary.bytes 921509
FIGURE cairo1_tiny_bootloader.keccak.pow_bits 26
FIGURE cairo1_tiny_bootloader.keccak.log_blowup_factor 1
FIGURE cairo1_tiny_bootloader.keccak.n_queries 70
FIGURE cairo1_tiny_bootloader.keccak.fold_step 1
FIGURE cairo1_tiny_bootloader.keccak.log_last_layer_degree_bound 0
FIGURE cairo1_tiny_bootloader.keccak.trace_lifting_log_size 21
FIGURE cairo1_tiny_bootloader.keccak.preprocessed_lifting_log_size 21
FIGURE cairo1_tiny_bootloader.keccak.components_enabled 42
FIGURE cairo1_tiny_bootloader.keccak.trees 4
FIGURE cairo1_tiny_bootloader.keccak.tree0.proof_columns 156
FIGURE cairo1_tiny_bootloader.keccak.tree0.sampled_values 62
FIGURE cairo1_tiny_bootloader.keccak.tree0.queried_values 10920
FIGURE cairo1_tiny_bootloader.keccak.tree0.decommitment_hashes 991
FIGURE cairo1_tiny_bootloader.keccak.tree0.claimed_columns 156
FIGURE cairo1_tiny_bootloader.keccak.tree0.log_size_counts {4: 17, 5: 1, 6: 31, 7: 3, 8: 6, 9: 1, 10: 1, 11: 1, 12: 1, 13: 1, 14: 7, 15: 62, 16: 8, 17: 1, 18: 10, 19: 1, 20: 4}
FIGURE cairo1_tiny_bootloader.keccak.tree1.proof_columns 1114
FIGURE cairo1_tiny_bootloader.keccak.tree1.sampled_values 1114
FIGURE cairo1_tiny_bootloader.keccak.tree1.queried_values 77980
FIGURE cairo1_tiny_bootloader.keccak.tree1.decommitment_hashes 991
FIGURE cairo1_tiny_bootloader.keccak.tree1.claimed_columns 1114
FIGURE cairo1_tiny_bootloader.keccak.tree1.log_size_counts {4: 330, 6: 31, 7: 355, 8: 144, 9: 92, 10: 109, 11: 10, 12: 1, 14: 2, 15: 1, 16: 3, 18: 12, 20: 24}
FIGURE cairo1_tiny_bootloader.keccak.tree2.proof_columns 836
FIGURE cairo1_tiny_bootloader.keccak.tree2.sampled_values 1004
FIGURE cairo1_tiny_bootloader.keccak.tree2.queried_values 58520
FIGURE cairo1_tiny_bootloader.keccak.tree2.decommitment_hashes 991
FIGURE cairo1_tiny_bootloader.keccak.tree2.claimed_columns 836
FIGURE cairo1_tiny_bootloader.keccak.tree2.log_size_counts {4: 248, 6: 36, 7: 172, 8: 104, 9: 92, 10: 68, 11: 16, 12: 4, 14: 8, 15: 4, 16: 8, 18: 28, 20: 48}
FIGURE cairo1_tiny_bootloader.keccak.tree3.proof_columns 8
FIGURE cairo1_tiny_bootloader.keccak.tree3.sampled_values 8
FIGURE cairo1_tiny_bootloader.keccak.tree3.queried_values 560
FIGURE cairo1_tiny_bootloader.keccak.tree3.decommitment_hashes 991
FIGURE cairo1_tiny_bootloader.keccak.fri.first_layer.witness 70
FIGURE cairo1_tiny_bootloader.keccak.fri.first_layer.decommitment_hashes 921
FIGURE cairo1_tiny_bootloader.keccak.fri.inner_layers 19
FIGURE cairo1_tiny_bootloader.keccak.fri.inner_layers.witness 921
FIGURE cairo1_tiny_bootloader.keccak.fri.inner_layers.decommitment_hashes 5679
FIGURE cairo1_tiny_bootloader.keccak.pow.interaction 8657675
FIGURE cairo1_tiny_bootloader.keccak.pow.oods 107131
FIGURE cairo1_tiny_bootloader.keccak.pow.fri 55425628
FIGURE cairo1_tiny_bootloader.keccak.bytes.claim 114629
FIGURE cairo1_tiny_bootloader.keccak.bytes.interaction_claim 763
FIGURE cairo1_tiny_bootloader.keccak.bytes.commitments 136
FIGURE cairo1_tiny_bootloader.keccak.bytes.sampled_values 51960
FIGURE cairo1_tiny_bootloader.keccak.bytes.decommitments 126888
FIGURE cairo1_tiny_bootloader.keccak.bytes.queried_values 608872
FIGURE cairo1_tiny_bootloader.keccak.bytes.fri_proof 228060
FIGURE cairo1_tiny_bootloader.keccak.bytes.fri_last_layer_poly 28
FIGURE cairo1_tiny_bootloader.keccak.verify_seconds 0.016
FIGURE cairo1_tiny_bootloader.keccak.verified yes
FIGURE cairo1_tiny_bootloader.keccak.wall 1:16.60
FIGURE cairo1_tiny_bootloader.keccak.peak_rss_kb 2775296
```

## Step 4: the preprocessed root

`ci.sh preprocessed` reruns step 2's four proofs, then `m1-driver root` computes the preprocessed commitment for the parameters file without proving and compares it with tree 0's root inside each proof.

From the source at the pinned commit (`crates/prover/src/prover.rs:130-185`), the preprocessed tree is the interpolation of the variant's columns (`gen_trace`), committed with blowup `log_blowup_factor` and lifted to `preprocessed_lifting_log_size`. Under `LiftingSizePolicy::Auto` that height is `variant.max_log_trace_size() + log_blowup_factor`. So the root depends on the variant, the Merkle hash, the blowup and the lifting policy, not on the program. Under `Fixed(n)` it depends on `n`. Under `AtLeastPreprocessed` (the policy upstream's circuit registries use) it also depends on the program's trace height, through `max(trace, preprocessed)`.

What an on-chain verifier must pin: `verify_cairo_ex` takes `stark_proof.commitments[0]` from the proof and mixes it into the channel without comparing it to anything (`crates/cairo-air/src/verifier.rs:285-292`). It also takes `preprocessed_trace_variant` and the `PcsConfig` (including `preprocessed_lifting_log_size`) from the proof. UNVERIFIED consequence, by reading only: a prover could commit to preprocessed columns of their choosing and be checked against constraints over those columns. An on-chain verifier must pin the root for the one variant, hash, blowup and lifting height it accepts, and reject a proof whose `commitments[0]`, variant or lifting sizes differ.

### Run 47736951271 (`702a225`)

Tree 0 root, as printed, identical for both programs under each channel:

```
FIGURE cairo0_array_sum.blake2s.tree0_root 068d1166c9f9f0ec247641ca391ee8396170e69343dfcacc632f9638670d2bec
FIGURE cairo1_tiny_bootloader.blake2s.tree0_root 068d1166c9f9f0ec247641ca391ee8396170e69343dfcacc632f9638670d2bec
FIGURE cairo0_array_sum.keccak.tree0_root 53709e5d066246cf1364536d8d0bda0558c90c1eb6f0bf35bee013287b2362e3
FIGURE cairo1_tiny_bootloader.keccak.tree0_root 53709e5d066246cf1364536d8d0bda0558c90c1eb6f0bf35bee013287b2362e3
```

This supports "the root depends on the variant and the channel, not the program" for the Auto policy. The standalone computation panicked (`PEDERSEN_TABLE_9 accessed before initialization`), because `prove_cairo` calls `warm_pedersen_pp_trace` first and the driver did not. Fixed in the next commit. `step=preprocessed` now only computes the two roots and compares them with the constants above.

### Run 47738888457 (`a5cb5bd`): the computed roots equal the roots in the proofs

As printed:

```
FIGURE driver_build.wall 9:28.45
FIGURE driver_build.peak_rss_kb 3324228
FIGURE preprocessed.keccak_root 53709e5d066246cf1364536d8d0bda0558c90c1eb6f0bf35bee013287b2362e3
FIGURE preprocessed.keccak_seconds 3.99
FIGURE preprocessed.keccak_lifting_log_size 21
FIGURE preprocessed.blake2s_root 068d1166c9f9f0ec247641ca391ee8396170e69343dfcacc632f9638670d2bec
FIGURE preprocessed.blake2s_seconds 0.14
FIGURE preprocessed.blake2s_lifting_log_size 21
FIGURE preprocessed.wall 0:04.16
FIGURE preprocessed.peak_rss_kb 1226096
FIGURE blake2s.root_equals_proofs yes
FIGURE keccak.root_equals_proofs yes
```

For `canonical_small`, blowup 1 (log) and the Auto policy, the Keccak preprocessed root is `53709e5d066246cf1364536d8d0bda0558c90c1eb6f0bf35bee013287b2362e3`. It takes 3.99 s to compute on the runner, within a 4.16 s process with a 1.2 GB peak. That is cheap enough to recompute in CI as a check of any pinned constant. The Blake2s root takes 0.14 s.

## Step 5: the recursive route

`ci.sh recursive` builds upstream's `leaf_prover` and `stwo_run_and_prove_recursive_tree` and runs them on upstream's committed test registry `crates/stwo_run_and_prove_recursive_tree/test_data/canonical_small_for_tests_circuit_registry.json`. Upstream commits no full production registry, only `circuit_registry_definitions/production/definition.json`. A full registry would have to be generated first (with `circuit_params --registry`), so this spike does not attempt the production route.

- `leaf_prover` does not take an existing Cairo proof. It runs and proves the leaf simple bootloader itself under the registry's Cairo parameters (test registry: Blake2s, 16 proof-of-work bits, blowup 1, 70 queries, fold step 4, `canonical_small`, `at_least_preprocessed`), then proves the leaf verifier circuit over that proof. The task is our tiny Cairo 1 executable; if that fails, upstream's `simple_output` test task runs instead.
- The tree binary self-folds the one leaf to a root, first in its default format (`cairo_verifier`: the felt stream for the Cairo circuit verifier, proven under the registry's `cairo_verifier_root` config: 24 proof-of-work bits, blowup 3 (log), 24 queries, fold step 4), then in the `circuit` format (the serialized circuit proof bytes).
- Root shape from the registry: circuit components `eq` (log size 20), `qm31_ops` (23), `m31_to_u32` (20), `triple_xor` (19) and `blake_g_gate` (23). The root proof's own tree and FRI shape is not printed: the binary only writes serialized bytes, and parsing them needs more driver code.

From the source (`crates/stwo_run_and_prove_recursive_tree/src/fold.rs`), what assumes Blake2s or Poseidon in producing the root:

- `ProofFormat` has only `CairoVerifier` (calls `prove_fold::<Blake2sMerkleChannel>`), `PoseidonCairoVerifier` (`prove_fold::<Poseidon252MerkleChannel>`), `Circuit` and `ApplicativeCircuit` (both `Blake2sMerkleChannel`), at lines 215-295.
- Each root's circuit hash is checked against the registry: `cairo_verifier_root.blake_circuit_hash` or `poseidon_circuit_hash`. The registry has no Keccak entry.
- `HashDigest`, used to extract the root and circuit hash, is implemented only for `Blake2sHash` and `Poseidon252Hash` (lines 371-391).
- The `cairo_verifier` serialisation needs `CairoSerialize` on the hash, which Keccak lacks.
- The children stay Blake2s: the multiverifier circuit checks its inputs' Merkle paths with Blake2s gates (`blake_g_gate`).

What a Keccak root would need, from the source, with no fork attempted: `prove_fold` is already generic over `MC: MerkleChannel` with `SimdBackend: BackendForChannel<MC>`, which Keccak satisfies. A fork would add a `ProofFormat` variant calling `prove_fold::<Keccak256MerkleChannel>`, a `HashDigest` impl for `Keccak256Hash`, a Keccak root circuit hash in the registry (computed with `compute_circuit_hash::<Keccak256MerkleHasher>`), and an output in the `circuit` byte format or bincode rather than the felt stream. UNVERIFIED: that `prove_circuit_assignment_with_channel` and `compute_circuit_hash` have no Blake2s-only bound further down.

### Runs 47738900488, 47746747090 and 47748312148: the leaf prover needs more than 13 GB

- Run 47738900488 (`702a225`, no memory cap): the runner lost contact with GitHub after 54 minutes and no log survived. UNVERIFIED cause; the next run points to memory.
- Run 47746747090 (`6d1d7a8`): `sudo systemd-run --scope` around each command ended it with SIGTERM after about 10 s. That was the wrapper, not the prover. It was replaced with a plain cgroup.
- Run 47748312148 (`cc60054`), as printed:

```
FIGURE wrapper_selftest.cgroup.sleep ok
FIGURE wrapper_selftest.cgroup.cap killed_exit_137
FIGURE recursive_build.wall 7:24.19
FIGURE recursive_build.peak_rss_kb 3047288
FIGURE leaf_cairo1_tiny.wall 0:10.92
FIGURE leaf_cairo1_tiny.peak_rss_kb 13634716
FIGURE leaf_cairo1_tiny.outcome killed_memory_cap
FIGURE leaf_simple_output.wall 0:10.94
FIGURE leaf_simple_output.peak_rss_kb 13633988
FIGURE leaf_simple_output.outcome killed_memory_cap
Memory cgroup out of memory: Killed process 10456 (leaf-prover) total-vm:17292132kB, anon-rss:13602612kB, file-rss:32512kB
Memory cgroup out of memory: Killed process 10512 (leaf-prover) total-vm:16332912kB, anon-rss:13602392kB, file-rss:31836kB
no leaf proved; no fold to run
```

The first wall of the recursive route: upstream's `leaf_prover`, with upstream's smallest committed registry (`canonical_small_for_tests`), reaches the 13 GB cap within 11 s on both tasks, ours and upstream's own `simple_output` test task. No leaf was produced, so no fold ran and no root was measured. As the brief says, the step stops here. No larger runner and no smaller configuration were tried.

Where in the leaf prover, from the source and the log (`crates/leaf_prover/src/prove_leaf.rs`): the log reaches the summary printed after `pad_to_targets` (lines 178-191), which comes after the Cairo proof (pow bits 16, trace log size 20). So the Cairo proof finished and the memory went in the steps after: `PreprocessedCircuit::preprocess_circuit` on the padded verifier circuit (line 196), then proving that circuit. The registry pads the verifier circuit's components to fixed log sizes (`default` config: `qm31_ops` 23, `blake_g_gate` 23, `eq` 20, `m31_to_u32` 20, `triple_xor` 19). So the circuit is 2^23 rows tall whatever the task. UNVERIFIED which of the two steps hit the cap; a tracing span per step would show it.

What upstream documents: no README in the repository states a memory requirement for these binaries. Upstream's own CI runs the leaf prover's and the recursive tree's slow tests on `namespace-profile-starkware-libs-proving-dev-32-128-ubuntu-24-04-amd64` (`.github/workflows/proving-utils-ci.yml:49-68`). That label reads as 32 CPUs and 128 GB; this is inferred from the label name, not confirmed from Namespace's documentation.

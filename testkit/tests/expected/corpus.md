#### corpus: wide_fib_cairo_defaults (3559 mutants)

| class | mutants | raw accepted | raw panicked | raw rejected by | sound core |
|---|---:|---:|---:|---|---|
| byte:append 1 zero | 1 | 0 | 0 | Decode(Custom()) x1 | 1 Decode(Custom()) x1 |
| byte:append 32 x 0xff | 1 | 0 | 0 | Decode(Custom()) x1 | 1 Decode(Custom()) x1 |
| byte:append 8 zeros | 1 | 0 | 0 | Decode(Custom()) x1 | 1 Decode(Custom()) x1 |
| byte:append the proof again | 1 | 0 | 0 | Decode(Custom()) x1 | 1 Decode(Custom()) x1 |
| byte:flip [commitments] | 832 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x64; OodsProofOfWork x768 | 3 CommitmentCountMismatch x64; 4 Verify(OodsProofOfWork) x768 |
| byte:flip [config] | 256 | 256 | 0 | - | 2 ConfigMismatch x256 |
| byte:flip [decommitments] | 632 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x8; Merkle(RootMismatch) x624 | 10 PreprocessedNotEmpty x8; 4 Verify(Merkle(RootMismatch)) x624 |
| byte:flip [fri.first_layer.decommitment] | 192 | 0 | 0 | Fri(FirstLayerCommitmentInvalid) x192 | 4 Verify(Fri(FirstLayerCommitmentInvalid)) x192 |
| byte:flip [fri.first_layer.fri_witness] | 24 | 0 | 0 | Fri(FirstLayerCommitmentInvalid) x24 | 14 NonCanonicalFieldElement x1; 4 Verify(Fri(FirstLayerCommitmentInvalid)) x23 |
| byte:flip [fri.inner_layers] | 352 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x336; Fri(ProofOfWork) x16 | 14 NonCanonicalFieldElement x1; 4 Verify(Fri(InnerLayerCommitmentInvalid)) x335; 4 Verify(Fri(ProofOfWork)) x16 |
| byte:flip [fri.proof_of_work] | 64 | 0 | 0 | Fri(ProofOfWork) x64 | 4 Verify(Fri(ProofOfWork)) x64 |
| byte:flip [oods_proof_of_work] | 64 | 0 | 0 | OodsProofOfWork x64 | 4 Verify(OodsProofOfWork) x64 |
| byte:flip [queried_values] | 792 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x16; Merkle(RootMismatch) x776 | 13 QueryDependentLengthExceeded x16; 14 NonCanonicalFieldElement x27; 4 Verify(Merkle(RootMismatch)) x749 |
| byte:flip [sampled_values] | 48 | 0 | 1 | Decode(Io(Kind(UnexpectedEof))) x24; OodsNotMatching x23; panicked at core/fields/m31.rs:98 x1 | 14 NonCanonicalFieldElement x1; 4 Verify(Fri(ProofOfWork)) x23; 7 SampledValuesShapeMismatch x24 |
| byte:truncate [commitments] | 3 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x3 | 1 Decode(SizeLimit) x3 |
| byte:truncate [config] | 5 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x5 | 1 Decode(SizeLimit) x5 |
| byte:truncate [decommitments] | 18 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x18 | 1 Decode(SizeLimit) x18 |
| byte:truncate [fri.first_layer.commitment] | 3 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x3 | 1 Decode(SizeLimit) x3 |
| byte:truncate [fri.first_layer.decommitment] | 9 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x9 | 1 Decode(SizeLimit) x9 |
| byte:truncate [fri.first_layer.fri_witness] | 3 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x3 | 1 Decode(SizeLimit) x3 |
| byte:truncate [fri.inner_layers] | 15 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x15 | 1 Decode(SizeLimit) x15 |
| byte:truncate [fri.last_layer_poly] | 5 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x5 | 1 Decode(SizeLimit) x5 |
| byte:truncate [fri.proof_of_work] | 4 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x4 | 1 Decode(SizeLimit) x4 |
| byte:truncate [oods_proof_of_work] | 3 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x3 | 1 Decode(SizeLimit) x3 |
| byte:truncate [queried_values] | 31 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x31 | 1 Decode(SizeLimit) x31 |
| byte:truncate [sampled_values] | 5 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x5 | 1 Decode(SizeLimit) x5 |
| byte:zero 256 [decommitments] | 8 | 0 | 0 | Merkle(RootMismatch) x8 | 4 Verify(Merkle(RootMismatch)) x8 |
| byte:zero 256 [fri.first_layer.decommitment] | 2 | 0 | 0 | Fri(FirstLayerCommitmentInvalid) x2 | 4 Verify(Fri(FirstLayerCommitmentInvalid)) x2 |
| byte:zero 256 [fri.first_layer.fri_witness] | 1 | 0 | 0 | Fri(FirstLayerCommitmentInvalid) x1 | 4 Verify(Fri(FirstLayerCommitmentInvalid)) x1 |
| byte:zero 256 [fri.inner_layers] | 5 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x1; Fri(InnerLayerCommitmentInvalid) x4 | 13 QueryDependentLengthExceeded x1; 4 Verify(Fri(InnerLayerCommitmentInvalid)) x4 |
| byte:zero 256 [queried_values] | 13 | 0 | 0 | Decode(Custom()) x2; Decode(Io(Kind(UnexpectedEof))) x10; Merkle(RootMismatch) x1 | 13 QueryDependentLengthExceeded x12; 4 Verify(Merkle(RootMismatch)) x1 |
| byte:zero 256 [sampled_values] | 3 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x3 | 7 SampledValuesShapeMismatch x3 |
| byte:zero 32 [decommitments] | 8 | 0 | 0 | Merkle(RootMismatch) x8 | 4 Verify(Merkle(RootMismatch)) x8 |
| byte:zero 32 [fri.first_layer.decommitment] | 2 | 0 | 0 | Fri(FirstLayerCommitmentInvalid) x2 | 4 Verify(Fri(FirstLayerCommitmentInvalid)) x2 |
| byte:zero 32 [fri.first_layer.fri_witness] | 1 | 0 | 0 | Fri(FirstLayerCommitmentInvalid) x1 | 4 Verify(Fri(FirstLayerCommitmentInvalid)) x1 |
| byte:zero 32 [fri.inner_layers] | 5 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x5 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x5 |
| byte:zero 32 [queried_values] | 13 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x1; Merkle(RootMismatch) x12 | 13 QueryDependentLengthExceeded x1; 4 Verify(Merkle(RootMismatch)) x12 |
| byte:zero 32 [sampled_values] | 3 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x3 | 7 SampledValuesShapeMismatch x3 |
| byte:zero 4 [decommitments] | 8 | 0 | 0 | Merkle(RootMismatch) x8 | 4 Verify(Merkle(RootMismatch)) x8 |
| byte:zero 4 [fri.first_layer.decommitment] | 2 | 0 | 0 | Fri(FirstLayerCommitmentInvalid) x2 | 4 Verify(Fri(FirstLayerCommitmentInvalid)) x2 |
| byte:zero 4 [fri.first_layer.fri_witness] | 1 | 0 | 0 | Fri(FirstLayerCommitmentInvalid) x1 | 4 Verify(Fri(FirstLayerCommitmentInvalid)) x1 |
| byte:zero 4 [fri.inner_layers] | 5 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x5 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x5 |
| byte:zero 4 [queried_values] | 13 | 0 | 0 | Merkle(RootMismatch) x13 | 4 Verify(Merkle(RootMismatch)) x13 |
| byte:zero 4 [sampled_values] | 2 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x2 | 7 SampledValuesShapeMismatch x2 |
| statement:fold_step + 1 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| statement:log_blowup_factor + 1 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| statement:log_last_layer_degree_bound + 1 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| statement:log_n_rows + 1 | 1 | 0 | 0 | OodsProofOfWork x1 | 2 ConfigMismatch x1 |
| statement:log_n_rows - 1 | 1 | 0 | 0 | OodsProofOfWork x1 | 2 ConfigMismatch x1 |
| statement:n_queries + 1 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| statement:n_queries - 1 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| statement:n_queries / 2 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| statement:pow_bits - 1 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| statement:pow_bits / 2 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| statement:pow_bits = 0 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| struct:commitments: extra root inserted before the last | 1 | 1 | 0 | - | 3 CommitmentCountMismatch x1 |
| struct:commitments: last root removed | 1 | 0 | 0 | OodsProofOfWork x1 | 3 CommitmentCountMismatch x1 |
| struct:commitments[0] changed | 1 | 0 | 0 | OodsProofOfWork x1 | 4 Verify(OodsProofOfWork) x1 |
| struct:commitments[1] changed | 1 | 0 | 0 | OodsProofOfWork x1 | 4 Verify(OodsProofOfWork) x1 |
| struct:commitments[2] changed | 1 | 0 | 0 | OodsProofOfWork x1 | 4 Verify(OodsProofOfWork) x1 |
| struct:config (inside the proof): log_blowup_factor + 1 | 1 | 1 | 0 | - | 2 ConfigMismatch x1 |
| struct:config (inside the proof): n_queries + 1 | 1 | 1 | 0 | - | 2 ConfigMismatch x1 |
| struct:config (inside the proof): pow_bits - 1 | 1 | 1 | 0 | - | 2 ConfigMismatch x1 |
| struct:config (inside the proof): trace_lifting_log_size + 1 | 1 | 1 | 0 | - | 2 ConfigMismatch x1 |
| struct:decommitments[1] extra node appended | 1 | 0 | 0 | Merkle(WitnessTooLong) x1 | 4 Verify(Merkle(WitnessTooLong)) x1 |
| struct:decommitments[1] last node changed | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 4 Verify(Merkle(RootMismatch)) x1 |
| struct:decommitments[1] last node removed | 1 | 0 | 0 | Merkle(WitnessTooShort) x1 | 4 Verify(Merkle(WitnessTooShort)) x1 |
| struct:decommitments[1] node 0 changed | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 4 Verify(Merkle(RootMismatch)) x1 |
| struct:decommitments[2] extra node appended | 1 | 0 | 0 | Merkle(WitnessTooLong) x1 | 4 Verify(Merkle(WitnessTooLong)) x1 |
| struct:decommitments[2] last node changed | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 4 Verify(Merkle(RootMismatch)) x1 |
| struct:decommitments[2] last node removed | 1 | 0 | 0 | Merkle(WitnessTooShort) x1 | 4 Verify(Merkle(WitnessTooShort)) x1 |
| struct:decommitments[2] node 0 changed | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 4 Verify(Merkle(RootMismatch)) x1 |
| struct:fri layer 0 commitment changed | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| struct:fri layer 0 decommitment extra node appended | 1 | 0 | 0 | Fri(FirstLayerCommitmentInvalid) x1 | 4 Verify(Fri(FirstLayerCommitmentInvalid)) x1 |
| struct:fri layer 0 decommitment last node removed | 1 | 0 | 0 | Fri(FirstLayerCommitmentInvalid) x1 | 4 Verify(Fri(FirstLayerCommitmentInvalid)) x1 |
| struct:fri layer 0 decommitment node 0 changed | 1 | 0 | 0 | Fri(FirstLayerCommitmentInvalid) x1 | 4 Verify(Fri(FirstLayerCommitmentInvalid)) x1 |
| struct:fri layer 0 last witness changed | 1 | 0 | 0 | Fri(FirstLayerCommitmentInvalid) x1 | 4 Verify(Fri(FirstLayerCommitmentInvalid)) x1 |
| struct:fri layer 0 witness[0] changed | 1 | 0 | 0 | Fri(FirstLayerCommitmentInvalid) x1 | 4 Verify(Fri(FirstLayerCommitmentInvalid)) x1 |
| struct:fri layer 1 commitment changed | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| struct:fri layer 1 decommitment extra node appended | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 1 decommitment last node removed | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 1 decommitment node 0 changed | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 1 last witness changed | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 1 witness[0] changed | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 2 commitment changed | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| struct:fri layer 2 decommitment extra node appended | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 2 decommitment last node removed | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 2 decommitment node 0 changed | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 2 last witness changed | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 2 witness[0] changed | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 3 commitment changed | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| struct:fri layer 3 decommitment extra node appended | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 3 decommitment last node removed | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 3 decommitment node 0 changed | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 3 last witness changed | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 3 witness[0] changed | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 4 commitment changed | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| struct:fri layer 4 decommitment extra node appended | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 4 decommitment last node removed | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 4 decommitment node 0 changed | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 4 last witness changed | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 4 witness[0] changed | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 5 commitment changed | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| struct:fri layer 5 decommitment extra node appended | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 5 decommitment last node removed | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 5 decommitment node 0 changed | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 5 last witness changed | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 5 witness[0] changed | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 6 commitment changed | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| struct:fri layer 6 decommitment extra node appended | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 6 decommitment last node removed | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 6 decommitment node 0 changed | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 6 last witness changed | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 6 witness[0] changed | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 7 commitment changed | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| struct:fri layer 7 decommitment extra node appended | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 7 last witness changed | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 7 witness[0] changed | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 8 commitment changed | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| struct:fri layer 8 decommitment extra node appended | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 9 commitment changed | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| struct:fri layer 9 decommitment extra node appended | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri: last inner layer duplicated | 1 | 0 | 0 | Fri(InvalidNumFriLayers) x1 | 11 FriInnerLayerCountMismatch x1 |
| struct:fri: last inner layer removed | 1 | 0 | 0 | Fri(InvalidNumFriLayers) x1 | 11 FriInnerLayerCountMismatch x1 |
| struct:fri: last_layer_poly coefficient 0 changed | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| struct:fri: last_layer_poly last coefficient changed | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| struct:fri: proof_of_work nonce + 1 | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| struct:fri: proof_of_work nonce top bit flipped | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| struct:oods_proof_of_work nonce + 1 | 1 | 0 | 0 | OodsProofOfWork x1 | 4 Verify(OodsProofOfWork) x1 |
| struct:oods_proof_of_work nonce top bit flipped | 1 | 0 | 0 | OodsProofOfWork x1 | 4 Verify(OodsProofOfWork) x1 |
| struct:queried_values[1]: openings of queries 0 and 1 swapped | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 4 Verify(Merkle(RootMismatch)) x1 |
| struct:queried_values[1][0][0] changed | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 4 Verify(Merkle(RootMismatch)) x1 |
| struct:queried_values[1][0][0] non-canonical | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 14 NonCanonicalFieldElement x1 |
| struct:queried_values[1][99][0] changed | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 4 Verify(Merkle(RootMismatch)) x1 |
| struct:queried_values[2]: openings of queries 0 and 1 swapped | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 4 Verify(Merkle(RootMismatch)) x1 |
| struct:queried_values[2][0][0] changed | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 4 Verify(Merkle(RootMismatch)) x1 |
| struct:queried_values[2][0][0] non-canonical | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 14 NonCanonicalFieldElement x1 |
| struct:queried_values[2][7][0] changed | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 4 Verify(Merkle(RootMismatch)) x1 |
| struct:sampled_values[1][0][0] changed | 1 | 0 | 0 | OodsNotMatching x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| struct:sampled_values[1][0][0] non-canonical | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 14 NonCanonicalFieldElement x1 |
| struct:sampled_values[1][99][0] changed | 1 | 0 | 0 | OodsNotMatching x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| struct:sampled_values[2][0][0] changed | 1 | 0 | 0 | OodsNotMatching x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| struct:sampled_values[2][0][0] non-canonical | 1 | 0 | 1 | panicked at core/fields/m31.rs:82 x1 | 14 NonCanonicalFieldElement x1 |
| struct:sampled_values[2][7][0] changed | 1 | 0 | 0 | OodsNotMatching x1 | 4 Verify(Fri(ProofOfWork)) x1 |

#### corpus: wide_fib_cairo_log5 (3515 mutants)

| class | mutants | raw accepted | raw panicked | raw rejected by | sound core |
|---|---:|---:|---:|---|---|
| byte:append 1 zero | 1 | 0 | 0 | Decode(Custom()) x1 | 1 Decode(Custom()) x1 |
| byte:append 32 x 0xff | 1 | 0 | 0 | Decode(Custom()) x1 | 1 Decode(Custom()) x1 |
| byte:append 8 zeros | 1 | 0 | 0 | Decode(Custom()) x1 | 1 Decode(Custom()) x1 |
| byte:append the proof again | 1 | 0 | 0 | Decode(Custom()) x1 | 1 Decode(Custom()) x1 |
| byte:flip [commitments] | 832 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x64; OodsProofOfWork x768 | 3 CommitmentCountMismatch x64; 4 Verify(OodsProofOfWork) x768 |
| byte:flip [config] | 256 | 256 | 0 | - | 2 ConfigMismatch x256 |
| byte:flip [decommitments] | 184 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x8; Merkle(RootMismatch) x176 | 10 PreprocessedNotEmpty x8; 4 Verify(Merkle(RootMismatch)) x176 |
| byte:flip [fri.first_layer.decommitment] | 8 | 0 | 0 | Fri(FirstLayerCommitmentInvalid) x8 | 4 Verify(Fri(FirstLayerCommitmentInvalid)) x8 |
| byte:flip [fri.first_layer.fri_witness] | 40 | 0 | 0 | Fri(FirstLayerCommitmentInvalid) x40 | 14 NonCanonicalFieldElement x1; 4 Verify(Fri(FirstLayerCommitmentInvalid)) x39 |
| byte:flip [fri.inner_layers] | 32 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x16; Fri(ProofOfWork) x16 | 13 QueryDependentLengthExceeded x16; 4 Verify(Fri(ProofOfWork)) x16 |
| byte:flip [fri.proof_of_work] | 64 | 0 | 0 | Fri(ProofOfWork) x64 | 4 Verify(Fri(ProofOfWork)) x64 |
| byte:flip [oods_proof_of_work] | 64 | 0 | 0 | OodsProofOfWork x64 | 4 Verify(OodsProofOfWork) x64 |
| byte:flip [queried_values] | 1560 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x56; Merkle(RootMismatch) x1504 | 13 QueryDependentLengthExceeded x56; 14 NonCanonicalFieldElement x53; 4 Verify(Merkle(RootMismatch)) x1451 |
| byte:flip [sampled_values] | 208 | 0 | 7 | Decode(Io(Kind(UnexpectedEof))) x56; OodsNotMatching x145; panicked at core/fields/m31.rs:98 x7 | 14 NonCanonicalFieldElement x7; 4 Verify(Fri(ProofOfWork)) x145; 7 SampledValuesShapeMismatch x56 |
| byte:truncate [commitments] | 3 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x3 | 1 Decode(SizeLimit) x3 |
| byte:truncate [config] | 5 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x5 | 1 Decode(SizeLimit) x5 |
| byte:truncate [decommitments] | 6 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x6 | 1 Decode(SizeLimit) x6 |
| byte:truncate [fri.first_layer.commitment] | 3 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x3 | 1 Decode(SizeLimit) x3 |
| byte:truncate [fri.first_layer.decommitment] | 3 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x3 | 1 Decode(SizeLimit) x3 |
| byte:truncate [fri.first_layer.fri_witness] | 3 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x3 | 1 Decode(SizeLimit) x3 |
| byte:truncate [fri.inner_layers] | 3 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x3 | 1 Decode(SizeLimit) x3 |
| byte:truncate [fri.last_layer_poly] | 5 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x5 | 1 Decode(SizeLimit) x5 |
| byte:truncate [fri.proof_of_work] | 4 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x4 | 1 Decode(SizeLimit) x4 |
| byte:truncate [oods_proof_of_work] | 3 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x3 | 1 Decode(SizeLimit) x3 |
| byte:truncate [queried_values] | 55 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x55 | 1 Decode(SizeLimit) x55 |
| byte:truncate [sampled_values] | 10 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x10 | 1 Decode(SizeLimit) x10 |
| byte:zero 256 [decommitments] | 4 | 0 | 0 | Decode(Custom()) x1; Merkle(RootMismatch) x3 | 4 Verify(Merkle(RootMismatch)) x3; 9 QueriedValuesShapeMismatch x1 |
| byte:zero 256 [queried_values] | 25 | 0 | 0 | Decode(Custom()) x5; Decode(Io(Kind(UnexpectedEof))) x20 | 13 QueryDependentLengthExceeded x25 |
| byte:zero 256 [sampled_values] | 3 | 0 | 0 | Decode(Custom()) x1; Decode(Io(Kind(UnexpectedEof))) x2 | 7 SampledValuesShapeMismatch x3 |
| byte:zero 32 [decommitments] | 4 | 0 | 0 | Merkle(RootMismatch) x4 | 4 Verify(Merkle(RootMismatch)) x4 |
| byte:zero 32 [queried_values] | 25 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x5; Merkle(RootMismatch) x20 | 13 QueryDependentLengthExceeded x5; 4 Verify(Merkle(RootMismatch)) x20 |
| byte:zero 32 [sampled_values] | 3 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x3 | 7 SampledValuesShapeMismatch x3 |
| byte:zero 4 [decommitments] | 4 | 0 | 0 | Merkle(RootMismatch) x4 | 4 Verify(Merkle(RootMismatch)) x4 |
| byte:zero 4 [queried_values] | 23 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x1; Merkle(RootMismatch) x22 | 13 QueryDependentLengthExceeded x1; 4 Verify(Merkle(RootMismatch)) x22 |
| byte:zero 4 [sampled_values] | 3 | 0 | 0 | OodsNotMatching x3 | 4 Verify(Fri(ProofOfWork)) x3 |
| statement:fold_step + 1 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| statement:log_blowup_factor + 1 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| statement:log_last_layer_degree_bound + 1 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| statement:log_n_rows + 1 | 1 | 0 | 0 | OodsProofOfWork x1 | 2 ConfigMismatch x1 |
| statement:log_n_rows - 1 | 1 | 0 | 0 | OodsProofOfWork x1 | 2 ConfigMismatch x1 |
| statement:n_queries + 1 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| statement:n_queries - 1 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| statement:n_queries / 2 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| statement:pow_bits - 1 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| statement:pow_bits / 2 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| statement:pow_bits = 0 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| struct:commitments: extra root inserted before the last | 1 | 1 | 0 | - | 3 CommitmentCountMismatch x1 |
| struct:commitments: last root removed | 1 | 0 | 0 | OodsProofOfWork x1 | 3 CommitmentCountMismatch x1 |
| struct:commitments[0] changed | 1 | 0 | 0 | OodsProofOfWork x1 | 4 Verify(OodsProofOfWork) x1 |
| struct:commitments[1] changed | 1 | 0 | 0 | OodsProofOfWork x1 | 4 Verify(OodsProofOfWork) x1 |
| struct:commitments[2] changed | 1 | 0 | 0 | OodsProofOfWork x1 | 4 Verify(OodsProofOfWork) x1 |
| struct:config (inside the proof): log_blowup_factor + 1 | 1 | 1 | 0 | - | 2 ConfigMismatch x1 |
| struct:config (inside the proof): n_queries + 1 | 1 | 1 | 0 | - | 2 ConfigMismatch x1 |
| struct:config (inside the proof): pow_bits - 1 | 1 | 1 | 0 | - | 2 ConfigMismatch x1 |
| struct:config (inside the proof): trace_lifting_log_size + 1 | 1 | 1 | 0 | - | 2 ConfigMismatch x1 |
| struct:decommitments[1] extra node appended | 1 | 0 | 0 | Merkle(WitnessTooLong) x1 | 4 Verify(Merkle(WitnessTooLong)) x1 |
| struct:decommitments[1] last node changed | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 4 Verify(Merkle(RootMismatch)) x1 |
| struct:decommitments[1] last node removed | 1 | 0 | 0 | Merkle(WitnessTooShort) x1 | 4 Verify(Merkle(WitnessTooShort)) x1 |
| struct:decommitments[1] node 0 changed | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 4 Verify(Merkle(RootMismatch)) x1 |
| struct:decommitments[2] extra node appended | 1 | 0 | 0 | Merkle(WitnessTooLong) x1 | 4 Verify(Merkle(WitnessTooLong)) x1 |
| struct:decommitments[2] last node changed | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 4 Verify(Merkle(RootMismatch)) x1 |
| struct:decommitments[2] last node removed | 1 | 0 | 0 | Merkle(WitnessTooShort) x1 | 4 Verify(Merkle(WitnessTooShort)) x1 |
| struct:decommitments[2] node 0 changed | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 4 Verify(Merkle(RootMismatch)) x1 |
| struct:fri layer 0 commitment changed | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| struct:fri layer 0 decommitment extra node appended | 1 | 0 | 0 | Fri(FirstLayerCommitmentInvalid) x1 | 4 Verify(Fri(FirstLayerCommitmentInvalid)) x1 |
| struct:fri layer 0 decommitment last node removed | 1 | 0 | 0 | Fri(FirstLayerCommitmentInvalid) x1 | 4 Verify(Fri(FirstLayerCommitmentInvalid)) x1 |
| struct:fri layer 0 decommitment node 0 changed | 1 | 0 | 0 | Fri(FirstLayerCommitmentInvalid) x1 | 4 Verify(Fri(FirstLayerCommitmentInvalid)) x1 |
| struct:fri layer 0 last witness changed | 1 | 0 | 0 | Fri(FirstLayerCommitmentInvalid) x1 | 4 Verify(Fri(FirstLayerCommitmentInvalid)) x1 |
| struct:fri layer 0 witness[0] changed | 1 | 0 | 0 | Fri(FirstLayerCommitmentInvalid) x1 | 4 Verify(Fri(FirstLayerCommitmentInvalid)) x1 |
| struct:fri layer 1 commitment changed | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| struct:fri layer 1 decommitment extra node appended | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 1 last witness changed | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 1 witness[0] changed | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 2 commitment changed | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| struct:fri layer 2 decommitment extra node appended | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 3 commitment changed | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| struct:fri layer 3 decommitment extra node appended | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 4 commitment changed | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| struct:fri layer 4 decommitment extra node appended | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri: last inner layer duplicated | 1 | 0 | 0 | Fri(InvalidNumFriLayers) x1 | 11 FriInnerLayerCountMismatch x1 |
| struct:fri: last inner layer removed | 1 | 0 | 0 | Fri(InvalidNumFriLayers) x1 | 11 FriInnerLayerCountMismatch x1 |
| struct:fri: last_layer_poly coefficient 0 changed | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| struct:fri: last_layer_poly last coefficient changed | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| struct:fri: proof_of_work nonce + 1 | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| struct:fri: proof_of_work nonce top bit flipped | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| struct:oods_proof_of_work nonce + 1 | 1 | 0 | 0 | OodsProofOfWork x1 | 4 Verify(OodsProofOfWork) x1 |
| struct:oods_proof_of_work nonce top bit flipped | 1 | 0 | 0 | OodsProofOfWork x1 | 4 Verify(OodsProofOfWork) x1 |
| struct:queried_values[1]: openings of queries 0 and 1 swapped | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 4 Verify(Merkle(RootMismatch)) x1 |
| struct:queried_values[1][0][0] changed | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 4 Verify(Merkle(RootMismatch)) x1 |
| struct:queried_values[1][0][0] non-canonical | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 14 NonCanonicalFieldElement x1 |
| struct:queried_values[1][99][0] changed | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 4 Verify(Merkle(RootMismatch)) x1 |
| struct:queried_values[2]: openings of queries 0 and 1 swapped | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 4 Verify(Merkle(RootMismatch)) x1 |
| struct:queried_values[2][0][0] changed | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 4 Verify(Merkle(RootMismatch)) x1 |
| struct:queried_values[2][0][0] non-canonical | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 14 NonCanonicalFieldElement x1 |
| struct:queried_values[2][7][0] changed | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 4 Verify(Merkle(RootMismatch)) x1 |
| struct:sampled_values[1][0][0] changed | 1 | 0 | 0 | OodsNotMatching x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| struct:sampled_values[1][0][0] non-canonical | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 14 NonCanonicalFieldElement x1 |
| struct:sampled_values[1][99][0] changed | 1 | 0 | 0 | OodsNotMatching x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| struct:sampled_values[2][0][0] changed | 1 | 0 | 0 | OodsNotMatching x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| struct:sampled_values[2][0][0] non-canonical | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 14 NonCanonicalFieldElement x1 |
| struct:sampled_values[2][7][0] changed | 1 | 0 | 0 | OodsNotMatching x1 | 4 Verify(Fri(ProofOfWork)) x1 |

#### corpus: wide_fib_small (3451 mutants)

| class | mutants | raw accepted | raw panicked | raw rejected by | sound core |
|---|---:|---:|---:|---|---|
| byte:append 1 zero | 1 | 0 | 0 | Decode(Custom()) x1 | 1 Decode(Custom()) x1 |
| byte:append 32 x 0xff | 1 | 0 | 0 | Decode(Custom()) x1 | 1 Decode(Custom()) x1 |
| byte:append 8 zeros | 1 | 0 | 0 | Decode(Custom()) x1 | 1 Decode(Custom()) x1 |
| byte:append the proof again | 1 | 0 | 0 | Decode(Custom()) x1 | 1 Decode(Custom()) x1 |
| byte:flip [commitments] | 832 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x64; OodsProofOfWork x768 | 3 CommitmentCountMismatch x64; 4 Verify(OodsProofOfWork) x768 |
| byte:flip [config] | 256 | 256 | 0 | - | 2 ConfigMismatch x256 |
| byte:flip [decommitments] | 104 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x16; Merkle(RootMismatch) x88 | 4 Verify(Merkle(RootMismatch)) x88; 8 DecommitmentShapeMismatch x16 |
| byte:flip [fri.first_layer.commitment] | 8 | 0 | 0 | Fri(ProofOfWork) x8 | 4 Verify(Fri(ProofOfWork)) x8 |
| byte:flip [fri.first_layer.decommitment] | 32 | 0 | 0 | Fri(FirstLayerCommitmentInvalid) x32 | 4 Verify(Fri(FirstLayerCommitmentInvalid)) x32 |
| byte:flip [fri.first_layer.fri_witness] | 8 | 0 | 0 | Fri(FirstLayerCommitmentInvalid) x8 | 4 Verify(Fri(FirstLayerCommitmentInvalid)) x8 |
| byte:flip [fri.inner_layers] | 160 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x24; Fri(InnerLayerCommitmentInvalid) x88; Fri(ProofOfWork) x48 | 13 QueryDependentLengthExceeded x24; 14 NonCanonicalFieldElement x1; 4 Verify(Fri(InnerLayerCommitmentInvalid)) x87; 4 Verify(Fri(ProofOfWork)) x48 |
| byte:flip [fri.last_layer_poly] | 32 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x8; Fri(ProofOfWork) x24 | 12 LastLayerPolyShapeMismatch x8; 14 NonCanonicalFieldElement x2; 4 Verify(Fri(ProofOfWork)) x22 |
| byte:flip [fri.proof_of_work] | 64 | 0 | 0 | Fri(ProofOfWork) x64 | 4 Verify(Fri(ProofOfWork)) x64 |
| byte:flip [oods_proof_of_work] | 64 | 0 | 0 | OodsProofOfWork x64 | 4 Verify(OodsProofOfWork) x64 |
| byte:flip [queried_values] | 720 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x264; Merkle(RootMismatch) x456 | 13 QueryDependentLengthExceeded x240; 14 NonCanonicalFieldElement x18; 4 Verify(Merkle(RootMismatch)) x438; 9 QueriedValuesShapeMismatch x24 |
| byte:flip [sampled_values] | 904 | 0 | 12 | Decode(Io(Kind(UnexpectedEof))) x296; OodsNotMatching x596; panicked at core/fields/m31.rs:98 x12 | 14 NonCanonicalFieldElement x13; 4 Verify(Fri(ProofOfWork)) x595; 7 SampledValuesShapeMismatch x296 |
| byte:truncate [commitments] | 4 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x4 | 1 Decode(SizeLimit) x4 |
| byte:truncate [config] | 5 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x5 | 1 Decode(SizeLimit) x5 |
| byte:truncate [decommitments] | 6 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x6 | 1 Decode(SizeLimit) x6 |
| byte:truncate [fri.first_layer.commitment] | 3 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x3 | 1 Decode(SizeLimit) x3 |
| byte:truncate [fri.first_layer.decommitment] | 5 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x5 | 1 Decode(SizeLimit) x5 |
| byte:truncate [fri.first_layer.fri_witness] | 3 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x3 | 1 Decode(SizeLimit) x3 |
| byte:truncate [fri.inner_layers] | 7 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x7 | 1 Decode(SizeLimit) x7 |
| byte:truncate [fri.last_layer_poly] | 5 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x5 | 1 Decode(SizeLimit) x5 |
| byte:truncate [fri.proof_of_work] | 4 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x4 | 1 Decode(SizeLimit) x4 |
| byte:truncate [oods_proof_of_work] | 3 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x3 | 1 Decode(SizeLimit) x3 |
| byte:truncate [queried_values] | 27 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x27 | 1 Decode(SizeLimit) x27 |
| byte:truncate [sampled_values] | 32 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x32 | 1 Decode(SizeLimit) x32 |
| byte:zero 256 [decommitments] | 3 | 0 | 0 | Decode(Custom()) x3 | 9 QueriedValuesShapeMismatch x3 |
| byte:zero 256 [fri.first_layer.decommitment] | 1 | 0 | 0 | Decode(Custom()) x1 | 11 FriInnerLayerCountMismatch x1 |
| byte:zero 256 [fri.inner_layers] | 3 | 0 | 0 | Decode(Custom()) x3 | 12 LastLayerPolyShapeMismatch x3 |
| byte:zero 256 [fri.last_layer_poly] | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| byte:zero 256 [queried_values] | 11 | 0 | 0 | Decode(Custom()) x3; Decode(Io(Kind(UnexpectedEof))) x8 | 13 QueryDependentLengthExceeded x10; 9 QueriedValuesShapeMismatch x1 |
| byte:zero 256 [sampled_values] | 13 | 0 | 0 | Decode(Custom()) x5; Decode(Io(Kind(UnexpectedEof))) x8 | 7 SampledValuesShapeMismatch x13 |
| byte:zero 32 [decommitments] | 3 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x2; Merkle(RootMismatch) x1 | 4 Verify(Merkle(RootMismatch)) x1; 9 QueriedValuesShapeMismatch x2 |
| byte:zero 32 [fri.first_layer.decommitment] | 1 | 0 | 0 | Fri(FirstLayerCommitmentInvalid) x1 | 4 Verify(Fri(FirstLayerCommitmentInvalid)) x1 |
| byte:zero 32 [fri.inner_layers] | 3 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x2; Fri(InnerLayerCommitmentInvalid) x1 | 13 QueryDependentLengthExceeded x2; 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| byte:zero 32 [fri.last_layer_poly] | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| byte:zero 32 [queried_values] | 11 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x11 | 13 QueryDependentLengthExceeded x10; 9 QueriedValuesShapeMismatch x1 |
| byte:zero 32 [sampled_values] | 13 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x13 | 7 SampledValuesShapeMismatch x13 |
| byte:zero 4 [decommitments] | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 4 Verify(Merkle(RootMismatch)) x1 |
| byte:zero 4 [fri.first_layer.decommitment] | 1 | 0 | 0 | Fri(FirstLayerCommitmentInvalid) x1 | 4 Verify(Fri(FirstLayerCommitmentInvalid)) x1 |
| byte:zero 4 [fri.inner_layers] | 2 | 0 | 0 | Fri(ProofOfWork) x2 | 4 Verify(Fri(ProofOfWork)) x2 |
| byte:zero 4 [fri.last_layer_poly] | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| byte:zero 4 [queried_values] | 8 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x2; Merkle(RootMismatch) x6 | 13 QueryDependentLengthExceeded x2; 4 Verify(Merkle(RootMismatch)) x6 |
| byte:zero 4 [sampled_values] | 10 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x2; OodsNotMatching x8 | 4 Verify(Fri(ProofOfWork)) x8; 7 SampledValuesShapeMismatch x2 |
| statement:fold_step + 1 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| statement:log_blowup_factor + 1 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| statement:log_last_layer_degree_bound + 1 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| statement:log_n_rows + 1 | 1 | 0 | 0 | OodsProofOfWork x1 | 2 ConfigMismatch x1 |
| statement:log_n_rows - 1 | 1 | 0 | 0 | InvalidStatement x1 | 5 InvalidStatement x1 |
| statement:n_queries + 1 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| statement:n_queries - 1 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| statement:n_queries / 2 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| statement:pow_bits - 1 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| statement:pow_bits / 2 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| statement:pow_bits = 0 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| struct:commitments: extra root inserted before the last | 1 | 1 | 0 | - | 3 CommitmentCountMismatch x1 |
| struct:commitments: last root removed | 1 | 0 | 0 | OodsProofOfWork x1 | 3 CommitmentCountMismatch x1 |
| struct:commitments[0] changed | 1 | 0 | 0 | OodsProofOfWork x1 | 4 Verify(OodsProofOfWork) x1 |
| struct:commitments[1] changed | 1 | 0 | 0 | OodsProofOfWork x1 | 4 Verify(OodsProofOfWork) x1 |
| struct:commitments[2] changed | 1 | 0 | 0 | OodsProofOfWork x1 | 4 Verify(OodsProofOfWork) x1 |
| struct:config (inside the proof): log_blowup_factor + 1 | 1 | 1 | 0 | - | 2 ConfigMismatch x1 |
| struct:config (inside the proof): n_queries + 1 | 1 | 1 | 0 | - | 2 ConfigMismatch x1 |
| struct:config (inside the proof): pow_bits - 1 | 1 | 1 | 0 | - | 2 ConfigMismatch x1 |
| struct:config (inside the proof): trace_lifting_log_size + 1 | 1 | 1 | 0 | - | 2 ConfigMismatch x1 |
| struct:decommitments[1] extra node appended | 1 | 0 | 0 | Merkle(WitnessTooLong) x1 | 4 Verify(Merkle(WitnessTooLong)) x1 |
| struct:decommitments[1] last node changed | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 4 Verify(Merkle(RootMismatch)) x1 |
| struct:decommitments[1] last node removed | 1 | 0 | 0 | Merkle(WitnessTooShort) x1 | 4 Verify(Merkle(WitnessTooShort)) x1 |
| struct:decommitments[1] node 0 changed | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 4 Verify(Merkle(RootMismatch)) x1 |
| struct:decommitments[2] extra node appended | 1 | 0 | 0 | Merkle(WitnessTooLong) x1 | 4 Verify(Merkle(WitnessTooLong)) x1 |
| struct:decommitments[2] last node changed | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 4 Verify(Merkle(RootMismatch)) x1 |
| struct:decommitments[2] last node removed | 1 | 0 | 0 | Merkle(WitnessTooShort) x1 | 4 Verify(Merkle(WitnessTooShort)) x1 |
| struct:decommitments[2] node 0 changed | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 4 Verify(Merkle(RootMismatch)) x1 |
| struct:fri layer 0 commitment changed | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| struct:fri layer 0 decommitment extra node appended | 1 | 0 | 0 | Fri(FirstLayerCommitmentInvalid) x1 | 4 Verify(Fri(FirstLayerCommitmentInvalid)) x1 |
| struct:fri layer 0 decommitment last node removed | 1 | 0 | 0 | Fri(FirstLayerCommitmentInvalid) x1 | 4 Verify(Fri(FirstLayerCommitmentInvalid)) x1 |
| struct:fri layer 0 decommitment node 0 changed | 1 | 0 | 0 | Fri(FirstLayerCommitmentInvalid) x1 | 4 Verify(Fri(FirstLayerCommitmentInvalid)) x1 |
| struct:fri layer 0 last witness changed | 1 | 0 | 0 | Fri(FirstLayerCommitmentInvalid) x1 | 4 Verify(Fri(FirstLayerCommitmentInvalid)) x1 |
| struct:fri layer 0 witness[0] changed | 1 | 0 | 0 | Fri(FirstLayerCommitmentInvalid) x1 | 4 Verify(Fri(FirstLayerCommitmentInvalid)) x1 |
| struct:fri layer 1 commitment changed | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| struct:fri layer 1 decommitment extra node appended | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 1 decommitment last node removed | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 1 decommitment node 0 changed | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 2 commitment changed | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| struct:fri layer 2 decommitment extra node appended | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 2 decommitment last node removed | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 2 decommitment node 0 changed | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 2 last witness changed | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 2 witness[0] changed | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 3 commitment changed | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| struct:fri layer 3 decommitment extra node appended | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 3 decommitment last node removed | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 3 decommitment node 0 changed | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 3 last witness changed | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri layer 3 witness[0] changed | 1 | 0 | 0 | Fri(InnerLayerCommitmentInvalid) x1 | 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1 |
| struct:fri: last inner layer duplicated | 1 | 0 | 0 | Fri(InvalidNumFriLayers) x1 | 11 FriInnerLayerCountMismatch x1 |
| struct:fri: last inner layer removed | 1 | 0 | 0 | Fri(InvalidNumFriLayers) x1 | 11 FriInnerLayerCountMismatch x1 |
| struct:fri: last_layer_poly coefficient 0 changed | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| struct:fri: last_layer_poly last coefficient changed | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| struct:fri: proof_of_work nonce + 1 | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| struct:fri: proof_of_work nonce top bit flipped | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| struct:oods_proof_of_work nonce + 1 | 1 | 0 | 0 | OodsProofOfWork x1 | 4 Verify(OodsProofOfWork) x1 |
| struct:oods_proof_of_work nonce top bit flipped | 1 | 0 | 0 | OodsProofOfWork x1 | 4 Verify(OodsProofOfWork) x1 |
| struct:queried_values[1]: openings of queries 0 and 1 swapped | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 4 Verify(Merkle(RootMismatch)) x1 |
| struct:queried_values[1][0][0] changed | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 4 Verify(Merkle(RootMismatch)) x1 |
| struct:queried_values[1][0][0] non-canonical | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 14 NonCanonicalFieldElement x1 |
| struct:queried_values[1][99][0] changed | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 4 Verify(Merkle(RootMismatch)) x1 |
| struct:queried_values[2]: openings of queries 0 and 1 swapped | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 4 Verify(Merkle(RootMismatch)) x1 |
| struct:queried_values[2][0][0] changed | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 4 Verify(Merkle(RootMismatch)) x1 |
| struct:queried_values[2][0][0] non-canonical | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 14 NonCanonicalFieldElement x1 |
| struct:queried_values[2][7][0] changed | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 4 Verify(Merkle(RootMismatch)) x1 |
| struct:sampled_values[1][0][0] changed | 1 | 0 | 0 | OodsNotMatching x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| struct:sampled_values[1][0][0] non-canonical | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 14 NonCanonicalFieldElement x1 |
| struct:sampled_values[1][99][0] changed | 1 | 0 | 0 | OodsNotMatching x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| struct:sampled_values[2][0][0] changed | 1 | 0 | 0 | OodsNotMatching x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| struct:sampled_values[2][0][0] non-canonical | 1 | 0 | 1 | panicked at core/fields/m31.rs:82 x1 | 14 NonCanonicalFieldElement x1 |
| struct:sampled_values[2][7][0] changed | 1 | 0 | 0 | OodsNotMatching x1 | 4 Verify(Fri(ProofOfWork)) x1 |


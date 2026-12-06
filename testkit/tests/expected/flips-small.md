#### flips-small: wide_fib_small (46560 mutants)

| class | mutants | raw accepted | raw panicked | raw rejected by | sound core |
|---|---:|---:|---:|---|---|
| flip:[commitments] | 832 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x64; OodsProofOfWork x768 | 3 CommitmentCountMismatch x64; 4 Verify(OodsProofOfWork) x768 |
| flip:[config] | 256 | 256 | 0 | - | 2 ConfigMismatch x256 |
| flip:[decommitments] | 2304 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x256; Merkle(RootMismatch) x2048 | 10 PreprocessedNotEmpty x65; 13 QueryDependentLengthExceeded x124; 4 Verify(Merkle(RootMismatch)) x2048; 8 DecommitmentShapeMismatch x64; 9 QueriedValuesShapeMismatch x3 |
| flip:[fri.first_layer.commitment] | 256 | 0 | 0 | Fri(ProofOfWork) x255; Merkle(WitnessTooShort) x1 | 4 Verify(Fri(ProofOfWork)) x255; 4 Verify(Merkle(WitnessTooShort)) x1 |
| flip:[fri.first_layer.decommitment] | 832 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x64; Fri(FirstLayerCommitmentInvalid) x768 | 1 Decode(SizeLimit) x1; 11 FriInnerLayerCountMismatch x4; 13 QueryDependentLengthExceeded x59; 4 Verify(Fri(FirstLayerCommitmentInvalid)) x768 |
| flip:[fri.first_layer.fri_witness] | 192 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x64; Fri(FirstLayerCommitmentInvalid) x128 | 13 QueryDependentLengthExceeded x63; 14 NonCanonicalFieldElement x5; 4 Verify(Fri(FirstLayerCommitmentInvalid)) x124 |
| flip:[fri.inner_layers] | 3008 | 0 | 0 | Decode(Custom()) x2; Decode(Io(Kind(UnexpectedEof))) x446; Fri(InnerLayerCommitmentInvalid) x1792; Fri(ProofOfWork) x768 | 1 Decode(SizeLimit) x8; 11 FriInnerLayerCountMismatch x64; 12 LastLayerPolyShapeMismatch x1; 13 QueryDependentLengthExceeded x371; 14 NonCanonicalFieldElement x12; 4 Verify(Fri(InnerLayerCommitmentInvalid)) x1784; 4 Verify(Fri(ProofOfWork)) x768 |
| flip:[fri.last_layer_poly] | 224 | 0 | 26 | Decode(Custom()) x1; Decode(Io(Kind(UnexpectedEof))) x63; Fri(LastLayerDegreeInvalid) x6; Fri(ProofOfWork) x128; panicked at core/poly/line.rs:147 x26 | 12 LastLayerPolyShapeMismatch x96; 14 NonCanonicalFieldElement x4; 4 Verify(Fri(ProofOfWork)) x124 |
| flip:[fri.proof_of_work] | 64 | 0 | 0 | Fri(ProofOfWork) x64 | 4 Verify(Fri(ProofOfWork)) x64 |
| flip:[oods_proof_of_work] | 64 | 0 | 0 | OodsProofOfWork x64 | 4 Verify(OodsProofOfWork) x64 |
| flip:[queried_values] | 17536 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x7168; Merkle(RootMismatch) x10368 | 10 PreprocessedNotEmpty x64; 13 QueryDependentLengthExceeded x6698; 14 NonCanonicalFieldElement x324; 4 Verify(Merkle(RootMismatch)) x10044; 9 QueriedValuesShapeMismatch x406 |
| flip:[sampled_values] | 20992 | 0 | 394 | Decode(Io(Kind(UnexpectedEof))) x7168; OodsNotMatching x13430; panicked at core/fields/m31.rs:82 x2; panicked at core/fields/m31.rs:98 x392 | 14 NonCanonicalFieldElement x432; 15 QueriedValuesCountMismatch x1; 4 Verify(Fri(ProofOfWork)) x13378; 4 Verify(OodsNotMatching) x13; 7 SampledValuesShapeMismatch x7168 |


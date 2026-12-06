#### flips-cairo-log5: wide_fib_cairo_log5 (190304 mutants)

| class | mutants | raw accepted | raw panicked | raw rejected by | sound core |
|---|---:|---:|---:|---|---|
| flip:[commitments] | 832 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x64; OodsProofOfWork x768 | 3 CommitmentCountMismatch x64; 4 Verify(OodsProofOfWork) x768 |
| flip:[config] | 256 | 256 | 0 | - | 2 ConfigMismatch x256 |
| flip:[decommitments] | 10496 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x256; Merkle(RootMismatch) x10240 | 10 PreprocessedNotEmpty x64; 13 QueryDependentLengthExceeded x118; 4 Verify(Merkle(RootMismatch)) x10240; 8 DecommitmentShapeMismatch x64; 9 QueriedValuesShapeMismatch x10 |
| flip:[fri.first_layer.commitment] | 256 | 0 | 0 | Fri(ProofOfWork) x256 | 4 Verify(Fri(ProofOfWork)) x256 |
| flip:[fri.first_layer.decommitment] | 576 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x64; Fri(FirstLayerCommitmentInvalid) x512 | 1 Decode(SizeLimit) x6; 11 FriInnerLayerCountMismatch x4; 13 QueryDependentLengthExceeded x54; 4 Verify(Fri(FirstLayerCommitmentInvalid)) x512 |
| flip:[fri.first_layer.fri_witness] | 2368 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x64; Fri(FirstLayerCommitmentInvalid) x2304 | 1 Decode(SizeLimit) x1; 13 QueryDependentLengthExceeded x60; 14 NonCanonicalFieldElement x75; 4 Verify(Fri(FirstLayerCommitmentInvalid)) x2232 |
| flip:[fri.inner_layers] | 1856 | 0 | 0 | Decode(Custom()) x1; Decode(Io(Kind(UnexpectedEof))) x575; Fri(InnerLayerCommitmentInvalid) x256; Fri(ProofOfWork) x1024 | 1 Decode(SizeLimit) x45; 11 FriInnerLayerCountMismatch x64; 13 QueryDependentLengthExceeded x454; 14 NonCanonicalFieldElement x21; 4 Verify(Fri(InnerLayerCommitmentInvalid)) x248; 4 Verify(Fri(ProofOfWork)) x1024 |
| flip:[fri.last_layer_poly] | 224 | 0 | 26 | Decode(Custom()) x1; Decode(Io(Kind(UnexpectedEof))) x63; Fri(LastLayerDegreeInvalid) x6; Fri(ProofOfWork) x128; panicked at core/poly/line.rs:147 x26 | 12 LastLayerPolyShapeMismatch x96; 14 NonCanonicalFieldElement x4; 4 Verify(Fri(ProofOfWork)) x124 |
| flip:[fri.proof_of_work] | 64 | 0 | 0 | Fri(ProofOfWork) x64 | 4 Verify(Fri(ProofOfWork)) x64 |
| flip:[oods_proof_of_work] | 64 | 0 | 0 | OodsProofOfWork x64 | 4 Verify(OodsProofOfWork) x64 |
| flip:[queried_values] | 152320 | 0 | 0 | Decode(Io(Kind(UnexpectedEof))) x7168; Merkle(RootMismatch) x145152 | 10 PreprocessedNotEmpty x64; 13 QueryDependentLengthExceeded x6270; 14 NonCanonicalFieldElement x4536; 4 Verify(Merkle(RootMismatch)) x140616; 9 QueriedValuesShapeMismatch x834 |
| flip:[sampled_values] | 20992 | 0 | 393 | Decode(Io(Kind(UnexpectedEof))) x7168; OodsNotMatching x13431; panicked at core/fields/m31.rs:82 x1; panicked at core/fields/m31.rs:98 x392 | 14 NonCanonicalFieldElement x432; 4 Verify(Fri(ProofOfWork)) x13392; 7 SampledValuesShapeMismatch x7168 |


#### coverage: wide_fib_cairo_defaults (921 mutants)

| class | mutants | raw accepted | raw panicked | raw rejected by | sound core |
|---|---:|---:|---:|---|---|
| config:log_blowup_factor + 1 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| config:log_last_layer_degree_bound + 1 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| config:n_queries + 1 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| config:n_queries - 1 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| config:pow_bits - 1 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| config:pow_bits = 0 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| shape:commitments 0 and 1 swapped | 1 | 0 | 0 | OodsProofOfWork x1 | 4 Verify(OodsProofOfWork) x1 |
| shape:commitments 0 and 2 swapped | 1 | 0 | 0 | OodsProofOfWork x1 | 4 Verify(OodsProofOfWork) x1 |
| shape:commitments 1 and 2 swapped | 1 | 0 | 0 | OodsProofOfWork x1 | 4 Verify(OodsProofOfWork) x1 |
| shape:decommitments: empty entry appended | 1 | 0 | 1 | panicked at zip_eq_impl.rs:50 x1 | 8 DecommitmentShapeMismatch x1 |
| shape:decommitments: last entry removed | 1 | 0 | 1 | panicked at zip_eq_impl.rs:50 x1 | 8 DecommitmentShapeMismatch x1 |
| shape:decommitments[0] witness: 1 digest appended | 1 | 1 | 0 | - | 10 PreprocessedNotEmpty x1 |
| shape:decommitments[0] witness: 1000 digests appended | 1 | 1 | 0 | - | 10 PreprocessedNotEmpty x1 |
| shape:fri inner layer 0 duplicated | 1 | 0 | 0 | Fri(InvalidNumFriLayers) x1 | 11 FriInnerLayerCountMismatch x1 |
| shape:fri inner layer 0 removed | 1 | 0 | 0 | Fri(InvalidNumFriLayers) x1 | 11 FriInnerLayerCountMismatch x1 |
| shape:fri inner layers 0 and 1 swapped | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| shape:fri inner layers 1 and 2 swapped | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| shape:fri inner layers 2 and 3 swapped | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| shape:fri inner layers 3 and 4 swapped | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| shape:fri inner layers 4 and 5 swapped | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| shape:fri inner layers 5 and 6 swapped | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| shape:fri inner layers 6 and 7 swapped | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| shape:fri inner layers 7 and 8 swapped | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| shape:fri last_layer_poly emptied | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 12 LastLayerPolyShapeMismatch x1 |
| shape:fri last_layer_poly lengthened | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 12 LastLayerPolyShapeMismatch x1 |
| shape:fri last_layer_poly log_size + 1 | 1 | 0 | 0 | Fri(LastLayerDegreeInvalid) x1 | 12 LastLayerPolyShapeMismatch x1 |
| shape:fri last_layer_poly log_size = 64 | 1 | 0 | 1 | panicked at core/poly/line.rs:147 x1 | 12 LastLayerPolyShapeMismatch x1 |
| shape:fri last_layer_poly shortened | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 12 LastLayerPolyShapeMismatch x1 |
| shape:fri layer 0 witness lengthened | 1 | 0 | 0 | Fri(FirstLayerEvaluationsInvalid) x1 | 4 Verify(Fri(FirstLayerEvaluationsInvalid)) x1 |
| shape:fri layer 0 witness shortened | 1 | 0 | 0 | Fri(FirstLayerEvaluationsInvalid) x1 | 4 Verify(Fri(FirstLayerEvaluationsInvalid)) x1 |
| shape:fri layer 1 witness lengthened | 1 | 0 | 0 | Fri(InnerLayerEvaluationsInvalid) x1 | 4 Verify(Fri(InnerLayerEvaluationsInvalid)) x1 |
| shape:fri layer 1 witness shortened | 1 | 0 | 0 | Fri(InnerLayerEvaluationsInvalid) x1 | 4 Verify(Fri(InnerLayerEvaluationsInvalid)) x1 |
| shape:fri layer 2 witness lengthened | 1 | 0 | 0 | Fri(InnerLayerEvaluationsInvalid) x1 | 4 Verify(Fri(InnerLayerEvaluationsInvalid)) x1 |
| shape:fri layer 2 witness shortened | 1 | 0 | 0 | Fri(InnerLayerEvaluationsInvalid) x1 | 4 Verify(Fri(InnerLayerEvaluationsInvalid)) x1 |
| shape:fri layer 3 witness lengthened | 1 | 0 | 0 | Fri(InnerLayerEvaluationsInvalid) x1 | 4 Verify(Fri(InnerLayerEvaluationsInvalid)) x1 |
| shape:fri layer 3 witness shortened | 1 | 0 | 0 | Fri(InnerLayerEvaluationsInvalid) x1 | 4 Verify(Fri(InnerLayerEvaluationsInvalid)) x1 |
| shape:fri layer 4 witness lengthened | 1 | 0 | 0 | Fri(InnerLayerEvaluationsInvalid) x1 | 4 Verify(Fri(InnerLayerEvaluationsInvalid)) x1 |
| shape:fri layer 4 witness shortened | 1 | 0 | 0 | Fri(InnerLayerEvaluationsInvalid) x1 | 4 Verify(Fri(InnerLayerEvaluationsInvalid)) x1 |
| shape:fri layer 5 witness lengthened | 1 | 0 | 0 | Fri(InnerLayerEvaluationsInvalid) x1 | 4 Verify(Fri(InnerLayerEvaluationsInvalid)) x1 |
| shape:fri layer 5 witness shortened | 1 | 0 | 0 | Fri(InnerLayerEvaluationsInvalid) x1 | 4 Verify(Fri(InnerLayerEvaluationsInvalid)) x1 |
| shape:fri layer 6 witness lengthened | 1 | 0 | 0 | Fri(InnerLayerEvaluationsInvalid) x1 | 4 Verify(Fri(InnerLayerEvaluationsInvalid)) x1 |
| shape:fri layer 6 witness shortened | 1 | 0 | 0 | Fri(InnerLayerEvaluationsInvalid) x1 | 4 Verify(Fri(InnerLayerEvaluationsInvalid)) x1 |
| shape:fri layer 7 witness lengthened | 1 | 0 | 0 | Fri(InnerLayerEvaluationsInvalid) x1 | 4 Verify(Fri(InnerLayerEvaluationsInvalid)) x1 |
| shape:fri layer 7 witness shortened | 1 | 0 | 0 | Fri(InnerLayerEvaluationsInvalid) x1 | 4 Verify(Fri(InnerLayerEvaluationsInvalid)) x1 |
| shape:fri layer 8 witness lengthened | 1 | 0 | 0 | Fri(InnerLayerEvaluationsInvalid) x1 | 4 Verify(Fri(InnerLayerEvaluationsInvalid)) x1 |
| shape:fri layer 9 witness lengthened | 1 | 0 | 0 | Fri(InnerLayerEvaluationsInvalid) x1 | 4 Verify(Fri(InnerLayerEvaluationsInvalid)) x1 |
| shape:queried_values[0] column added | 1 | 0 | 0 | Fri(FirstLayerCommitmentInvalid) x1 | 10 PreprocessedNotEmpty x1 |
| shape:queried_values[1] column added | 1 | 0 | 1 | panicked at core/vcs_lifted/verifier.rs:117 x1 | 9 QueriedValuesShapeMismatch x1 |
| shape:queried_values[1] emptied | 1 | 0 | 1 | panicked at core/vcs_lifted/verifier.rs:117 x1 | 9 QueriedValuesShapeMismatch x1 |
| shape:queried_values[1] last column removed | 1 | 0 | 1 | panicked at core/vcs_lifted/verifier.rs:117 x1 | 9 QueriedValuesShapeMismatch x1 |
| shape:queried_values[1][0] lengthened | 1 | 0 | 1 | panicked at core/vcs_lifted/verifier.rs:119 x1 | 9 QueriedValuesShapeMismatch x1 |
| shape:queried_values[1][0] shortened | 1 | 0 | 1 | panicked at core/vcs_lifted/verifier.rs:119 x1 | 9 QueriedValuesShapeMismatch x1 |
| shape:queried_values[2] column added | 1 | 0 | 1 | panicked at core/vcs_lifted/verifier.rs:117 x1 | 9 QueriedValuesShapeMismatch x1 |
| shape:queried_values[2] emptied | 1 | 0 | 1 | panicked at core/vcs_lifted/verifier.rs:117 x1 | 9 QueriedValuesShapeMismatch x1 |
| shape:queried_values[2] last column removed | 1 | 0 | 1 | panicked at core/vcs_lifted/verifier.rs:117 x1 | 9 QueriedValuesShapeMismatch x1 |
| shape:queried_values[2][0] lengthened | 1 | 0 | 1 | panicked at core/vcs_lifted/verifier.rs:119 x1 | 9 QueriedValuesShapeMismatch x1 |
| shape:queried_values[2][0] shortened | 1 | 0 | 1 | panicked at core/vcs_lifted/verifier.rs:119 x1 | 9 QueriedValuesShapeMismatch x1 |
| shape:sampled_values[0] column added | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 7 SampledValuesShapeMismatch x1 |
| shape:sampled_values[1] column added | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 7 SampledValuesShapeMismatch x1 |
| shape:sampled_values[1] emptied | 1 | 0 | 1 | panicked at core/pcs/utils.rs:151 x1 | 7 SampledValuesShapeMismatch x1 |
| shape:sampled_values[1] last column removed | 1 | 0 | 1 | panicked at core/pcs/utils.rs:151 x1 | 7 SampledValuesShapeMismatch x1 |
| shape:sampled_values[1][0] lengthened | 1 | 0 | 1 | panicked at point.rs:50 x1 | 7 SampledValuesShapeMismatch x1 |
| shape:sampled_values[1][0] shortened | 1 | 0 | 1 | panicked at point.rs:50 x1 | 7 SampledValuesShapeMismatch x1 |
| shape:sampled_values[2] column added | 1 | 0 | 0 | InvalidStructure() x1 | 7 SampledValuesShapeMismatch x1 |
| shape:sampled_values[2] emptied | 1 | 0 | 0 | InvalidStructure() x1 | 7 SampledValuesShapeMismatch x1 |
| shape:sampled_values[2] last column removed | 1 | 0 | 0 | InvalidStructure() x1 | 7 SampledValuesShapeMismatch x1 |
| shape:sampled_values[2][0] lengthened | 1 | 0 | 0 | InvalidStructure() x1 | 7 SampledValuesShapeMismatch x1 |
| shape:sampled_values[2][0] shortened | 1 | 0 | 0 | InvalidStructure() x1 | 7 SampledValuesShapeMismatch x1 |
| value:decommitments[1] interior node changed | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 4 Verify(Merkle(RootMismatch)) x1 |
| value:decommitments[2] interior node changed | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 4 Verify(Merkle(RootMismatch)) x1 |
| value:fri last_layer_poly changed | 4 | 0 | 0 | Fri(ProofOfWork) x4 | 4 Verify(Fri(ProofOfWork)) x4 |
| value:fri layer decommitment interior node changed | 7 | 0 | 0 | Fri(FirstLayerCommitmentInvalid) x1; Fri(InnerLayerCommitmentInvalid) x6 | 4 Verify(Fri(FirstLayerCommitmentInvalid)) x1; 4 Verify(Fri(InnerLayerCommitmentInvalid)) x6 |
| value:fri layer witness changed | 84 | 0 | 0 | Fri(FirstLayerCommitmentInvalid) x12; Fri(InnerLayerCommitmentInvalid) x72 | 4 Verify(Fri(FirstLayerCommitmentInvalid)) x12; 4 Verify(Fri(InnerLayerCommitmentInvalid)) x72 |
| value:queried_values[1] changed | 300 | 0 | 0 | Merkle(RootMismatch) x300 | 4 Verify(Merkle(RootMismatch)) x300 |
| value:queried_values[2] changed | 24 | 0 | 0 | Merkle(RootMismatch) x24 | 4 Verify(Merkle(RootMismatch)) x24 |
| value:sampled_values[1] changed | 400 | 0 | 0 | OodsNotMatching x400 | 4 Verify(Fri(ProofOfWork)) x400 |
| value:sampled_values[2] changed | 32 | 0 | 0 | OodsNotMatching x32 | 4 Verify(Fri(ProofOfWork)) x32 |

#### coverage: wide_fib_cairo_log5 (835 mutants)

| class | mutants | raw accepted | raw panicked | raw rejected by | sound core |
|---|---:|---:|---:|---|---|
| config:log_blowup_factor + 1 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| config:log_last_layer_degree_bound + 1 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| config:n_queries + 1 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| config:n_queries - 1 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| config:pow_bits - 1 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| config:pow_bits = 0 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| shape:commitments 0 and 1 swapped | 1 | 0 | 0 | OodsProofOfWork x1 | 4 Verify(OodsProofOfWork) x1 |
| shape:commitments 0 and 2 swapped | 1 | 0 | 0 | OodsProofOfWork x1 | 4 Verify(OodsProofOfWork) x1 |
| shape:commitments 1 and 2 swapped | 1 | 0 | 0 | OodsProofOfWork x1 | 4 Verify(OodsProofOfWork) x1 |
| shape:decommitments: empty entry appended | 1 | 0 | 1 | panicked at zip_eq_impl.rs:50 x1 | 8 DecommitmentShapeMismatch x1 |
| shape:decommitments: last entry removed | 1 | 0 | 1 | panicked at zip_eq_impl.rs:50 x1 | 8 DecommitmentShapeMismatch x1 |
| shape:decommitments[0] witness: 1 digest appended | 1 | 1 | 0 | - | 10 PreprocessedNotEmpty x1 |
| shape:decommitments[0] witness: 1000 digests appended | 1 | 1 | 0 | - | 10 PreprocessedNotEmpty x1 |
| shape:fri inner layer 0 duplicated | 1 | 0 | 0 | Fri(InvalidNumFriLayers) x1 | 11 FriInnerLayerCountMismatch x1 |
| shape:fri inner layer 0 removed | 1 | 0 | 0 | Fri(InvalidNumFriLayers) x1 | 11 FriInnerLayerCountMismatch x1 |
| shape:fri inner layers 0 and 1 swapped | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| shape:fri inner layers 1 and 2 swapped | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| shape:fri inner layers 2 and 3 swapped | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| shape:fri last_layer_poly emptied | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 12 LastLayerPolyShapeMismatch x1 |
| shape:fri last_layer_poly lengthened | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 12 LastLayerPolyShapeMismatch x1 |
| shape:fri last_layer_poly log_size + 1 | 1 | 0 | 0 | Fri(LastLayerDegreeInvalid) x1 | 12 LastLayerPolyShapeMismatch x1 |
| shape:fri last_layer_poly log_size = 64 | 1 | 0 | 1 | panicked at core/poly/line.rs:147 x1 | 12 LastLayerPolyShapeMismatch x1 |
| shape:fri last_layer_poly shortened | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 12 LastLayerPolyShapeMismatch x1 |
| shape:fri layer 0 witness lengthened | 1 | 0 | 0 | Fri(FirstLayerEvaluationsInvalid) x1 | 4 Verify(Fri(FirstLayerEvaluationsInvalid)) x1 |
| shape:fri layer 0 witness shortened | 1 | 0 | 0 | Fri(FirstLayerEvaluationsInvalid) x1 | 4 Verify(Fri(FirstLayerEvaluationsInvalid)) x1 |
| shape:fri layer 1 witness lengthened | 1 | 0 | 0 | Fri(InnerLayerEvaluationsInvalid) x1 | 4 Verify(Fri(InnerLayerEvaluationsInvalid)) x1 |
| shape:fri layer 1 witness shortened | 1 | 0 | 0 | Fri(InnerLayerEvaluationsInvalid) x1 | 4 Verify(Fri(InnerLayerEvaluationsInvalid)) x1 |
| shape:fri layer 2 witness lengthened | 1 | 0 | 0 | Fri(InnerLayerEvaluationsInvalid) x1 | 4 Verify(Fri(InnerLayerEvaluationsInvalid)) x1 |
| shape:fri layer 3 witness lengthened | 1 | 0 | 0 | Fri(InnerLayerEvaluationsInvalid) x1 | 4 Verify(Fri(InnerLayerEvaluationsInvalid)) x1 |
| shape:fri layer 4 witness lengthened | 1 | 0 | 0 | Fri(InnerLayerEvaluationsInvalid) x1 | 4 Verify(Fri(InnerLayerEvaluationsInvalid)) x1 |
| shape:queried_values[0] column added | 1 | 0 | 0 | Fri(FirstLayerCommitmentInvalid) x1 | 10 PreprocessedNotEmpty x1 |
| shape:queried_values[1] column added | 1 | 0 | 1 | panicked at core/vcs_lifted/verifier.rs:117 x1 | 9 QueriedValuesShapeMismatch x1 |
| shape:queried_values[1] emptied | 1 | 0 | 1 | panicked at core/vcs_lifted/verifier.rs:117 x1 | 9 QueriedValuesShapeMismatch x1 |
| shape:queried_values[1] last column removed | 1 | 0 | 1 | panicked at core/vcs_lifted/verifier.rs:117 x1 | 9 QueriedValuesShapeMismatch x1 |
| shape:queried_values[1][0] lengthened | 1 | 0 | 1 | panicked at core/vcs_lifted/verifier.rs:119 x1 | 9 QueriedValuesShapeMismatch x1 |
| shape:queried_values[1][0] shortened | 1 | 0 | 1 | panicked at core/vcs_lifted/verifier.rs:119 x1 | 9 QueriedValuesShapeMismatch x1 |
| shape:queried_values[2] column added | 1 | 0 | 1 | panicked at core/vcs_lifted/verifier.rs:117 x1 | 9 QueriedValuesShapeMismatch x1 |
| shape:queried_values[2] emptied | 1 | 0 | 1 | panicked at core/vcs_lifted/verifier.rs:117 x1 | 9 QueriedValuesShapeMismatch x1 |
| shape:queried_values[2] last column removed | 1 | 0 | 1 | panicked at core/vcs_lifted/verifier.rs:117 x1 | 9 QueriedValuesShapeMismatch x1 |
| shape:queried_values[2][0] lengthened | 1 | 0 | 1 | panicked at core/vcs_lifted/verifier.rs:119 x1 | 9 QueriedValuesShapeMismatch x1 |
| shape:queried_values[2][0] shortened | 1 | 0 | 1 | panicked at core/vcs_lifted/verifier.rs:119 x1 | 9 QueriedValuesShapeMismatch x1 |
| shape:sampled_values[0] column added | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 7 SampledValuesShapeMismatch x1 |
| shape:sampled_values[1] column added | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 7 SampledValuesShapeMismatch x1 |
| shape:sampled_values[1] emptied | 1 | 0 | 1 | panicked at core/pcs/utils.rs:151 x1 | 7 SampledValuesShapeMismatch x1 |
| shape:sampled_values[1] last column removed | 1 | 0 | 1 | panicked at core/pcs/utils.rs:151 x1 | 7 SampledValuesShapeMismatch x1 |
| shape:sampled_values[1][0] lengthened | 1 | 0 | 1 | panicked at point.rs:50 x1 | 7 SampledValuesShapeMismatch x1 |
| shape:sampled_values[1][0] shortened | 1 | 0 | 1 | panicked at point.rs:50 x1 | 7 SampledValuesShapeMismatch x1 |
| shape:sampled_values[2] column added | 1 | 0 | 0 | InvalidStructure() x1 | 7 SampledValuesShapeMismatch x1 |
| shape:sampled_values[2] emptied | 1 | 0 | 0 | InvalidStructure() x1 | 7 SampledValuesShapeMismatch x1 |
| shape:sampled_values[2] last column removed | 1 | 0 | 0 | InvalidStructure() x1 | 7 SampledValuesShapeMismatch x1 |
| shape:sampled_values[2][0] lengthened | 1 | 0 | 0 | InvalidStructure() x1 | 7 SampledValuesShapeMismatch x1 |
| shape:sampled_values[2][0] shortened | 1 | 0 | 0 | InvalidStructure() x1 | 7 SampledValuesShapeMismatch x1 |
| value:decommitments[1] interior node changed | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 4 Verify(Merkle(RootMismatch)) x1 |
| value:decommitments[2] interior node changed | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 4 Verify(Merkle(RootMismatch)) x1 |
| value:fri last_layer_poly changed | 4 | 0 | 0 | Fri(ProofOfWork) x4 | 4 Verify(Fri(ProofOfWork)) x4 |
| value:fri layer decommitment interior node changed | 1 | 0 | 0 | Fri(FirstLayerCommitmentInvalid) x1 | 4 Verify(Fri(FirstLayerCommitmentInvalid)) x1 |
| value:fri layer witness changed | 20 | 0 | 0 | Fri(FirstLayerCommitmentInvalid) x12; Fri(InnerLayerCommitmentInvalid) x8 | 4 Verify(Fri(FirstLayerCommitmentInvalid)) x12; 4 Verify(Fri(InnerLayerCommitmentInvalid)) x8 |
| value:queried_values[1] changed | 300 | 0 | 0 | Merkle(RootMismatch) x300 | 4 Verify(Merkle(RootMismatch)) x300 |
| value:queried_values[2] changed | 24 | 0 | 0 | Merkle(RootMismatch) x24 | 4 Verify(Merkle(RootMismatch)) x24 |
| value:sampled_values[1] changed | 400 | 0 | 0 | OodsNotMatching x400 | 4 Verify(Fri(ProofOfWork)) x400 |
| value:sampled_values[2] changed | 32 | 0 | 0 | OodsNotMatching x32 | 4 Verify(Fri(ProofOfWork)) x32 |

#### coverage: wide_fib_small (829 mutants)

| class | mutants | raw accepted | raw panicked | raw rejected by | sound core |
|---|---:|---:|---:|---|---|
| config:log_blowup_factor + 1 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| config:log_last_layer_degree_bound + 1 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| config:n_queries + 1 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| config:n_queries - 1 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| config:pow_bits - 1 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| config:pow_bits = 0 | 1 | 0 | 0 | OodsProofOfWork x1 | n/a x1 |
| shape:commitments 0 and 1 swapped | 1 | 0 | 0 | OodsProofOfWork x1 | 4 Verify(OodsProofOfWork) x1 |
| shape:commitments 0 and 2 swapped | 1 | 0 | 0 | OodsProofOfWork x1 | 4 Verify(OodsProofOfWork) x1 |
| shape:commitments 1 and 2 swapped | 1 | 0 | 0 | OodsProofOfWork x1 | 4 Verify(OodsProofOfWork) x1 |
| shape:decommitments: empty entry appended | 1 | 0 | 1 | panicked at zip_eq_impl.rs:50 x1 | 8 DecommitmentShapeMismatch x1 |
| shape:decommitments: last entry removed | 1 | 0 | 1 | panicked at zip_eq_impl.rs:50 x1 | 8 DecommitmentShapeMismatch x1 |
| shape:decommitments[0] witness: 1 digest appended | 1 | 1 | 0 | - | 10 PreprocessedNotEmpty x1 |
| shape:decommitments[0] witness: 1000 digests appended | 1 | 1 | 0 | - | 6 ProofTooLarge x1 |
| shape:fri inner layer 0 duplicated | 1 | 0 | 0 | Fri(InvalidNumFriLayers) x1 | 11 FriInnerLayerCountMismatch x1 |
| shape:fri inner layer 0 removed | 1 | 0 | 0 | Fri(InvalidNumFriLayers) x1 | 11 FriInnerLayerCountMismatch x1 |
| shape:fri inner layers 0 and 1 swapped | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| shape:fri inner layers 1 and 2 swapped | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 4 Verify(Fri(ProofOfWork)) x1 |
| shape:fri last_layer_poly emptied | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 12 LastLayerPolyShapeMismatch x1 |
| shape:fri last_layer_poly lengthened | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 12 LastLayerPolyShapeMismatch x1 |
| shape:fri last_layer_poly log_size + 1 | 1 | 0 | 0 | Fri(LastLayerDegreeInvalid) x1 | 12 LastLayerPolyShapeMismatch x1 |
| shape:fri last_layer_poly log_size = 64 | 1 | 0 | 1 | panicked at core/poly/line.rs:147 x1 | 12 LastLayerPolyShapeMismatch x1 |
| shape:fri last_layer_poly shortened | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 12 LastLayerPolyShapeMismatch x1 |
| shape:fri layer 0 witness lengthened | 1 | 0 | 0 | Fri(FirstLayerEvaluationsInvalid) x1 | 4 Verify(Fri(FirstLayerEvaluationsInvalid)) x1 |
| shape:fri layer 0 witness shortened | 1 | 0 | 0 | Fri(FirstLayerEvaluationsInvalid) x1 | 4 Verify(Fri(FirstLayerEvaluationsInvalid)) x1 |
| shape:fri layer 1 witness lengthened | 1 | 0 | 0 | Fri(InnerLayerEvaluationsInvalid) x1 | 4 Verify(Fri(InnerLayerEvaluationsInvalid)) x1 |
| shape:fri layer 2 witness lengthened | 1 | 0 | 0 | Fri(InnerLayerEvaluationsInvalid) x1 | 4 Verify(Fri(InnerLayerEvaluationsInvalid)) x1 |
| shape:fri layer 2 witness shortened | 1 | 0 | 0 | Fri(InnerLayerEvaluationsInvalid) x1 | 4 Verify(Fri(InnerLayerEvaluationsInvalid)) x1 |
| shape:fri layer 3 witness lengthened | 1 | 0 | 0 | Fri(InnerLayerEvaluationsInvalid) x1 | 4 Verify(Fri(InnerLayerEvaluationsInvalid)) x1 |
| shape:fri layer 3 witness shortened | 1 | 0 | 0 | Fri(InnerLayerEvaluationsInvalid) x1 | 4 Verify(Fri(InnerLayerEvaluationsInvalid)) x1 |
| shape:queried_values[0] column added | 1 | 0 | 0 | Fri(FirstLayerCommitmentInvalid) x1 | 10 PreprocessedNotEmpty x1 |
| shape:queried_values[1] column added | 1 | 0 | 1 | panicked at core/vcs_lifted/verifier.rs:117 x1 | 9 QueriedValuesShapeMismatch x1 |
| shape:queried_values[1] emptied | 1 | 0 | 1 | panicked at core/vcs_lifted/verifier.rs:117 x1 | 9 QueriedValuesShapeMismatch x1 |
| shape:queried_values[1] last column removed | 1 | 0 | 1 | panicked at core/vcs_lifted/verifier.rs:117 x1 | 9 QueriedValuesShapeMismatch x1 |
| shape:queried_values[1][0] lengthened | 1 | 0 | 1 | panicked at core/vcs_lifted/verifier.rs:119 x1 | 13 QueryDependentLengthExceeded x1 |
| shape:queried_values[1][0] shortened | 1 | 0 | 1 | panicked at core/vcs_lifted/verifier.rs:119 x1 | 9 QueriedValuesShapeMismatch x1 |
| shape:queried_values[2] column added | 1 | 0 | 1 | panicked at core/vcs_lifted/verifier.rs:117 x1 | 9 QueriedValuesShapeMismatch x1 |
| shape:queried_values[2] emptied | 1 | 0 | 1 | panicked at core/vcs_lifted/verifier.rs:117 x1 | 9 QueriedValuesShapeMismatch x1 |
| shape:queried_values[2] last column removed | 1 | 0 | 1 | panicked at core/vcs_lifted/verifier.rs:117 x1 | 9 QueriedValuesShapeMismatch x1 |
| shape:queried_values[2][0] lengthened | 1 | 0 | 1 | panicked at core/vcs_lifted/verifier.rs:119 x1 | 13 QueryDependentLengthExceeded x1 |
| shape:queried_values[2][0] shortened | 1 | 0 | 1 | panicked at core/vcs_lifted/verifier.rs:119 x1 | 9 QueriedValuesShapeMismatch x1 |
| shape:sampled_values[0] column added | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 7 SampledValuesShapeMismatch x1 |
| shape:sampled_values[1] column added | 1 | 0 | 0 | Fri(ProofOfWork) x1 | 7 SampledValuesShapeMismatch x1 |
| shape:sampled_values[1] emptied | 1 | 0 | 1 | panicked at core/pcs/utils.rs:151 x1 | 7 SampledValuesShapeMismatch x1 |
| shape:sampled_values[1] last column removed | 1 | 0 | 1 | panicked at core/pcs/utils.rs:151 x1 | 7 SampledValuesShapeMismatch x1 |
| shape:sampled_values[1][0] lengthened | 1 | 0 | 1 | panicked at point.rs:50 x1 | 7 SampledValuesShapeMismatch x1 |
| shape:sampled_values[1][0] shortened | 1 | 0 | 1 | panicked at point.rs:50 x1 | 7 SampledValuesShapeMismatch x1 |
| shape:sampled_values[2] column added | 1 | 0 | 0 | InvalidStructure() x1 | 7 SampledValuesShapeMismatch x1 |
| shape:sampled_values[2] emptied | 1 | 0 | 0 | InvalidStructure() x1 | 7 SampledValuesShapeMismatch x1 |
| shape:sampled_values[2] last column removed | 1 | 0 | 0 | InvalidStructure() x1 | 7 SampledValuesShapeMismatch x1 |
| shape:sampled_values[2][0] lengthened | 1 | 0 | 0 | InvalidStructure() x1 | 7 SampledValuesShapeMismatch x1 |
| shape:sampled_values[2][0] shortened | 1 | 0 | 0 | InvalidStructure() x1 | 7 SampledValuesShapeMismatch x1 |
| value:decommitments[1] interior node changed | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 4 Verify(Merkle(RootMismatch)) x1 |
| value:decommitments[2] interior node changed | 1 | 0 | 0 | Merkle(RootMismatch) x1 | 4 Verify(Merkle(RootMismatch)) x1 |
| value:fri last_layer_poly changed | 4 | 0 | 0 | Fri(ProofOfWork) x4 | 4 Verify(Fri(ProofOfWork)) x4 |
| value:fri layer decommitment interior node changed | 4 | 0 | 0 | Fri(FirstLayerCommitmentInvalid) x1; Fri(InnerLayerCommitmentInvalid) x3 | 4 Verify(Fri(FirstLayerCommitmentInvalid)) x1; 4 Verify(Fri(InnerLayerCommitmentInvalid)) x3 |
| value:fri layer witness changed | 12 | 0 | 0 | Fri(FirstLayerCommitmentInvalid) x4; Fri(InnerLayerCommitmentInvalid) x8 | 4 Verify(Fri(FirstLayerCommitmentInvalid)) x4; 4 Verify(Fri(InnerLayerCommitmentInvalid)) x8 |
| value:queried_values[1] changed | 300 | 0 | 0 | Merkle(RootMismatch) x300 | 4 Verify(Merkle(RootMismatch)) x300 |
| value:queried_values[2] changed | 24 | 0 | 0 | Merkle(RootMismatch) x24 | 4 Verify(Merkle(RootMismatch)) x24 |
| value:sampled_values[1] changed | 400 | 0 | 0 | OodsNotMatching x400 | 4 Verify(Fri(ProofOfWork)) x398; 4 Verify(OodsNotMatching) x2 |
| value:sampled_values[2] changed | 32 | 0 | 0 | OodsNotMatching x32 | 4 Verify(Fri(ProofOfWork)) x32 |


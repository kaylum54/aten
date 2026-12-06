//! Strict proof decoding and upfront shape/canonical-field validation (D1, D5).
//!
//! `decode_checked` enforces every structural, size, and field-range invariant
//! before upstream verification runs, returning a distinct `VerifierError`
//! variant for each rule.

use bincode::Options;
use stwo::core::fields::m31::{BaseField, P};
use stwo::core::fields::qm31::SecureField;
use stwo::core::poly::line::LinePoly;
use stwo::core::proof::StarkProof;
use stwo::core::vcs_lifted::merkle_hasher::MerkleHasherLifted;

use crate::VerifierError;
use crate::statement::ProofShape;

#[inline]
fn check_m31(v: BaseField) -> Result<(), VerifierError> {
    if v.0 >= P {
        return Err(VerifierError::NonCanonicalFieldElement);
    }
    Ok(())
}

#[inline]
fn check_qm31(v: SecureField) -> Result<(), VerifierError> {
    for limb in v.to_m31_array() {
        check_m31(limb)?;
    }
    Ok(())
}

/// Validates `LinePoly`'s coefficient count and private `log_size` field without
/// calling `LinePoly::len()` (which panics at `core/poly/line.rs:146` when
/// `log_size >= 64` or disagrees with `coeffs.len()`).
fn check_last_layer_poly(
    poly: &LinePoly,
    expected_len: usize,
    expected_log_size: u32,
) -> Result<(), VerifierError> {
    let coeffs: &[SecureField] = poly;
    if coeffs.len() != expected_len {
        return Err(VerifierError::LastLayerPolyShapeMismatch);
    }
    // `LinePoly` bincode layout: `u64 len || coeffs[0..len] (16 B each) || u32 log_size`.
    let encoded = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .serialize(poly)
        .map_err(|_| VerifierError::LastLayerPolyShapeMismatch)?;
    if encoded.len() != 8 + expected_len * 16 + 4 {
        return Err(VerifierError::LastLayerPolyShapeMismatch);
    }
    let actual_log_size =
        u32::from_le_bytes(encoded[encoded.len() - 4..].try_into().unwrap());
    if actual_log_size != expected_log_size {
        return Err(VerifierError::LastLayerPolyShapeMismatch);
    }
    for &coeff in coeffs {
        check_qm31(coeff)?;
    }
    Ok(())
}

/// Strictly decode `bytes` into a `StarkProof<H>` and validate all shape,
/// config, query-bound, and canonical-M31 invariants implied by `shape`.
pub fn decode_checked<H>(bytes: &[u8], shape: &ProofShape) -> Result<StarkProof<H>, VerifierError>
where
    H: serde::de::DeserializeOwned + MerkleHasherLifted,
    StarkProof<H>: serde::de::DeserializeOwned,
{
    // 1. Hard upper bound on serialized proof byte length.
    if bytes.len() > shape.max_proof_bytes {
        return Err(VerifierError::ProofTooLarge {
            len: bytes.len(),
            max: shape.max_proof_bytes,
        });
    }

    // 2. Strict bincode 1.x decode: fixed-width integers, bounded allocation, no trailing bytes.
    let proof: StarkProof<H> = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(shape.max_proof_bytes as u64)
        .reject_trailing_bytes()
        .deserialize(bytes)?;

    // 3. Embedded proof config must exactly match the pinned constant config.
    if proof.config != shape.pcs_config {
        return Err(VerifierError::ConfigMismatch);
    }

    // 4. Exact commitment root count.
    if proof.commitments.len() != shape.n_trees {
        return Err(VerifierError::CommitmentCountMismatch {
            expected: shape.n_trees,
            actual: proof.commitments.len(),
        });
    }

    // 5. Exact sampled_values shape (trees, columns per tree, mask points per column).
    if proof.sampled_values.len() != shape.n_trees {
        return Err(VerifierError::SampledValuesShapeMismatch);
    }
    for (tree_cols, expected_tree_cols) in proof
        .sampled_values
        .iter()
        .zip(shape.sampled_values_lens.iter())
    {
        if tree_cols.len() != expected_tree_cols.len() {
            return Err(VerifierError::SampledValuesShapeMismatch);
        }
        for (col_samples, &expected_len) in tree_cols.iter().zip(expected_tree_cols.iter()) {
            if col_samples.len() != expected_len {
                return Err(VerifierError::SampledValuesShapeMismatch);
            }
        }
    }

    let n_queries = shape.pcs_config.fri_params.n_queries;
    let trace_height = shape.pcs_config.trace_lifting_log_size as usize;

    // 6. Decommitments tree count, empty preprocessed witness check, and per-tree witness bounds.
    if proof.decommitments.len() != shape.n_trees {
        return Err(VerifierError::DecommitmentShapeMismatch);
    }
    if shape.preprocessed_empty && !proof.decommitments[0].hash_witness.is_empty() {
        return Err(VerifierError::PreprocessedNotEmpty);
    }
    let max_trace_witness = n_queries.saturating_mul(trace_height);
    for (tree_idx, decommitment) in proof.decommitments.iter().enumerate() {
        if tree_idx == 0 && shape.preprocessed_empty {
            continue;
        }
        if decommitment.hash_witness.len() > max_trace_witness {
            return Err(VerifierError::QueryDependentLengthExceeded);
        }
    }

    // 7. Queried values tree count, column counts, empty preprocessed check, and query bounds.
    if proof.queried_values.len() != shape.n_trees {
        return Err(VerifierError::QueriedValuesShapeMismatch);
    }
    if shape.preprocessed_empty && !proof.queried_values[0].is_empty() {
        return Err(VerifierError::PreprocessedNotEmpty);
    }
    let mut shared_query_len: Option<usize> = None;
    for (tree_idx, (tree_vals, &expected_cols)) in proof
        .queried_values
        .iter()
        .zip(shape.queried_column_counts.iter())
        .enumerate()
    {
        if tree_vals.len() != expected_cols {
            return Err(VerifierError::QueriedValuesShapeMismatch);
        }
        if tree_idx == 0 && shape.preprocessed_empty {
            continue;
        }
        for col_vals in tree_vals {
            if col_vals.is_empty() || col_vals.len() > n_queries {
                return Err(VerifierError::QueryDependentLengthExceeded);
            }
            if tree_idx > 0 {
                match shared_query_len {
                    None => shared_query_len = Some(col_vals.len()),
                    Some(prev) if prev != col_vals.len() => {
                        return Err(VerifierError::QueriedValuesShapeMismatch);
                    }
                    Some(_) => {}
                }
            }
        }
    }

    // 8. Exact FRI inner layer count.
    if proof.fri_proof.inner_layers.len() != shape.n_fri_inner_layers {
        return Err(VerifierError::FriInnerLayerCountMismatch {
            expected: shape.n_fri_inner_layers,
            actual: proof.fri_proof.inner_layers.len(),
        });
    }

    // 9. Query-dependent bounds on FRI first layer and inner layers.
    let fold_step = shape.pcs_config.fri_params.fold_step as usize;
    let group_size = 1usize << fold_step;
    let max_fri_witness = n_queries.saturating_mul(group_size - 1);
    let max_first_layer_hashes = n_queries
        .saturating_mul(group_size)
        .saturating_mul(trace_height);
    if proof.fri_proof.first_layer.fri_witness.len() > max_fri_witness
        || proof.fri_proof.first_layer.decommitment.hash_witness.len() > max_first_layer_hashes
    {
        return Err(VerifierError::QueryDependentLengthExceeded);
    }
    for (layer_idx, layer) in proof.fri_proof.inner_layers.iter().enumerate() {
        let layer_height = trace_height.saturating_sub((layer_idx + 1).saturating_mul(fold_step));
        let max_layer_hashes = n_queries
            .saturating_mul(group_size)
            .saturating_mul(layer_height);
        if layer.fri_witness.len() > max_fri_witness
            || layer.decommitment.hash_witness.len() > max_layer_hashes
        {
            return Err(VerifierError::QueryDependentLengthExceeded);
        }
    }

    // 10. FRI last-layer polynomial exact length and private `log_size` (also checks canonical M31).
    check_last_layer_poly(
        &proof.fri_proof.last_layer_poly,
        shape.last_layer_len,
        shape.last_layer_log_size,
    )?;

    // 11. Canonical M31 check (< 2^31 - 1) across every remaining field container.
    for tree in proof.sampled_values.iter() {
        for col in tree.iter() {
            for &val in col.iter() {
                check_qm31(val)?;
            }
        }
    }
    for tree in proof.queried_values.iter() {
        for col in tree.iter() {
            for &val in col.iter() {
                check_m31(val)?;
            }
        }
    }
    for &val in proof.fri_proof.first_layer.fri_witness.iter() {
        check_qm31(val)?;
    }
    for layer in proof.fri_proof.inner_layers.iter() {
        for &val in layer.fri_witness.iter() {
            check_qm31(val)?;
        }
    }

    Ok(proof)
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use stwo::core::fields::cm31::CM31;
    use stwo::core::fields::m31::M31;
    use stwo::core::fields::qm31::QM31;
    use stwo::core::vcs::keccak256_hash::Keccak256Hash;
    use stwo::core::vcs_lifted::keccak256_merkle::Keccak256MerkleHasher;
    use stwo::core::vcs_lifted::verifier::MerkleDecommitmentLifted;

    use super::*;
    use crate::statement::WideFibonacciStatement;

    fn small_fixture_bytes() -> &'static [u8] {
        include_bytes!("../../../tests/fixtures/wide_fib_small.bincode")
    }

    fn cairo_log5_fixture_bytes() -> &'static [u8] {
        include_bytes!("../../../tests/fixtures/wide_fib_cairo_log5.bincode")
    }

    fn cairo_defaults_fixture_bytes() -> &'static [u8] {
        include_bytes!("../../../tests/fixtures/wide_fib_cairo_defaults.bincode")
    }

    fn small_shape() -> ProofShape {
        let s = WideFibonacciStatement::new(4).unwrap();
        ProofShape::for_test_small(&s).unwrap()
    }

    fn serialize<H: MerkleHasherLifted + serde::Serialize>(proof: &StarkProof<H>) -> Vec<u8>
    where
        StarkProof<H>: serde::Serialize,
    {
        bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .serialize(proof)
            .unwrap()
    }

    fn make_qm31_with_bad_limb(limb_idx: usize, bad_val: u32) -> SecureField {
        let mut limbs = [0u32; 4];
        limbs[limb_idx] = bad_val;
        QM31(
            CM31(M31(limbs[0]), M31(limbs[1])),
            CM31(M31(limbs[2]), M31(limbs[3])),
        )
    }

    #[test]
    fn decode_checked_accepts_all_valid_fixtures() {
        assert!(
            decode_checked::<Keccak256MerkleHasher>(small_fixture_bytes(), &small_shape()).is_ok()
        );

        let s5 = WideFibonacciStatement::new(5).unwrap();
        let shape5 = ProofShape::for_default(&s5).unwrap();
        assert!(decode_checked::<Keccak256MerkleHasher>(cairo_log5_fixture_bytes(), &shape5).is_ok());

        let s10 = WideFibonacciStatement::new(10).unwrap();
        let shape10 = ProofShape::for_default(&s10).unwrap();
        assert!(
            decode_checked::<Keccak256MerkleHasher>(cairo_defaults_fixture_bytes(), &shape10)
                .is_ok()
        );
    }

    #[test]
    fn rejects_proof_too_large() {
        let shape = small_shape();
        let oversized = vec![0u8; shape.max_proof_bytes() + 1];
        assert!(matches!(
            decode_checked::<Keccak256MerkleHasher>(&oversized, &shape),
            Err(VerifierError::ProofTooLarge { .. })
        ));
    }

    #[test]
    fn rejects_trailing_bytes_and_truncation() {
        let shape = small_shape();
        let mut with_trailing = small_fixture_bytes().to_vec();
        with_trailing.push(0);
        assert!(matches!(
            decode_checked::<Keccak256MerkleHasher>(&with_trailing, &shape),
            Err(VerifierError::Decode(_))
        ));

        let truncated = &small_fixture_bytes()[..small_fixture_bytes().len() / 2];
        assert!(matches!(
            decode_checked::<Keccak256MerkleHasher>(truncated, &shape),
            Err(VerifierError::Decode(_))
        ));
    }

    #[test]
    fn rejects_config_mismatch() {
        let shape = small_shape();
        let base = decode_checked::<Keccak256MerkleHasher>(small_fixture_bytes(), &shape).unwrap();
        let mutations: [fn(&mut StarkProof<Keccak256MerkleHasher>); 7] = [
            |p| p.0.config.fri_params.pow_bits = 0,
            |p| p.0.config.fri_params.log_blowup_factor += 1,
            |p| p.0.config.fri_params.log_last_layer_degree_bound += 1,
            |p| p.0.config.fri_params.n_queries += 1,
            |p| p.0.config.fri_params.fold_step += 1,
            |p| p.0.config.trace_lifting_log_size += 1,
            |p| p.0.config.preprocessed_lifting_log_size += 1,
        ];
        for mutate in mutations {
            let mut p = base.clone();
            mutate(&mut p);
            let bytes = serialize(&p);
            assert!(matches!(
                decode_checked::<Keccak256MerkleHasher>(&bytes, &shape),
                Err(VerifierError::ConfigMismatch)
            ));
        }
    }

    #[test]
    fn rejects_commitment_count_mismatch() {
        let shape = small_shape();
        let base = decode_checked::<Keccak256MerkleHasher>(small_fixture_bytes(), &shape).unwrap();

        let mut extra = base.clone();
        extra.0.commitments.0.insert(2, Keccak256Hash([0xaa; 32]));
        assert!(matches!(
            decode_checked::<Keccak256MerkleHasher>(&serialize(&extra), &shape),
            Err(VerifierError::CommitmentCountMismatch {
                expected: 3,
                actual: 4
            })
        ));

        let mut fewer = base;
        fewer.0.commitments.0.pop();
        assert!(matches!(
            decode_checked::<Keccak256MerkleHasher>(&serialize(&fewer), &shape),
            Err(VerifierError::CommitmentCountMismatch {
                expected: 3,
                actual: 2
            })
        ));
    }

    #[test]
    fn rejects_sampled_values_shape_mismatch() {
        let shape = small_shape();
        let base = decode_checked::<Keccak256MerkleHasher>(small_fixture_bytes(), &shape).unwrap();

        let mut extra_tree = base.clone();
        extra_tree.0.sampled_values.0.push(vec![]);
        assert!(matches!(
            decode_checked::<Keccak256MerkleHasher>(&serialize(&extra_tree), &shape),
            Err(VerifierError::SampledValuesShapeMismatch)
        ));

        let mut empty_tree1 = base.clone();
        empty_tree1.0.sampled_values.0[1].clear();
        assert!(matches!(
            decode_checked::<Keccak256MerkleHasher>(&serialize(&empty_tree1), &shape),
            Err(VerifierError::SampledValuesShapeMismatch)
        ));

        let mut extra_sample = base.clone();
        extra_sample.0.sampled_values.0[1][0].push(SecureField::from(M31(1)));
        assert!(matches!(
            decode_checked::<Keccak256MerkleHasher>(&serialize(&extra_sample), &shape),
            Err(VerifierError::SampledValuesShapeMismatch)
        ));

        let mut short_sample = base;
        short_sample.0.sampled_values.0[1][0].clear();
        assert!(matches!(
            decode_checked::<Keccak256MerkleHasher>(&serialize(&short_sample), &shape),
            Err(VerifierError::SampledValuesShapeMismatch)
        ));
    }

    #[test]
    fn rejects_decommitment_shape_and_nonempty_preprocessed() {
        let shape = small_shape();
        let base = decode_checked::<Keccak256MerkleHasher>(small_fixture_bytes(), &shape).unwrap();

        let mut extra_decomm = base.clone();
        extra_decomm.0.decommitments.0.push(MerkleDecommitmentLifted {
            hash_witness: vec![],
        });
        assert!(matches!(
            decode_checked::<Keccak256MerkleHasher>(&serialize(&extra_decomm), &shape),
            Err(VerifierError::DecommitmentShapeMismatch)
        ));

        // Astra finding 2: junk witness on empty preprocessed tree.
        let mut junk_pp = base.clone();
        junk_pp.0.decommitments.0[0]
            .hash_witness
            .push(Keccak256Hash([0x11; 32]));
        assert!(matches!(
            decode_checked::<Keccak256MerkleHasher>(&serialize(&junk_pp), &shape),
            Err(VerifierError::PreprocessedNotEmpty)
        ));

        let mut junk_pp_q = base;
        junk_pp_q.0.queried_values.0[0].push(vec![M31(1)]);
        assert!(matches!(
            decode_checked::<Keccak256MerkleHasher>(&serialize(&junk_pp_q), &shape),
            Err(VerifierError::PreprocessedNotEmpty)
        ));
    }

    #[test]
    fn rejects_queried_values_shape_and_bounds() {
        let shape = small_shape();
        let base = decode_checked::<Keccak256MerkleHasher>(small_fixture_bytes(), &shape).unwrap();

        // Remove a column from tree 1.
        let mut missing_col = base.clone();
        missing_col.0.queried_values.0[1].pop();
        assert!(matches!(
            decode_checked::<Keccak256MerkleHasher>(&serialize(&missing_col), &shape),
            Err(VerifierError::QueriedValuesShapeMismatch)
        ));

        // Mismatched query length between columns in tree 1.
        let mut uneven = base.clone();
        uneven.0.queried_values.0[1][0].pop();
        assert!(matches!(
            decode_checked::<Keccak256MerkleHasher>(&serialize(&uneven), &shape),
            Err(VerifierError::QueriedValuesShapeMismatch)
        ));

        // Exceeding n_queries in queried_values.
        let mut too_many_q = base.clone();
        for col in &mut too_many_q.0.queried_values.0[1] {
            while col.len() <= shape.pcs_config().fri_params.n_queries {
                col.push(M31(0));
            }
        }
        assert!(matches!(
            decode_checked::<Keccak256MerkleHasher>(&serialize(&too_many_q), &shape),
            Err(VerifierError::QueryDependentLengthExceeded)
        ));

        // Empty queried values column (0 queries).
        let mut zero_q = base;
        zero_q.0.queried_values.0[1][0].clear();
        assert!(matches!(
            decode_checked::<Keccak256MerkleHasher>(&serialize(&zero_q), &shape),
            Err(VerifierError::QueryDependentLengthExceeded)
        ));
    }

    #[test]
    fn rejects_fri_inner_layer_count_and_last_layer_log_size_panic() {
        let shape = small_shape();
        let base = decode_checked::<Keccak256MerkleHasher>(small_fixture_bytes(), &shape).unwrap();

        let mut fewer_layers = base.clone();
        fewer_layers.0.fri_proof.inner_layers.pop();
        assert!(matches!(
            decode_checked::<Keccak256MerkleHasher>(&serialize(&fewer_layers), &shape),
            Err(VerifierError::FriInnerLayerCountMismatch {
                expected: 3,
                actual: 2
            })
        ));

        let mut dup_layer = base.clone();
        let first_inner = dup_layer.0.fri_proof.inner_layers[0].clone();
        dup_layer.0.fri_proof.inner_layers.push(first_inner);
        assert!(matches!(
            decode_checked::<Keccak256MerkleHasher>(&serialize(&dup_layer), &shape),
            Err(VerifierError::FriInnerLayerCountMismatch {
                expected: 3,
                actual: 4
            })
        ));

        // Corrupt `last_layer_poly.log_size` to 64 (would panic at core/poly/line.rs:146).
        // `fri_proof` is the final field of `CommitmentSchemeProof`, ending with
        // `last_layer_poly (coeffs || u32 log_size)` followed by `proof_of_work (u64)`.
        let raw = small_fixture_bytes().to_vec();
        let log_size_offset = raw.len() - 8 - 4;
        assert_eq!(
            u32::from_le_bytes(raw[log_size_offset..log_size_offset + 4].try_into().unwrap()),
            0
        );
        for bad_log_size in [1u32, 64, u32::MAX] {
            let mut mutated = raw.clone();
            mutated[log_size_offset..log_size_offset + 4]
                .copy_from_slice(&bad_log_size.to_le_bytes());
            assert!(matches!(
                decode_checked::<Keccak256MerkleHasher>(&mutated, &shape),
                Err(VerifierError::LastLayerPolyShapeMismatch)
            ));
        }

        // Wrong last_layer_poly coefficient count (2 coeffs, log_size = 1).
        let mut bigger_poly = base;
        bigger_poly.0.fri_proof.last_layer_poly =
            LinePoly::new(vec![SecureField::from(M31(1)), SecureField::from(M31(2))]);
        assert!(matches!(
            decode_checked::<Keccak256MerkleHasher>(&serialize(&bigger_poly), &shape),
            Err(VerifierError::LastLayerPolyShapeMismatch)
        ));
    }

    #[test]
    fn rejects_non_canonical_m31_in_every_container_and_limb() {
        let shape = small_shape();
        let base = decode_checked::<Keccak256MerkleHasher>(small_fixture_bytes(), &shape).unwrap();

        for bad_val in [P, P + 1, u32::MAX] {
            // 1. queried_values
            let mut p = base.clone();
            p.0.queried_values.0[1][0][0] = M31(bad_val);
            assert!(matches!(
                decode_checked::<Keccak256MerkleHasher>(&serialize(&p), &shape),
                Err(VerifierError::NonCanonicalFieldElement)
            ));

            // 2-5. QM31 containers across all 4 limbs
            for limb in 0..4 {
                let bad_qm31 = make_qm31_with_bad_limb(limb, bad_val);

                // sampled_values
                let mut ps = base.clone();
                ps.0.sampled_values.0[1][0][0] = bad_qm31;
                assert!(matches!(
                    decode_checked::<Keccak256MerkleHasher>(&serialize(&ps), &shape),
                    Err(VerifierError::NonCanonicalFieldElement)
                ));

                // fri first_layer witness
                if !base.0.fri_proof.first_layer.fri_witness.is_empty() {
                    let mut pf = base.clone();
                    pf.0.fri_proof.first_layer.fri_witness[0] = bad_qm31;
                    assert!(matches!(
                        decode_checked::<Keccak256MerkleHasher>(&serialize(&pf), &shape),
                        Err(VerifierError::NonCanonicalFieldElement)
                    ));
                }

                // fri inner_layer witness (pick first non-empty inner layer)
                if let Some(idx) = base
                    .0
                    .fri_proof
                    .inner_layers
                    .iter()
                    .position(|l| !l.fri_witness.is_empty())
                {
                    let mut pi = base.clone();
                    pi.0.fri_proof.inner_layers[idx].fri_witness[0] = bad_qm31;
                    assert!(matches!(
                        decode_checked::<Keccak256MerkleHasher>(&serialize(&pi), &shape),
                        Err(VerifierError::NonCanonicalFieldElement)
                    ));
                }

                // last_layer_poly
                let mut pl = base.clone();
                pl.0.fri_proof.last_layer_poly = LinePoly::new(vec![bad_qm31]);
                assert!(matches!(
                    decode_checked::<Keccak256MerkleHasher>(&serialize(&pl), &shape),
                    Err(VerifierError::NonCanonicalFieldElement)
                ));
            }
        }
    }
}

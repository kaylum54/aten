//! Strict proof decoding and zero-allocation upfront shape/canonical-field
//! validation (D1, D5, D6).
//!
//! `validate_proof_bytes_zero_alloc` walks raw bincode fixint bytes once without
//! allocating and enforces every `decode_checked` rule before any `Vec` is
//! allocated by `bincode::deserialize`. It also returns the byte offsets of each
//! top-level proof region so Step 0.4 split verification can reuse the exact same
//! implementation.

use alloc::string::String;
use alloc::vec::Vec;
use bincode::Options;
use stwo::core::fields::m31::{BaseField, P};
use stwo::core::fields::qm31::SecureField;
use stwo::core::fri::FriLayerProof;
use stwo::core::proof::StarkProof;
use stwo::core::vcs::keccak256_hash::Keccak256Hash;
use stwo::core::vcs_lifted::hasher::Hasher;
use stwo::core::vcs_lifted::keccak256_merkle::Keccak256MerkleHasher;
use stwo::core::vcs_lifted::merkle_hasher::MerkleHasherLifted;
use stwo::core::vcs_lifted::verifier::MerkleDecommitmentLifted;

use crate::VerifierError;
use crate::statement::ProofShape;
use crate::syscall_keccak::SolanaKeccak256Hasher;

/// Serialized and in-memory byte width of `Keccak256Hash` (`[u8; 32]`).
pub const KECCAK_HASH_BYTES: usize = 32;

/// Maximum combined byte size of all `Vec` allocations that `bincode::deserialize`
/// may perform for a single decoded `StarkProof` in the one-transaction SBF path.
///
/// Measured in LiteSVM inside a 256 KiB (`262,144` B) heap frame: across all four
/// worst-case padded-witness families on `wide_fib_cairo_defaults`, peak heap follows
/// `peak_bump = decode_alloc_bytes + 106,072` B (hard OOM cliff at `156,072` B).
/// `147,456` B (`144 KiB`) leaves `8,616` B of headroom at the budget (accommodating
/// 70 distinct queries and up to 19 FRI inner layers) while allowing valid 70-query
/// proofs up through `log_n_rows = 14` (`144,024` B).
pub const MAX_DECODE_ALLOC_BYTES: usize = 144 * 1024;

const VEC_HEADER_BYTES: usize = core::mem::size_of::<Vec<u8>>();
const QM31_BYTES: usize = core::mem::size_of::<SecureField>();
const M31_BYTES: usize = core::mem::size_of::<BaseField>();
const DECOMMITMENT_BYTES: usize =
    core::mem::size_of::<MerkleDecommitmentLifted<Keccak256MerkleHasher>>();
const FRI_LAYER_PROOF_BYTES: usize =
    core::mem::size_of::<FriLayerProof<Keccak256MerkleHasher>>();

// Compile-time fact: both concrete hashers use `Keccak256Hash` of exact width 32 bytes
// (matching its fixed-size `[u8; 32]` bincode wire representation) and matching struct layouts.
const _: () = {
    assert!(core::mem::size_of::<Keccak256Hash>() == KECCAK_HASH_BYTES);
    assert!(core::mem::size_of::<<Keccak256MerkleHasher as Hasher>::Hash>() == KECCAK_HASH_BYTES);
    assert!(core::mem::size_of::<<SolanaKeccak256Hasher as Hasher>::Hash>() == KECCAK_HASH_BYTES);
    assert!(
        core::mem::size_of::<MerkleDecommitmentLifted<SolanaKeccak256Hasher>>()
            == DECOMMITMENT_BYTES
    );
    assert!(
        core::mem::size_of::<FriLayerProof<SolanaKeccak256Hasher>>() == FRI_LAYER_PROOF_BYTES
    );
};

/// Byte offsets of every top-level region in a validated bincode-encoded `StarkProof`,
/// plus the total byte size of all heap `Vec` buffers that full deserialization allocates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProofRegionOffsets {
    pub config: usize,
    pub commitments: usize,
    pub oods_proof_of_work: usize,
    pub sampled_values: usize,
    pub decommitments: usize,
    pub queried_values: usize,
    pub fri_first_layer: usize,
    pub fri_inner_layers: usize,
    pub fri_last_layer_poly: usize,
    pub fri_proof_of_work: usize,
    pub total_bytes: usize,
    pub decode_alloc_bytes: usize,
}

/// Maximum FRI inner layer offsets recorded on the stack by the zero-allocation walk.
pub(crate) const MAX_FRI_INNER_LAYERS: usize = 32;

/// Maximum Merkle trees recorded on the stack by the zero-allocation walk.
pub(crate) const MAX_TREES: usize = 3;

/// Per-tree and per-layer byte offsets returned by the single shared zero-allocation walk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DetailedProofOffsets {
    pub regions: ProofRegionOffsets,
    pub decommitments: [u32; MAX_TREES],
    pub queried_values: [u32; MAX_TREES],
    pub fri_inner_layers: [u32; MAX_FRI_INNER_LAYERS],
    pub n_fri_inner_layers: usize,
}

#[inline]
fn add_alloc(
    alloc_bytes: &mut usize,
    len: usize,
    elem_bytes: usize,
    enforce_budget: bool,
) -> Result<(), VerifierError> {
    let added = len
        .checked_mul(elem_bytes)
        .ok_or(VerifierError::AllocBudgetExceeded {
            alloc_bytes: usize::MAX,
            max: MAX_DECODE_ALLOC_BYTES,
        })?;
    let next = alloc_bytes
        .checked_add(added)
        .ok_or(VerifierError::AllocBudgetExceeded {
            alloc_bytes: usize::MAX,
            max: MAX_DECODE_ALLOC_BYTES,
        })?;
    if enforce_budget && next > MAX_DECODE_ALLOC_BYTES {
        return Err(VerifierError::AllocBudgetExceeded {
            alloc_bytes: next,
            max: MAX_DECODE_ALLOC_BYTES,
        });
    }
    *alloc_bytes = next;
    Ok(())
}

#[inline]
fn decode_eof_err() -> VerifierError {
    VerifierError::Decode(bincode::ErrorKind::SizeLimit.into())
}

#[inline]
fn decode_trailing_err() -> VerifierError {
    VerifierError::Decode(bincode::ErrorKind::Custom(String::from("trailing bytes")).into())
}

struct BincodeCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> BincodeCursor<'a> {
    #[inline]
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    #[inline]
    fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }

    #[inline]
    fn skip(&mut self, n: usize) -> Result<(), VerifierError> {
        let next = self
            .pos
            .checked_add(n)
            .filter(|&end| end <= self.bytes.len())
            .ok_or_else(decode_eof_err)?;
        self.pos = next;
        Ok(())
    }

    #[inline]
    fn read_u32(&mut self) -> Result<u32, VerifierError> {
        if self.remaining() < 4 {
            return Err(decode_eof_err());
        }
        let val = u32::from_le_bytes(self.bytes[self.pos..self.pos + 4].try_into().unwrap());
        self.pos += 4;
        Ok(val)
    }

    #[inline]
    fn read_u64(&mut self) -> Result<u64, VerifierError> {
        if self.remaining() < 8 {
            return Err(decode_eof_err());
        }
        let val = u64::from_le_bytes(self.bytes[self.pos..self.pos + 8].try_into().unwrap());
        self.pos += 8;
        Ok(val)
    }

    #[inline]
    fn check_m31_words(&mut self, n_words: usize) -> Result<(), VerifierError> {
        let byte_len = n_words.checked_mul(4).ok_or_else(decode_eof_err)?;
        let end = self
            .pos
            .checked_add(byte_len)
            .filter(|&e| e <= self.bytes.len())
            .ok_or_else(decode_eof_err)?;
        let slice = &self.bytes[self.pos..end];
        for chunk in slice.chunks_exact(4) {
            let word = u32::from_le_bytes(chunk.try_into().unwrap());
            if word >= P {
                return Err(VerifierError::NonCanonicalFieldElement);
            }
        }
        self.pos = end;
        Ok(())
    }
}

/// Zero-allocation single-pass validator over raw bincode fixint `StarkProof<H>` bytes.
///
/// Enforces every `decode_checked` rule (proof byte cap, config equality, exact fixed
/// vector lengths, empty preprocessed tree, bounded query-dependent lengths, exact
/// `LinePoly` coefficient count and private `log_size`, canonical `M31 < 2^31 - 1`
/// across all five field containers, and absence of trailing bytes) before any heap
/// allocation occurs.
pub fn validate_proof_bytes_zero_alloc(
    bytes: &[u8],
    shape: &ProofShape,
    hash_bytes: usize,
) -> Result<ProofRegionOffsets, VerifierError> {
    Ok(validate_proof_bytes_inner(bytes, shape, hash_bytes, true)?.regions)
}

/// Shared zero-allocation single-pass validator used by both the one-transaction path
/// (`enforce_alloc_budget = true`) and split verification Step 0 (`enforce_alloc_budget = false`).
///
/// There is one implementation of every decode rule.
pub(crate) fn validate_proof_bytes_inner(
    bytes: &[u8],
    shape: &ProofShape,
    hash_bytes: usize,
    enforce_alloc_budget: bool,
) -> Result<DetailedProofOffsets, VerifierError> {
    // 1. Hard upper bound on serialized proof byte length.
    if bytes.len() > shape.max_proof_bytes {
        return Err(VerifierError::ProofTooLarge {
            len: bytes.len(),
            max: shape.max_proof_bytes,
        });
    }
    if shape.n_trees > MAX_TREES || shape.n_fri_inner_layers > MAX_FRI_INNER_LAYERS {
        return Err(VerifierError::InvalidStatement);
    }

    let mut cur = BincodeCursor::new(bytes);
    let mut alloc_bytes: usize = 0;

    // 2. config: PcsConfig (32 bytes fixint: FriParams + two lifting log sizes).
    let config_offset = cur.pos;
    let pow_bits = cur.read_u32()?;
    let log_blowup_factor = cur.read_u32()?;
    let log_last_layer_degree_bound = cur.read_u32()?;
    let n_queries_raw = cur.read_u64()?;
    let fold_step = cur.read_u32()?;
    let trace_lifting_log_size = cur.read_u32()?;
    let preprocessed_lifting_log_size = cur.read_u32()?;

    let expected_cfg = shape.pcs_config;
    if pow_bits != expected_cfg.fri_params.pow_bits
        || log_blowup_factor != expected_cfg.fri_params.log_blowup_factor
        || log_last_layer_degree_bound != expected_cfg.fri_params.log_last_layer_degree_bound
        || n_queries_raw != expected_cfg.fri_params.n_queries as u64
        || fold_step != expected_cfg.fri_params.fold_step
        || trace_lifting_log_size != expected_cfg.trace_lifting_log_size
        || preprocessed_lifting_log_size != expected_cfg.preprocessed_lifting_log_size
    {
        return Err(VerifierError::ConfigMismatch);
    }

    // 3. commitments: TreeVec<H::Hash>.
    let commitments_offset = cur.pos;
    let n_comm = cur.read_u64()?;
    if n_comm != shape.n_trees as u64 {
        return Err(VerifierError::CommitmentCountMismatch {
            expected: shape.n_trees,
            actual: usize::try_from(n_comm).unwrap_or(usize::MAX),
        });
    }
    add_alloc(&mut alloc_bytes, shape.n_trees, hash_bytes, enforce_alloc_budget)?;
    let comm_bytes = shape
        .n_trees
        .checked_mul(hash_bytes)
        .ok_or_else(decode_eof_err)?;
    cur.skip(comm_bytes)?;

    // 4. oods_proof_of_work: u64.
    let oods_pow_offset = cur.pos;
    cur.skip(8)?;

    // 5. sampled_values: TreeVec<ColumnVec<Vec<SecureField>>> (exact shape + canonical M31).
    let sampled_values_offset = cur.pos;
    let sv_trees = cur.read_u64()?;
    if sv_trees != shape.n_trees as u64 {
        return Err(VerifierError::SampledValuesShapeMismatch);
    }
    add_alloc(&mut alloc_bytes, shape.n_trees, VEC_HEADER_BYTES, enforce_alloc_budget)?;
    for expected_tree_cols in &shape.sampled_values_lens {
        let sv_cols = cur.read_u64()?;
        if sv_cols != expected_tree_cols.len() as u64 {
            return Err(VerifierError::SampledValuesShapeMismatch);
        }
        add_alloc(
            &mut alloc_bytes,
            expected_tree_cols.len(),
            VEC_HEADER_BYTES,
            enforce_alloc_budget,
        )?;
        for &expected_pts in expected_tree_cols {
            let sv_pts = cur.read_u64()?;
            if sv_pts != expected_pts as u64 {
                return Err(VerifierError::SampledValuesShapeMismatch);
            }
            add_alloc(&mut alloc_bytes, expected_pts, QM31_BYTES, enforce_alloc_budget)?;
            let m31_words = expected_pts.checked_mul(4).ok_or_else(decode_eof_err)?;
            cur.check_m31_words(m31_words)?;
        }
    }

    let n_queries = expected_cfg.fri_params.n_queries;
    let trace_height = expected_cfg.trace_lifting_log_size as usize;
    let max_trace_witness = n_queries.saturating_mul(trace_height);

    // 6. decommitments: TreeVec<MerkleDecommitmentLifted<H>>.
    let decommitments_offset = cur.pos;
    let dc_trees = cur.read_u64()?;
    if dc_trees != shape.n_trees as u64 {
        return Err(VerifierError::DecommitmentShapeMismatch);
    }
    add_alloc(&mut alloc_bytes, shape.n_trees, DECOMMITMENT_BYTES, enforce_alloc_budget)?;
    let mut decomm_tree_offsets = [0u32; MAX_TREES];
    for tree_idx in 0..shape.n_trees {
        decomm_tree_offsets[tree_idx] = u32::try_from(cur.pos).map_err(|_| decode_eof_err())?;
        let n_hashes = cur.read_u64()?;
        if tree_idx == 0 && shape.preprocessed_empty {
            if n_hashes != 0 {
                return Err(VerifierError::PreprocessedNotEmpty);
            }
            continue;
        }
        if n_hashes > max_trace_witness as u64 {
            return Err(VerifierError::QueryDependentLengthExceeded);
        }
        let n_hashes_usize = n_hashes as usize;
        add_alloc(&mut alloc_bytes, n_hashes_usize, hash_bytes, enforce_alloc_budget)?;
        let skip_bytes = n_hashes_usize
            .checked_mul(hash_bytes)
            .ok_or_else(decode_eof_err)?;
        cur.skip(skip_bytes)?;
    }

    // 7. queried_values: TreeVec<ColumnVec<Vec<BaseField>>> (exact col shape, bounds, canonical M31).
    let queried_values_offset = cur.pos;
    let qv_trees = cur.read_u64()?;
    if qv_trees != shape.n_trees as u64 {
        return Err(VerifierError::QueriedValuesShapeMismatch);
    }
    add_alloc(&mut alloc_bytes, shape.n_trees, VEC_HEADER_BYTES, enforce_alloc_budget)?;
    let mut shared_query_len: Option<usize> = None;
    let mut qv_tree_offsets = [0u32; MAX_TREES];
    for (tree_idx, &expected_cols) in shape.queried_column_counts.iter().enumerate() {
        qv_tree_offsets[tree_idx] = u32::try_from(cur.pos).map_err(|_| decode_eof_err())?;
        let qv_cols = cur.read_u64()?;
        if tree_idx == 0 && shape.preprocessed_empty {
            if qv_cols != 0 {
                return Err(VerifierError::PreprocessedNotEmpty);
            }
            continue;
        }
        if qv_cols != expected_cols as u64 {
            return Err(VerifierError::QueriedValuesShapeMismatch);
        }
        add_alloc(&mut alloc_bytes, expected_cols, VEC_HEADER_BYTES, enforce_alloc_budget)?;
        for _ in 0..expected_cols {
            let n_vals = cur.read_u64()?;
            if n_vals == 0 || n_vals > n_queries as u64 {
                return Err(VerifierError::QueryDependentLengthExceeded);
            }
            let n_vals_usize = n_vals as usize;
            if tree_idx > 0 {
                match shared_query_len {
                    None => shared_query_len = Some(n_vals_usize),
                    Some(prev) if prev != n_vals_usize => {
                        return Err(VerifierError::QueriedValuesShapeMismatch);
                    }
                    Some(_) => {}
                }
            }
            add_alloc(&mut alloc_bytes, n_vals_usize, M31_BYTES, enforce_alloc_budget)?;
            cur.check_m31_words(n_vals_usize)?;
        }
    }

    let fold_step_usize = expected_cfg.fri_params.fold_step as usize;
    let group_size = 1usize << fold_step_usize;
    let max_fri_witness = n_queries.saturating_mul(group_size - 1);
    let max_first_layer_hashes = n_queries
        .saturating_mul(group_size)
        .saturating_mul(trace_height);

    // 8. fri_proof.first_layer: FriLayerProof<H>.
    let fri_first_layer_offset = cur.pos;
    let first_fw = cur.read_u64()?;
    if first_fw > max_fri_witness as u64 {
        return Err(VerifierError::QueryDependentLengthExceeded);
    }
    let first_fw_usize = first_fw as usize;
    add_alloc(&mut alloc_bytes, first_fw_usize, QM31_BYTES, enforce_alloc_budget)?;
    let first_fw_words = first_fw_usize
        .checked_mul(4)
        .ok_or_else(decode_eof_err)?;
    cur.check_m31_words(first_fw_words)?;

    let first_hw = cur.read_u64()?;
    if first_hw > max_first_layer_hashes as u64 {
        return Err(VerifierError::QueryDependentLengthExceeded);
    }
    let first_hw_usize = first_hw as usize;
    add_alloc(&mut alloc_bytes, first_hw_usize, hash_bytes, enforce_alloc_budget)?;
    let first_hw_bytes = first_hw_usize
        .checked_mul(hash_bytes)
        .ok_or_else(decode_eof_err)?;
    cur.skip(first_hw_bytes)?;
    cur.skip(hash_bytes)?; // commitment

    // 9. fri_proof.inner_layers: Vec<FriLayerProof<H>>.
    let fri_inner_layers_offset = cur.pos;
    let n_layers = cur.read_u64()?;
    if n_layers != shape.n_fri_inner_layers as u64 {
        return Err(VerifierError::FriInnerLayerCountMismatch {
            expected: shape.n_fri_inner_layers,
            actual: usize::try_from(n_layers).unwrap_or(usize::MAX),
        });
    }
    add_alloc(
        &mut alloc_bytes,
        shape.n_fri_inner_layers,
        FRI_LAYER_PROOF_BYTES,
        enforce_alloc_budget,
    )?;
    let mut inner_layer_offsets = [0u32; MAX_FRI_INNER_LAYERS];
    for layer_idx in 0..shape.n_fri_inner_layers {
        inner_layer_offsets[layer_idx] = u32::try_from(cur.pos).map_err(|_| decode_eof_err())?;
        let layer_height =
            trace_height.saturating_sub((layer_idx + 1).saturating_mul(fold_step_usize));
        let max_layer_hashes = n_queries
            .saturating_mul(group_size)
            .saturating_mul(layer_height);

        let fw = cur.read_u64()?;
        if fw > max_fri_witness as u64 {
            return Err(VerifierError::QueryDependentLengthExceeded);
        }
        let fw_usize = fw as usize;
        add_alloc(&mut alloc_bytes, fw_usize, QM31_BYTES, enforce_alloc_budget)?;
        let fw_words = fw_usize.checked_mul(4).ok_or_else(decode_eof_err)?;
        cur.check_m31_words(fw_words)?;

        let hw = cur.read_u64()?;
        if hw > max_layer_hashes as u64 {
            return Err(VerifierError::QueryDependentLengthExceeded);
        }
        let hw_usize = hw as usize;
        add_alloc(&mut alloc_bytes, hw_usize, hash_bytes, enforce_alloc_budget)?;
        let hw_bytes = hw_usize
            .checked_mul(hash_bytes)
            .ok_or_else(decode_eof_err)?;
        cur.skip(hw_bytes)?;
        cur.skip(hash_bytes)?; // commitment
    }

    // 10. fri_proof.last_layer_poly: LinePoly { coeffs: Vec<SecureField>, log_size: u32 }.
    // Validates exact coefficient count, canonical M31 limbs, and private `log_size`
    // without calling `LinePoly::len()` (prevents `core/poly/line.rs:146` panic).
    let fri_last_layer_poly_offset = cur.pos;
    let n_coeffs = cur.read_u64()?;
    if n_coeffs != shape.last_layer_len as u64 {
        return Err(VerifierError::LastLayerPolyShapeMismatch);
    }
    add_alloc(&mut alloc_bytes, shape.last_layer_len, QM31_BYTES, enforce_alloc_budget)?;
    let last_words = shape
        .last_layer_len
        .checked_mul(4)
        .ok_or_else(decode_eof_err)?;
    cur.check_m31_words(last_words)?;
    let log_size = cur.read_u32()?;
    if log_size != shape.last_layer_log_size {
        return Err(VerifierError::LastLayerPolyShapeMismatch);
    }

    // 11. fri_proof.proof_of_work: u64.
    let fri_pow_offset = cur.pos;
    cur.skip(8)?;

    // 12. Strict EOF: no trailing bytes allowed.
    if cur.pos != bytes.len() {
        return Err(decode_trailing_err());
    }

    Ok(DetailedProofOffsets {
        regions: ProofRegionOffsets {
            config: config_offset,
            commitments: commitments_offset,
            oods_proof_of_work: oods_pow_offset,
            sampled_values: sampled_values_offset,
            decommitments: decommitments_offset,
            queried_values: queried_values_offset,
            fri_first_layer: fri_first_layer_offset,
            fri_inner_layers: fri_inner_layers_offset,
            fri_last_layer_poly: fri_last_layer_poly_offset,
            fri_proof_of_work: fri_pow_offset,
            total_bytes: cur.pos,
            decode_alloc_bytes: alloc_bytes,
        },
        decommitments: decomm_tree_offsets,
        queried_values: qv_tree_offsets,
        fri_inner_layers: inner_layer_offsets,
        n_fri_inner_layers: shape.n_fri_inner_layers,
    })
}

/// Strictly decode `bytes` into a `StarkProof<H>` after zero-allocation
/// validation of every shape, config, query-bound, allocation-budget, and
/// canonical-M31 invariant implied by `shape`.
///
/// Constrained to `H::Hash = Keccak256Hash` so the 32-byte serialized hash width
/// is a compile-time fact.
pub fn decode_checked<H>(bytes: &[u8], shape: &ProofShape) -> Result<StarkProof<H>, VerifierError>
where
    H: serde::de::DeserializeOwned + MerkleHasherLifted<Hash = Keccak256Hash>,
    StarkProof<H>: serde::de::DeserializeOwned,
{
    let _offsets = validate_proof_bytes_zero_alloc(bytes, shape, KECCAK_HASH_BYTES)?;
    let proof: StarkProof<H> = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(bytes.len() as u64)
        .reject_trailing_bytes()
        .deserialize(bytes)?;
    Ok(proof)
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use stwo::core::fields::cm31::CM31;
    use stwo::core::fields::m31::M31;
    use stwo::core::fields::qm31::{QM31, SecureField};
    use stwo::core::poly::line::LinePoly;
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
    fn decode_checked_accepts_all_valid_fixtures_and_returns_exact_offsets() {
        let shape4 = small_shape();
        let off4 = validate_proof_bytes_zero_alloc(small_fixture_bytes(), &shape4, 32).unwrap();
        assert_eq!(off4.config, 0);
        assert_eq!(off4.commitments, 32);
        assert_eq!(off4.oods_proof_of_work, 136);
        assert_eq!(off4.sampled_values, 144);
        assert_eq!(off4.fri_proof_of_work, small_fixture_bytes().len() - 8);
        assert_eq!(off4.total_bytes, small_fixture_bytes().len());
        assert!(decode_checked::<Keccak256MerkleHasher>(small_fixture_bytes(), &shape4).is_ok());

        let s5 = WideFibonacciStatement::new(5).unwrap();
        let shape5 = ProofShape::for_default(&s5).unwrap();
        let off5 =
            validate_proof_bytes_zero_alloc(cairo_log5_fixture_bytes(), &shape5, 32).unwrap();
        assert_eq!(off5.sampled_values, 144);
        assert_eq!(off5.total_bytes, cairo_log5_fixture_bytes().len());
        assert!(
            decode_checked::<Keccak256MerkleHasher>(cairo_log5_fixture_bytes(), &shape5).is_ok()
        );

        let s10 = WideFibonacciStatement::new(10).unwrap();
        let shape10 = ProofShape::for_default(&s10).unwrap();
        let off10 =
            validate_proof_bytes_zero_alloc(cairo_defaults_fixture_bytes(), &shape10, 32).unwrap();
        assert_eq!(off10.sampled_values, 144);
        assert_eq!(off10.total_bytes, cairo_defaults_fixture_bytes().len());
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
            validate_proof_bytes_zero_alloc(&with_trailing, &shape, 32),
            Err(VerifierError::Decode(_))
        ));
        assert!(matches!(
            decode_checked::<Keccak256MerkleHasher>(&with_trailing, &shape),
            Err(VerifierError::Decode(_))
        ));

        let truncated = &small_fixture_bytes()[..small_fixture_bytes().len() / 2];
        assert!(matches!(
            validate_proof_bytes_zero_alloc(truncated, &shape, 32),
            Err(VerifierError::Decode(_))
        ));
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
    fn rejects_sampled_values_shape_mismatch_and_astra_12000_cols_case() {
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

        // Review E finding 2: in `wide_fib_cairo_log5`, replace the zero column count at
        // byte 152 with 12,000 and insert 12,000 empty vectors (119,788 bytes <= 162,304 cap).
        // Must be rejected before allocation with `SampledValuesShapeMismatch`.
        let s5 = WideFibonacciStatement::new(5).unwrap();
        let shape5 = ProofShape::for_default(&s5).unwrap();
        let orig5 = cairo_log5_fixture_bytes();
        assert_eq!(u64::from_le_bytes(orig5[152..160].try_into().unwrap()), 0);
        let mut astra_oom = Vec::with_capacity(orig5.len() + 12_000 * 8);
        astra_oom.extend_from_slice(&orig5[..152]);
        astra_oom.extend_from_slice(&12_000u64.to_le_bytes());
        astra_oom.resize(astra_oom.len() + 12_000 * 8, 0u8);
        astra_oom.extend_from_slice(&orig5[160..]);
        assert_eq!(astra_oom.len(), 119_788);
        assert!(astra_oom.len() <= shape5.max_proof_bytes());
        assert!(matches!(
            validate_proof_bytes_zero_alloc(&astra_oom, &shape5, 32),
            Err(VerifierError::SampledValuesShapeMismatch)
        ));
        assert!(matches!(
            decode_checked::<Keccak256MerkleHasher>(&astra_oom, &shape5),
            Err(VerifierError::SampledValuesShapeMismatch)
        ));
    }

    #[test]
    fn rejects_decommitment_shape_and_nonempty_preprocessed() {
        let shape = small_shape();
        let base = decode_checked::<Keccak256MerkleHasher>(small_fixture_bytes(), &shape).unwrap();

        let mut extra_decomm = base.clone();
        extra_decomm
            .0
            .decommitments
            .0
            .push(MerkleDecommitmentLifted {
                hash_witness: vec![],
            });
        assert!(matches!(
            decode_checked::<Keccak256MerkleHasher>(&serialize(&extra_decomm), &shape),
            Err(VerifierError::DecommitmentShapeMismatch)
        ));

        // Review A finding 2: junk witness on empty preprocessed tree.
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

    /// Review E finding 5: targeted oversized-container tests for the trace Merkle
    /// witness bound, FRI first-layer and inner-layer hash-witness bounds, and FRI
    /// first-layer and inner-layer value-witness bounds.
    #[test]
    fn rejects_oversized_trace_and_fri_witness_containers() {
        let shape = small_shape();
        let base = decode_checked::<Keccak256MerkleHasher>(small_fixture_bytes(), &shape).unwrap();
        let cfg = shape.pcs_config();
        let n_queries = cfg.fri_params.n_queries;
        let trace_height = cfg.trace_lifting_log_size as usize;
        let fold_step = cfg.fri_params.fold_step as usize;
        let group_size = 1usize << fold_step;

        // 1. Oversized trace Merkle witness (`decommitments[1].hash_witness`).
        let max_trace_witness = n_queries * trace_height;
        let mut over_trace_hw = base.clone();
        over_trace_hw.0.decommitments.0[1].hash_witness =
            vec![Keccak256Hash([0x22; 32]); max_trace_witness + 1];
        assert!(matches!(
            decode_checked::<Keccak256MerkleHasher>(&serialize(&over_trace_hw), &shape),
            Err(VerifierError::QueryDependentLengthExceeded)
        ));

        // 2. Oversized FRI first-layer value witness.
        let max_fri_witness = n_queries * (group_size - 1);
        let mut over_first_fw = base.clone();
        over_first_fw.0.fri_proof.first_layer.fri_witness =
            vec![SecureField::from(M31(1)); max_fri_witness + 1];
        assert!(matches!(
            decode_checked::<Keccak256MerkleHasher>(&serialize(&over_first_fw), &shape),
            Err(VerifierError::QueryDependentLengthExceeded)
        ));

        // 3. Oversized FRI first-layer hash witness.
        let max_first_hw = n_queries * group_size * trace_height;
        let mut over_first_hw = base.clone();
        over_first_hw.0.fri_proof.first_layer.decommitment.hash_witness =
            vec![Keccak256Hash([0x33; 32]); max_first_hw + 1];
        assert!(matches!(
            decode_checked::<Keccak256MerkleHasher>(&serialize(&over_first_hw), &shape),
            Err(VerifierError::QueryDependentLengthExceeded)
        ));

        // 4. Oversized FRI inner-layer value witness.
        let mut over_inner_fw = base.clone();
        over_inner_fw.0.fri_proof.inner_layers[0].fri_witness =
            vec![SecureField::from(M31(1)); max_fri_witness + 1];
        assert!(matches!(
            decode_checked::<Keccak256MerkleHasher>(&serialize(&over_inner_fw), &shape),
            Err(VerifierError::QueryDependentLengthExceeded)
        ));

        // 5. Oversized FRI inner-layer hash witness.
        let layer0_height = trace_height - fold_step;
        let max_inner_hw = n_queries * group_size * layer0_height;
        let mut over_inner_hw = base;
        over_inner_hw.0.fri_proof.inner_layers[0]
            .decommitment
            .hash_witness = vec![Keccak256Hash([0x44; 32]); max_inner_hw + 1];
        assert!(matches!(
            decode_checked::<Keccak256MerkleHasher>(&serialize(&over_inner_hw), &shape),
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

    /// Re-review E2 finding 1 & 4: Astra's combined-witness case (each witness within its
    /// individual bound, combined allocation > `MAX_DECODE_ALLOC_BYTES`) must fail with
    /// `AllocBudgetExceeded` before any heap allocation, while a padded-witness proof just
    /// under `MAX_DECODE_ALLOC_BYTES` passes `decode_checked`. Also verifies serialized
    /// `Keccak256Hash` width equals `KECCAK_HASH_BYTES`.
    #[test]
    fn rejects_combined_witness_alloc_budget_and_checks_hash_wire_width() {
        let encoded_hash = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .serialize(&Keccak256Hash([0xab; 32]))
            .unwrap();
        assert_eq!(encoded_hash.len(), KECCAK_HASH_BYTES);

        let s10 = WideFibonacciStatement::new(10).unwrap();
        let shape10 = ProofShape::for_default(&s10).unwrap();
        let valid10 = cairo_defaults_fixture_bytes();
        let base = decode_checked::<Keccak256MerkleHasher>(valid10, &shape10).unwrap();
        let base_alloc = validate_proof_bytes_zero_alloc(valid10, &shape10, KECCAK_HASH_BYTES)
            .unwrap()
            .decode_alloc_bytes;
        assert!(base_alloc < MAX_DECODE_ALLOC_BYTES);

        // 1. Astra's combined-witness case: first FRI hash witness = 1,540 zero hashes,
        //    inner layer i = 140 * (10 - i) zero hashes (346,908 B <= 392,704 B cap).
        let mut astra = base.clone();
        astra.0.fri_proof.first_layer.decommitment.hash_witness =
            vec![Keccak256Hash([0; 32]); 1540];
        for (i, layer) in astra.0.fri_proof.inner_layers.iter_mut().enumerate() {
            layer.decommitment.hash_witness = vec![Keccak256Hash([0; 32]); 140 * (10 - i)];
        }
        let astra_bytes = serialize(&astra);
        assert_eq!(astra_bytes.len(), 346_908);
        assert!(astra_bytes.len() <= shape10.max_proof_bytes());
        assert!(matches!(
            validate_proof_bytes_zero_alloc(&astra_bytes, &shape10, KECCAK_HASH_BYTES),
            Err(VerifierError::AllocBudgetExceeded { .. })
        ));
        assert!(matches!(
            decode_checked::<Keccak256MerkleHasher>(&astra_bytes, &shape10),
            Err(VerifierError::AllocBudgetExceeded { .. })
        ));

        // 2. Padded-witness proof just under `MAX_DECODE_ALLOC_BYTES` passes `decode_checked`.
        let mut near_cap = base;
        let mut rem_hashes = (MAX_DECODE_ALLOC_BYTES - base_alloc) / KECCAK_HASH_BYTES;
        let max_first = 70 * 2 * 11;
        let add_first = rem_hashes.min(
            max_first - near_cap.0.fri_proof.first_layer.decommitment.hash_witness.len(),
        );
        near_cap
            .0
            .fri_proof
            .first_layer
            .decommitment
            .hash_witness
            .extend(vec![Keccak256Hash([0; 32]); add_first]);
        rem_hashes -= add_first;
        for (i, layer) in near_cap.0.fri_proof.inner_layers.iter_mut().enumerate() {
            let max_h = 70 * 2 * (11 - (i + 1));
            let add = rem_hashes.min(max_h - layer.decommitment.hash_witness.len());
            layer
                .decommitment
                .hash_witness
                .extend(vec![Keccak256Hash([0; 32]); add]);
            rem_hashes -= add;
        }
        let near_bytes = serialize(&near_cap);
        let near_off =
            validate_proof_bytes_zero_alloc(&near_bytes, &shape10, KECCAK_HASH_BYTES).unwrap();
        assert!(near_off.decode_alloc_bytes <= MAX_DECODE_ALLOC_BYTES);
        assert!(near_off.decode_alloc_bytes + KECCAK_HASH_BYTES > MAX_DECODE_ALLOC_BYTES);
        assert!(decode_checked::<Keccak256MerkleHasher>(&near_bytes, &shape10).is_ok());
    }
}

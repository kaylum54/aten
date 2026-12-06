//! Measurement-only split-step profiling for Step 0.4a (DECISIONS.md D6).
//!
//! Each function runs one isolated phase of split verification against raw bincode
//! `proof_bytes`, reading only the slice owned by that step and calling upstream
//! `stwo`'s own vendored verification/folding functions in the exact order of
//! `FriVerifier::decommit`.
//!
//! Used exclusively by `programs/aten-profile` (which always returns an error and
//! never produces a verdict) and by `tests/vm-tests` to record LiteSVM compute
//! units and heap peaks.

use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;
use core::iter::zip;

use aten_verifier::syscall_keccak::{SolanaKeccak256Channel, SolanaKeccak256Hasher, SolanaKeccak256MerkleChannel};
use aten_verifier::{
    KECCAK_HASH_BYTES, ProofShape, Statement, VerifierError, WideFibonacciStatement,
    bind_transcript, validate_proof_bytes_zero_alloc,
};
use bincode::Options;
use stwo::core::air::{Component, Components};
use stwo::core::channel::Channel;
use stwo::core::circle::CirclePoint;
use stwo::core::fields::cm31::CM31;
use stwo::core::fields::m31::{BaseField, M31, P};
use stwo::core::fields::qm31::{QM31, SECURE_EXTENSION_DEGREE, SecureField};
use stwo::core::fri::{CirclePolyDegreeBound, FriLayerProof, FriProof, FriVerifier};
use stwo::core::pcs::CommitmentSchemeVerifier;
use stwo::core::pcs::quotients::{CommitmentSchemeProof, PointSample, fri_answers};
use stwo::core::pcs::utils::{TreeVec, prepare_preprocessed_query_positions};
use stwo::core::poly::line::LinePoly;
use stwo::core::proof::StarkProof;
use stwo::core::proof_of_work::OODS_POW_BITS;
use stwo::core::queries::Queries;
use stwo::core::vcs::keccak256_hash::Keccak256Hash;
use stwo::core::vcs_lifted::verifier::{MerkleDecommitmentLifted, MerkleVerifierLifted};
use stwo::core::verifier::{COMPOSITION_LOG_SPLIT, VerificationError};

const CTX_FIXED_HEADER_BYTES: usize = 160;

/// Profiling-only carried inputs and byte offsets passed via a second read-only
/// account in LiteSVM so each split step runs in an isolated transaction with a
/// clean heap and zero full-proof decode.
#[derive(Clone, Debug)]
pub struct SplitStepCtx {
    pub off_commitments: u32,
    pub off_oods_pow: u32,
    pub off_sampled_values: u32,
    pub off_decommitments: [u32; 3],
    pub off_queried_values: [u32; 3],
    pub off_fri_first_layer: u32,
    pub off_fri_inner_layers: Vec<u32>,
    pub off_fri_last_layer_poly: u32,
    pub off_fri_pow: u32,
    pub random_coeff: SecureField,
    pub oods_point: CirclePoint<SecureField>,
    pub quotient_coeff: SecureField,
    pub fri_commit_digest: Keccak256Hash,
    pub query_positions: Vec<usize>,
    pub layer_queries_log_domain_size: u32,
    pub layer_queries_positions: Vec<usize>,
    pub layer_evals: Vec<SecureField>,
}

impl SplitStepCtx {
    /// Encode into the fixed little-endian binary layout read zero-copy on chain.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            CTX_FIXED_HEADER_BYTES
                + self.off_fri_inner_layers.len() * 4
                + self.query_positions.len() * 4
                + self.layer_queries_positions.len() * 4
                + self.layer_evals.len() * 16,
        );
        out.extend_from_slice(&self.off_commitments.to_le_bytes());
        out.extend_from_slice(&self.off_oods_pow.to_le_bytes());
        out.extend_from_slice(&self.off_sampled_values.to_le_bytes());
        for off in self.off_decommitments {
            out.extend_from_slice(&off.to_le_bytes());
        }
        for off in self.off_queried_values {
            out.extend_from_slice(&off.to_le_bytes());
        }
        out.extend_from_slice(&self.off_fri_first_layer.to_le_bytes());
        out.extend_from_slice(&self.off_fri_last_layer_poly.to_le_bytes());
        out.extend_from_slice(&self.off_fri_pow.to_le_bytes());
        write_qm31(&mut out, self.random_coeff);
        write_qm31(&mut out, self.oods_point.x);
        write_qm31(&mut out, self.oods_point.y);
        write_qm31(&mut out, self.quotient_coeff);
        out.extend_from_slice(&self.fri_commit_digest.0);
        out.extend_from_slice(&(self.off_fri_inner_layers.len() as u32).to_le_bytes());
        out.extend_from_slice(&(self.query_positions.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.layer_queries_log_domain_size.to_le_bytes());
        out.extend_from_slice(&(self.layer_queries_positions.len() as u32).to_le_bytes());
        debug_assert_eq!(out.len(), CTX_FIXED_HEADER_BYTES);
        for &off in &self.off_fri_inner_layers {
            out.extend_from_slice(&off.to_le_bytes());
        }
        for &pos in &self.query_positions {
            out.extend_from_slice(&(pos as u32).to_le_bytes());
        }
        for &pos in &self.layer_queries_positions {
            out.extend_from_slice(&(pos as u32).to_le_bytes());
        }
        for &ev in &self.layer_evals {
            write_qm31(&mut out, ev);
        }
        out
    }
}

/// Zero-allocation borrowed view over an encoded `SplitStepCtx`.
struct CtxView<'a>(&'a [u8]);

impl<'a> CtxView<'a> {
    fn new(bytes: &'a [u8]) -> Result<Self, VerifierError> {
        if bytes.len() < CTX_FIXED_HEADER_BYTES {
            return Err(decode_eof());
        }
        Ok(Self(bytes))
    }

    fn u32_at(&self, off: usize) -> u32 {
        u32::from_le_bytes(self.0[off..off + 4].try_into().unwrap())
    }

    fn qm31_at(&self, off: usize) -> SecureField {
        QM31(
            CM31(
                M31::from_u32_unchecked(self.u32_at(off)),
                M31::from_u32_unchecked(self.u32_at(off + 4)),
            ),
            CM31(
                M31::from_u32_unchecked(self.u32_at(off + 8)),
                M31::from_u32_unchecked(self.u32_at(off + 12)),
            ),
        )
    }

    fn off_commitments(&self) -> usize {
        self.u32_at(0) as usize
    }
    fn off_oods_pow(&self) -> usize {
        self.u32_at(4) as usize
    }
    fn off_sampled_values(&self) -> usize {
        self.u32_at(8) as usize
    }
    fn off_decommitment(&self, tree: usize) -> usize {
        self.u32_at(12 + tree * 4) as usize
    }
    fn off_queried_values(&self, tree: usize) -> usize {
        self.u32_at(24 + tree * 4) as usize
    }
    fn off_fri_first_layer(&self) -> usize {
        self.u32_at(36) as usize
    }
    fn off_fri_last_layer_poly(&self) -> usize {
        self.u32_at(40) as usize
    }
    fn off_fri_pow(&self) -> usize {
        self.u32_at(44) as usize
    }
    fn random_coeff(&self) -> SecureField {
        self.qm31_at(48)
    }
    fn oods_point(&self) -> CirclePoint<SecureField> {
        CirclePoint {
            x: self.qm31_at(64),
            y: self.qm31_at(80),
        }
    }
    fn quotient_coeff(&self) -> SecureField {
        self.qm31_at(96)
    }
    fn fri_commit_digest(&self) -> Keccak256Hash {
        let mut h = [0u8; 32];
        h.copy_from_slice(&self.0[112..144]);
        Keccak256Hash(h)
    }
    fn n_fri_inner_layers(&self) -> usize {
        self.u32_at(144) as usize
    }
    fn n_query_positions(&self) -> usize {
        self.u32_at(148) as usize
    }
    fn layer_queries_log_domain_size(&self) -> u32 {
        self.u32_at(152)
    }
    fn n_layer_queries(&self) -> usize {
        self.u32_at(156) as usize
    }

    fn off_fri_inner_layer(&self, idx: usize) -> usize {
        let base = CTX_FIXED_HEADER_BYTES + idx * 4;
        self.u32_at(base) as usize
    }

    fn query_positions(&self) -> Vec<usize> {
        let n_inner = self.n_fri_inner_layers();
        let n_q = self.n_query_positions();
        let base = CTX_FIXED_HEADER_BYTES + n_inner * 4;
        let mut out = Vec::with_capacity(n_q);
        for i in 0..n_q {
            out.push(self.u32_at(base + i * 4) as usize);
        }
        out
    }

    fn query_positions_slice(&self, start: usize, len: usize) -> Vec<usize> {
        let n_inner = self.n_fri_inner_layers();
        let base = CTX_FIXED_HEADER_BYTES + n_inner * 4 + start * 4;
        let mut out = Vec::with_capacity(len);
        for i in 0..len {
            out.push(self.u32_at(base + i * 4) as usize);
        }
        out
    }

    fn layer_queries(&self) -> Queries {
        let n_inner = self.n_fri_inner_layers();
        let n_q = self.n_query_positions();
        let n_lq = self.n_layer_queries();
        let base = CTX_FIXED_HEADER_BYTES + (n_inner + n_q) * 4;
        let mut positions = Vec::with_capacity(n_lq);
        for i in 0..n_lq {
            positions.push(self.u32_at(base + i * 4) as usize);
        }
        Queries {
            positions,
            log_domain_size: self.layer_queries_log_domain_size(),
        }
    }

    fn layer_evals(&self) -> Vec<SecureField> {
        let n_inner = self.n_fri_inner_layers();
        let n_q = self.n_query_positions();
        let n_lq = self.n_layer_queries();
        let base = CTX_FIXED_HEADER_BYTES + (n_inner + n_q + n_lq) * 4;
        let mut evals = Vec::with_capacity(n_lq);
        for i in 0..n_lq {
            evals.push(self.qm31_at(base + i * 16));
        }
        evals
    }
}

fn write_qm31(out: &mut Vec<u8>, v: SecureField) {
    for m in v.to_m31_array() {
        out.extend_from_slice(&m.0.to_le_bytes());
    }
}

#[inline]
fn decode_eof() -> VerifierError {
    VerifierError::Decode(bincode::ErrorKind::SizeLimit.into())
}

// --- Zero-copy bincode fixint slice readers over validated proof bytes ---

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    #[inline]
    fn at(bytes: &'a [u8], pos: usize) -> Result<Self, VerifierError> {
        if pos > bytes.len() {
            return Err(decode_eof());
        }
        Ok(Self { bytes, pos })
    }

    #[inline]
    fn read_u32(&mut self) -> Result<u32, VerifierError> {
        let end = self.pos.checked_add(4).filter(|&e| e <= self.bytes.len()).ok_or_else(decode_eof)?;
        let v = u32::from_le_bytes(self.bytes[self.pos..end].try_into().unwrap());
        self.pos = end;
        Ok(v)
    }

    #[inline]
    fn read_u64(&mut self) -> Result<u64, VerifierError> {
        let end = self.pos.checked_add(8).filter(|&e| e <= self.bytes.len()).ok_or_else(decode_eof)?;
        let v = u64::from_le_bytes(self.bytes[self.pos..end].try_into().unwrap());
        self.pos = end;
        Ok(v)
    }

    #[inline]
    fn read_hash(&mut self) -> Result<Keccak256Hash, VerifierError> {
        let end = self.pos.checked_add(32).filter(|&e| e <= self.bytes.len()).ok_or_else(decode_eof)?;
        let mut h = [0u8; 32];
        h.copy_from_slice(&self.bytes[self.pos..end]);
        self.pos = end;
        Ok(Keccak256Hash(h))
    }

    #[inline]
    fn read_m31(&mut self) -> Result<BaseField, VerifierError> {
        let w = self.read_u32()?;
        if w >= P {
            return Err(VerifierError::NonCanonicalFieldElement);
        }
        Ok(M31::from_u32_unchecked(w))
    }

    #[inline]
    fn read_qm31(&mut self) -> Result<SecureField, VerifierError> {
        let a = self.read_m31()?;
        let b = self.read_m31()?;
        let c = self.read_m31()?;
        let d = self.read_m31()?;
        Ok(QM31(CM31(a, b), CM31(c, d)))
    }

    #[inline]
    fn skip(&mut self, n: usize) -> Result<(), VerifierError> {
        let end = self.pos.checked_add(n).filter(|&e| e <= self.bytes.len()).ok_or_else(decode_eof)?;
        self.pos = end;
        Ok(())
    }

    #[inline]
    fn check_m31_words(&mut self, n_words: usize) -> Result<(), VerifierError> {
        let n_bytes = n_words.checked_mul(4).ok_or_else(decode_eof)?;
        let end = self.pos.checked_add(n_bytes).filter(|&e| e <= self.bytes.len()).ok_or_else(decode_eof)?;
        for chunk in self.bytes[self.pos..end].chunks_exact(4) {
            let w = u32::from_le_bytes(chunk.try_into().unwrap());
            if w >= P {
                return Err(VerifierError::NonCanonicalFieldElement);
            }
        }
        self.pos = end;
        Ok(())
    }
}

fn read_commitments(proof_bytes: &[u8], off: usize) -> Result<[Keccak256Hash; 3], VerifierError> {
    let mut cur = Cursor::at(proof_bytes, off)?;
    let n = cur.read_u64()? as usize;
    if n != 3 {
        return Err(VerifierError::CommitmentCountMismatch { expected: 3, actual: n });
    }
    Ok([cur.read_hash()?, cur.read_hash()?, cur.read_hash()?])
}

fn read_sampled_values(
    proof_bytes: &[u8],
    off: usize,
) -> Result<TreeVec<Vec<Vec<SecureField>>>, VerifierError> {
    let mut cur = Cursor::at(proof_bytes, off)?;
    let n_trees = cur.read_u64()? as usize;
    let mut trees = Vec::with_capacity(n_trees);
    for _ in 0..n_trees {
        let n_cols = cur.read_u64()? as usize;
        let mut cols = Vec::with_capacity(n_cols);
        for _ in 0..n_cols {
            let n_pts = cur.read_u64()? as usize;
            let mut pts = Vec::with_capacity(n_pts);
            for _ in 0..n_pts {
                pts.push(cur.read_qm31()?);
            }
            cols.push(pts);
        }
        trees.push(cols);
    }
    Ok(TreeVec(trees))
}

fn read_single_decommitment(
    proof_bytes: &[u8],
    off: usize,
) -> Result<MerkleDecommitmentLifted<SolanaKeccak256Hasher>, VerifierError> {
    let mut cur = Cursor::at(proof_bytes, off)?;
    let n_hashes = cur.read_u64()? as usize;
    let mut hash_witness = Vec::with_capacity(n_hashes);
    for _ in 0..n_hashes {
        hash_witness.push(cur.read_hash()?);
    }
    Ok(MerkleDecommitmentLifted { hash_witness })
}

fn read_single_tree_queried_values(
    proof_bytes: &[u8],
    off: usize,
) -> Result<Vec<Vec<BaseField>>, VerifierError> {
    let mut cur = Cursor::at(proof_bytes, off)?;
    let n_cols = cur.read_u64()? as usize;
    let mut cols = Vec::with_capacity(n_cols);
    for _ in 0..n_cols {
        let n_vals = cur.read_u64()? as usize;
        let mut vals = Vec::with_capacity(n_vals);
        for _ in 0..n_vals {
            vals.push(cur.read_m31()?);
        }
        cols.push(vals);
    }
    Ok(cols)
}

fn read_queried_values_row_slice(
    proof_bytes: &[u8],
    off_trees: [usize; 3],
    start_row: usize,
    n_rows: usize,
) -> Result<TreeVec<Vec<Vec<BaseField>>>, VerifierError> {
    let mut trees = Vec::with_capacity(3);
    for &off in &off_trees {
        let mut cur = Cursor::at(proof_bytes, off)?;
        let n_cols = cur.read_u64()? as usize;
        let mut cols = Vec::with_capacity(n_cols);
        for _ in 0..n_cols {
            let total_rows = cur.read_u64()? as usize;
            let end_row = start_row.checked_add(n_rows).ok_or_else(decode_eof)?;
            if end_row > total_rows {
                return Err(VerifierError::QueriedValuesCountMismatch {
                    expected: end_row,
                    actual: total_rows,
                });
            }
            let col_start = cur.pos;
            cur.pos = col_start + start_row * 4;
            let mut vals = Vec::with_capacity(n_rows);
            for _ in 0..n_rows {
                vals.push(cur.read_m31()?);
            }
            cur.pos = col_start + total_rows * 4;
            cols.push(vals);
        }
        trees.push(cols);
    }
    Ok(TreeVec(trees))
}

fn read_fri_layer_full(
    proof_bytes: &[u8],
    off: usize,
) -> Result<FriLayerProof<SolanaKeccak256Hasher>, VerifierError> {
    let mut cur = Cursor::at(proof_bytes, off)?;
    let fw_len = cur.read_u64()? as usize;
    let mut fri_witness = Vec::with_capacity(fw_len);
    for _ in 0..fw_len {
        fri_witness.push(cur.read_qm31()?);
    }
    let hw_len = cur.read_u64()? as usize;
    let mut hash_witness = Vec::with_capacity(hw_len);
    for _ in 0..hw_len {
        hash_witness.push(cur.read_hash()?);
    }
    let commitment = cur.read_hash()?;
    Ok(FriLayerProof {
        fri_witness,
        decommitment: MerkleDecommitmentLifted { hash_witness },
        commitment,
    })
}

fn read_fri_layer_commitment_only(
    proof_bytes: &[u8],
    off: usize,
) -> Result<FriLayerProof<SolanaKeccak256Hasher>, VerifierError> {
    let mut cur = Cursor::at(proof_bytes, off)?;
    let fw_len = cur.read_u64()? as usize;
    cur.skip(fw_len.checked_mul(16).ok_or_else(decode_eof)?)?;
    let hw_len = cur.read_u64()? as usize;
    cur.skip(hw_len.checked_mul(32).ok_or_else(decode_eof)?)?;
    let commitment = cur.read_hash()?;
    Ok(FriLayerProof {
        fri_witness: Vec::new(),
        decommitment: MerkleDecommitmentLifted {
            hash_witness: Vec::new(),
        },
        commitment,
    })
}

fn read_last_layer_poly(
    proof_bytes: &[u8],
    off_poly: usize,
    off_pow: usize,
) -> Result<LinePoly, VerifierError> {
    let slice = proof_bytes.get(off_poly..off_pow).ok_or_else(decode_eof)?;
    let poly: LinePoly = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .reject_trailing_bytes()
        .deserialize(slice)?;
    Ok(poly)
}

/// Build a skeleton `FriProof` reading ONLY commitments + `last_layer_poly` + `proof_of_work`,
/// and populating full witness/decommitment ONLY for `populate_layer`:
/// - `None`: no layer witnesses loaded (for transcript, commit replay, last layer)
/// - `Some(0)`: `first_layer` populated
/// - `Some(1 + k)`: `inner_layers[k]` populated
fn read_skeleton_fri_proof(
    proof_bytes: &[u8],
    ctx: &CtxView<'_>,
    populate_layer: Option<usize>,
) -> Result<FriProof<SolanaKeccak256Hasher>, VerifierError> {
    let first_layer = if populate_layer == Some(0) {
        read_fri_layer_full(proof_bytes, ctx.off_fri_first_layer())?
    } else {
        read_fri_layer_commitment_only(proof_bytes, ctx.off_fri_first_layer())?
    };

    let n_inner = ctx.n_fri_inner_layers();
    let mut inner_layers = Vec::with_capacity(n_inner);
    for k in 0..n_inner {
        let off = ctx.off_fri_inner_layer(k);
        if populate_layer == Some(1 + k) {
            inner_layers.push(read_fri_layer_full(proof_bytes, off)?);
        } else {
            inner_layers.push(read_fri_layer_commitment_only(proof_bytes, off)?);
        }
    }

    let last_layer_poly =
        read_last_layer_poly(proof_bytes, ctx.off_fri_last_layer_poly(), ctx.off_fri_pow())?;
    let mut pow_cur = Cursor::at(proof_bytes, ctx.off_fri_pow())?;
    let proof_of_work = pow_cur.read_u64()?;

    Ok(FriProof {
        first_layer,
        inner_layers,
        last_layer_poly,
        proof_of_work,
    })
}

/// Replay `FriVerifier::commit` from the stored 32-byte channel digest right before FRI commit.
fn replay_fri_commit(
    proof_bytes: &[u8],
    shape: &ProofShape,
    ctx: &CtxView<'_>,
    populate_layer: Option<usize>,
) -> Result<FriVerifier<SolanaKeccak256MerkleChannel>, VerifierError> {
    let config = shape.pcs_config();
    let bound = CirclePolyDegreeBound::new(
        config.trace_lifting_log_size - config.fri_params.log_blowup_factor,
    );
    let fri_proof = read_skeleton_fri_proof(proof_bytes, ctx, populate_layer)?;
    let mut channel = SolanaKeccak256Channel::default();
    channel.update_digest(ctx.fri_commit_digest());
    let verifier = FriVerifier::<SolanaKeccak256MerkleChannel>::commit(
        &mut channel,
        config.fri_params,
        fri_proof,
        bound,
    )
    .map_err(VerificationError::from)?;
    Ok(verifier)
}

// --- Isolated split-step profiling entrypoints ---

/// Tag 10: One-tx zero-allocation walk (`validate_proof_bytes_zero_alloc`, with `MAX_DECODE_ALLOC_BYTES`).
pub fn step_walk_one_tx(
    proof_bytes: &[u8],
    shape: &ProofShape,
    mut on_phase: impl FnMut(&'static str),
) -> Result<(), VerifierError> {
    on_phase("step_start");
    let _offsets = validate_proof_bytes_zero_alloc(proof_bytes, shape, KECCAK_HASH_BYTES)?;
    on_phase("step_end");
    Ok(())
}

/// Tag 19: Split-path zero-allocation walk (identical structural & canonical-M31 checks to
/// `validate_proof_bytes_zero_alloc`, without the one-tx `MAX_DECODE_ALLOC_BYTES` cap, per D7).
pub fn step_walk_split_no_budget(
    proof_bytes: &[u8],
    shape: &ProofShape,
    mut on_phase: impl FnMut(&'static str),
) -> Result<(), VerifierError> {
    on_phase("step_start");
    if proof_bytes.len() > shape.max_proof_bytes() {
        return Err(VerifierError::ProofTooLarge {
            len: proof_bytes.len(),
            max: shape.max_proof_bytes(),
        });
    }
    let mut cur = Cursor::at(proof_bytes, 0)?;
    let expected_cfg = shape.pcs_config();
    let pow_bits = cur.read_u32()?;
    let log_blowup_factor = cur.read_u32()?;
    let log_last_layer_degree_bound = cur.read_u32()?;
    let n_queries_raw = cur.read_u64()?;
    let fold_step = cur.read_u32()?;
    let trace_lifting_log_size = cur.read_u32()?;
    let preprocessed_lifting_log_size = cur.read_u32()?;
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

    // Commitments
    let n_comm = cur.read_u64()? as usize;
    if n_comm != shape.n_trees() {
        return Err(VerifierError::CommitmentCountMismatch {
            expected: shape.n_trees(),
            actual: n_comm,
        });
    }
    cur.skip(n_comm * KECCAK_HASH_BYTES)?;

    // OODS PoW
    cur.skip(8)?;

    // Sampled values (3 trees: 0, 100x1, 8x1)
    let sv_trees = cur.read_u64()? as usize;
    if sv_trees != 3 {
        return Err(VerifierError::SampledValuesShapeMismatch);
    }
    for expected_cols in [0usize, 100, 2 * SECURE_EXTENSION_DEGREE] {
        let sv_cols = cur.read_u64()? as usize;
        if sv_cols != expected_cols {
            return Err(VerifierError::SampledValuesShapeMismatch);
        }
        for _ in 0..expected_cols {
            let n_pts = cur.read_u64()? as usize;
            if n_pts != 1 {
                return Err(VerifierError::SampledValuesShapeMismatch);
            }
            cur.check_m31_words(4)?;
        }
    }

    let n_queries = expected_cfg.fri_params.n_queries;
    let trace_height = expected_cfg.trace_lifting_log_size as usize;
    let max_trace_witness = n_queries * trace_height;

    // Decommitments
    let dc_trees = cur.read_u64()? as usize;
    if dc_trees != 3 {
        return Err(VerifierError::DecommitmentShapeMismatch);
    }
    for tree_idx in 0..3 {
        let n_hashes = cur.read_u64()? as usize;
        if tree_idx == 0 {
            if n_hashes != 0 {
                return Err(VerifierError::PreprocessedNotEmpty);
            }
            continue;
        }
        if n_hashes > max_trace_witness {
            return Err(VerifierError::QueryDependentLengthExceeded);
        }
        cur.skip(n_hashes * KECCAK_HASH_BYTES)?;
    }

    // Queried values
    let qv_trees = cur.read_u64()? as usize;
    if qv_trees != 3 {
        return Err(VerifierError::QueriedValuesShapeMismatch);
    }
    let mut shared_q: Option<usize> = None;
    for (tree_idx, expected_cols) in [0usize, 100, 2 * SECURE_EXTENSION_DEGREE].into_iter().enumerate() {
        let qv_cols = cur.read_u64()? as usize;
        if tree_idx == 0 {
            if qv_cols != 0 {
                return Err(VerifierError::PreprocessedNotEmpty);
            }
            continue;
        }
        if qv_cols != expected_cols {
            return Err(VerifierError::QueriedValuesShapeMismatch);
        }
        for _ in 0..expected_cols {
            let n_vals = cur.read_u64()? as usize;
            if n_vals == 0 || n_vals > n_queries {
                return Err(VerifierError::QueryDependentLengthExceeded);
            }
            match shared_q {
                None => shared_q = Some(n_vals),
                Some(prev) if prev != n_vals => {
                    return Err(VerifierError::QueriedValuesShapeMismatch);
                }
                Some(_) => {}
            }
            cur.check_m31_words(n_vals)?;
        }
    }

    let fold_step_usize = expected_cfg.fri_params.fold_step as usize;
    let group_size = 1usize << fold_step_usize;
    let max_fri_witness = n_queries * (group_size - 1);
    let max_first_hashes = n_queries * group_size * trace_height;

    // FRI first layer
    let fw0 = cur.read_u64()? as usize;
    if fw0 > max_fri_witness {
        return Err(VerifierError::QueryDependentLengthExceeded);
    }
    cur.check_m31_words(fw0 * 4)?;
    let hw0 = cur.read_u64()? as usize;
    if hw0 > max_first_hashes {
        return Err(VerifierError::QueryDependentLengthExceeded);
    }
    cur.skip(hw0 * KECCAK_HASH_BYTES + KECCAK_HASH_BYTES)?;

    // FRI inner layers
    let n_inner = cur.read_u64()? as usize;
    if n_inner != shape.n_fri_inner_layers() {
        return Err(VerifierError::FriInnerLayerCountMismatch {
            expected: shape.n_fri_inner_layers(),
            actual: n_inner,
        });
    }
    for layer_idx in 0..n_inner {
        let layer_height = trace_height.saturating_sub((layer_idx + 1) * fold_step_usize);
        let max_layer_hashes = n_queries * group_size * layer_height;
        let fw = cur.read_u64()? as usize;
        if fw > max_fri_witness {
            return Err(VerifierError::QueryDependentLengthExceeded);
        }
        cur.check_m31_words(fw * 4)?;
        let hw = cur.read_u64()? as usize;
        if hw > max_layer_hashes {
            return Err(VerifierError::QueryDependentLengthExceeded);
        }
        cur.skip(hw * KECCAK_HASH_BYTES + KECCAK_HASH_BYTES)?;
    }

    // FRI last layer poly
    let last_len = 1usize << expected_cfg.fri_params.log_last_layer_degree_bound;
    let n_coeffs = cur.read_u64()? as usize;
    if n_coeffs != last_len {
        return Err(VerifierError::LastLayerPolyShapeMismatch);
    }
    cur.check_m31_words(n_coeffs * 4)?;
    let log_size = cur.read_u32()?;
    if log_size != expected_cfg.fri_params.log_last_layer_degree_bound {
        return Err(VerifierError::LastLayerPolyShapeMismatch);
    }

    // FRI PoW + EOF
    cur.skip(8)?;
    if cur.pos != proof_bytes.len() {
        return Err(VerifierError::Decode(
            bincode::ErrorKind::Custom("trailing bytes".to_string()).into(),
        ));
    }
    on_phase("step_end");
    Ok(())
}

/// Tag 11: Transcript phase (P1 + P2 + P3 + P5 + P6 + exact queried-value count check).
/// Reads only commitments, PoW nonces, sampled values, FRI commitments, last_layer_poly,
/// and queried-value column length prefixes.
pub fn step_transcript(
    proof_bytes: &[u8],
    ctx_bytes: &[u8],
    statement: &WideFibonacciStatement,
    shape: &ProofShape,
    mut on_phase: impl FnMut(&'static str),
) -> Result<(), VerifierError> {
    let ctx = CtxView::new(ctx_bytes)?;
    on_phase("step_start");

    let config = shape.pcs_config();
    let statement_id = statement.id();
    let commitments = read_commitments(proof_bytes, ctx.off_commitments())?;
    let mut pow_cur = Cursor::at(proof_bytes, ctx.off_oods_pow())?;
    let oods_pow = pow_cur.read_u64()?;
    let sampled_values = read_sampled_values(proof_bytes, ctx.off_sampled_values())?;
    let skeleton_fri = read_skeleton_fri_proof(proof_bytes, &ctx, None)?;

    let sizes = statement.profile_trace_log_degree_bounds();
    let mut channel = SolanaKeccak256Channel::default();
    bind_transcript(&mut channel, statement_id, config);

    let mut commitment_scheme = CommitmentSchemeVerifier::<SolanaKeccak256MerkleChannel>::new(config);
    for (commitment, col_sizes) in commitments[..sizes.len()].iter().zip(sizes.0.iter()) {
        commitment_scheme.commit(*commitment, col_sizes, &mut channel);
    }
    let max_log_degree_bound =
        config.trace_lifting_log_size - config.fri_params.log_blowup_factor;

    let _random_coeff = channel.draw_secure_felt();
    commitment_scheme.commit(
        commitments[2],
        &[max_log_degree_bound; 2 * SECURE_EXTENSION_DEGREE],
        &mut channel,
    );

    if !channel.verify_pow_nonce(OODS_POW_BITS, oods_pow) {
        return Err(VerificationError::OodsProofOfWork.into());
    }
    channel.mix_u64(oods_pow);
    let _oods_point = CirclePoint::<SecureField>::get_random_point(&mut channel);

    channel.mix_felts(&sampled_values.flatten_cols());
    let _quotient_coeff = channel.draw_secure_felt();
    let _fri_commit_digest = channel.digest();

    let bound = CirclePolyDegreeBound::new(max_log_degree_bound);
    let mut fri_verifier = FriVerifier::<SolanaKeccak256MerkleChannel>::commit(
        &mut channel,
        config.fri_params,
        skeleton_fri,
        bound,
    )
    .map_err(VerificationError::from)?;

    fri_verifier
        .verify_proof_of_work(&mut channel)
        .map_err(VerificationError::from)?;
    let query_positions = fri_verifier.sample_query_positions(&mut channel);
    let expected_q = query_positions.len();

    // Exact queried-value column length check on tree 1 and tree 2 without decoding values.
    for tree_idx in [1usize, 2] {
        let mut qcur = Cursor::at(proof_bytes, ctx.off_queried_values(tree_idx))?;
        let n_cols = qcur.read_u64()? as usize;
        for _ in 0..n_cols {
            let n_vals = qcur.read_u64()? as usize;
            if n_vals != expected_q {
                return Err(VerifierError::QueriedValuesCountMismatch {
                    expected: expected_q,
                    actual: n_vals,
                });
            }
            qcur.skip(n_vals * 4)?;
        }
    }

    on_phase("step_end");
    Ok(())
}

/// Tag 12: Out-of-domain check (P4) using upstream `StarkProof::extract_composition_oods_eval`
/// and `Components::eval_composition_polynomial_at_point`.
pub fn step_oods_check(
    proof_bytes: &[u8],
    ctx_bytes: &[u8],
    statement: &WideFibonacciStatement,
    shape: &ProofShape,
    mut on_phase: impl FnMut(&'static str),
) -> Result<(), VerifierError> {
    let ctx = CtxView::new(ctx_bytes)?;
    on_phase("step_start");

    let config = shape.pcs_config();
    let sampled_values = read_sampled_values(proof_bytes, ctx.off_sampled_values())?;
    let component = statement.profile_component();
    let components = Components {
        components: vec![&component as &dyn Component],
        n_preprocessed_columns: 0,
    };
    let split_composition_log_degree_bound =
        components.composition_log_degree_bound() - COMPOSITION_LOG_SPLIT;
    let lifting_log_size = config
        .trace_lifting_log_size
        .max(split_composition_log_degree_bound + config.fri_params.log_blowup_factor);
    let max_log_degree_bound = lifting_log_size - config.fri_params.log_blowup_factor;

    let oods_point = ctx.oods_point();
    let random_coeff = ctx.random_coeff();

    // Construct a minimal StarkProof holding only `sampled_values` so we invoke
    // upstream's newly-public `StarkProof::extract_composition_oods_eval` directly.
    let minimal_proof: StarkProof<SolanaKeccak256Hasher> = StarkProof(CommitmentSchemeProof {
        config,
        commitments: TreeVec(Vec::new()),
        oods_proof_of_work: 0,
        sampled_values,
        decommitments: TreeVec(Vec::new()),
        queried_values: TreeVec(Vec::new()),
        fri_proof: FriProof {
            first_layer: FriLayerProof {
                fri_witness: Vec::new(),
                decommitment: MerkleDecommitmentLifted {
                    hash_witness: Vec::new(),
                },
                commitment: Keccak256Hash([0u8; 32]),
            },
            inner_layers: Vec::new(),
            last_layer_poly: LinePoly::new(vec![SecureField::from(M31(0))]),
            proof_of_work: 0,
        },
    });

    let composition_oods_eval = minimal_proof
        .extract_composition_oods_eval(oods_point, max_log_degree_bound)
        .ok_or_else(|| {
            VerificationError::InvalidStructure("Unexpected sampled_values structure".to_string())
        })?;

    if composition_oods_eval
        != components.eval_composition_polynomial_at_point(
            oods_point,
            &minimal_proof.sampled_values,
            random_coeff,
            max_log_degree_bound,
        )
    {
        return Err(VerificationError::OodsNotMatching.into());
    }

    on_phase("step_end");
    Ok(())
}

/// Tag 13: Single Merkle tree decommitment (P7 for tree 0, 1, or 2).
pub fn step_merkle_tree(
    proof_bytes: &[u8],
    ctx_bytes: &[u8],
    statement: &WideFibonacciStatement,
    shape: &ProofShape,
    tree_idx: usize,
    mut on_phase: impl FnMut(&'static str),
) -> Result<(), VerifierError> {
    let ctx = CtxView::new(ctx_bytes)?;
    on_phase("step_start");

    let config = shape.pcs_config();
    let commitments = read_commitments(proof_bytes, ctx.off_commitments())?;
    let query_positions = ctx.query_positions();
    let lifting_log_size = config.trace_lifting_log_size;
    let max_log_degree_bound = lifting_log_size - config.fri_params.log_blowup_factor;

    let (col_log_sizes, tree_height, positions): (Vec<u32>, u32, Vec<usize>) = match tree_idx {
        0 => {
            let pp_pos = prepare_preprocessed_query_positions(&query_positions, lifting_log_size, 0);
            (Vec::new(), 0, pp_pos)
        }
        1 => {
            let sizes = statement.profile_trace_log_degree_bounds();
            let col_sizes: Vec<u32> = sizes.0[1]
                .iter()
                .map(|&s| s + config.fri_params.log_blowup_factor)
                .collect();
            (col_sizes, lifting_log_size, query_positions)
        }
        2 => {
            let col_sizes =
                vec![max_log_degree_bound + config.fri_params.log_blowup_factor; 2 * SECURE_EXTENSION_DEGREE];
            (col_sizes, lifting_log_size, query_positions)
        }
        _ => return Err(VerifierError::InvalidStatement),
    };

    let qvals = read_single_tree_queried_values(proof_bytes, ctx.off_queried_values(tree_idx))?;
    let decomm = read_single_decommitment(proof_bytes, ctx.off_decommitment(tree_idx))?;

    let merkle_verifier =
        MerkleVerifierLifted::<SolanaKeccak256Hasher>::new(commitments[tree_idx], col_log_sizes, tree_height);
    merkle_verifier
        .verify(&positions, qvals, decomm)
        .map_err(VerificationError::from)?;

    on_phase("step_end");
    Ok(())
}

/// Tag 14: `fri_answers` batch for `n_rows` queries starting at `start_row` (P8).
pub fn step_fri_answers_batch(
    proof_bytes: &[u8],
    ctx_bytes: &[u8],
    statement: &WideFibonacciStatement,
    shape: &ProofShape,
    start_row: usize,
    n_rows: usize,
    mut on_phase: impl FnMut(&'static str),
) -> Result<(), VerifierError> {
    let ctx = CtxView::new(ctx_bytes)?;
    on_phase("step_start");

    let config = shape.pcs_config();
    let lifting_log_size = config.trace_lifting_log_size;
    let max_log_degree_bound = lifting_log_size - config.fri_params.log_blowup_factor;
    let oods_point = ctx.oods_point();
    let quotient_coeff = ctx.quotient_coeff();

    let sampled_values = read_sampled_values(proof_bytes, ctx.off_sampled_values())?;
    let qvals_slice = read_queried_values_row_slice(
        proof_bytes,
        [
            ctx.off_queried_values(0),
            ctx.off_queried_values(1),
            ctx.off_queried_values(2),
        ],
        start_row,
        n_rows,
    )?;
    let query_positions_slice = ctx.query_positions_slice(start_row, n_rows);
    on_phase("after_read");

    let component = statement.profile_component();
    let sizes = statement.profile_trace_log_degree_bounds();
    let components = Components {
        components: vec![&component as &dyn Component],
        n_preprocessed_columns: 0,
    };
    let mut sample_points = components.mask_points(oods_point, max_log_degree_bound, false);
    sample_points.push(vec![vec![oods_point]; 2 * SECURE_EXTENSION_DEGREE]);
    on_phase("after_mask_points");

    let samples = sample_points
        .zip_cols(sampled_values)
        .map_cols(|(sampled_points, sampled_values)| {
            zip(sampled_points, sampled_values)
                .map(|(point, value)| PointSample { point, value })
                .collect::<Vec<_>>()
        });

    let column_log_sizes = TreeVec(vec![
        Vec::new(),
        sizes.0[1]
            .iter()
            .map(|&s| s + config.fri_params.log_blowup_factor)
            .collect(),
        vec![max_log_degree_bound + config.fri_params.log_blowup_factor; 2 * SECURE_EXTENSION_DEGREE],
    ]);

    let answers = fri_answers(
        column_log_sizes,
        samples,
        quotient_coeff,
        &query_positions_slice,
        qvals_slice,
        lifting_log_size,
    )
    .map_err(VerificationError::from)?;
    core::hint::black_box(&answers);

    on_phase("step_end");
    Ok(())
}

/// Tag 15: Replay of `FriVerifier::commit` alone from a stored 32-byte digest.
pub fn step_fri_commit_replay(
    proof_bytes: &[u8],
    ctx_bytes: &[u8],
    shape: &ProofShape,
    mut on_phase: impl FnMut(&'static str),
) -> Result<(), VerifierError> {
    let ctx = CtxView::new(ctx_bytes)?;
    on_phase("step_start");
    let fri_verifier = replay_fri_commit(proof_bytes, shape, &ctx, None)?;
    core::hint::black_box(&fri_verifier);
    on_phase("step_end");
    Ok(())
}

/// Tag 16: First FRI layer alone (`replay_fri_commit` + `first_layer.verify` + `fold_circle` + `queries.fold`),
/// calling upstream's own vendored items in `FriVerifier::decommit` order.
pub fn step_fri_first_layer(
    proof_bytes: &[u8],
    ctx_bytes: &[u8],
    shape: &ProofShape,
    mut on_phase: impl FnMut(&'static str),
) -> Result<(), VerifierError> {
    let ctx = CtxView::new(ctx_bytes)?;
    on_phase("step_start");

    let fri_verifier = replay_fri_commit(proof_bytes, shape, &ctx, Some(0))?;
    on_phase("after_commit_replay");

    let queries = ctx.layer_queries();
    let evals = ctx.layer_evals();
    let sparse = fri_verifier
        .first_layer
        .verify(&queries, evals)
        .map_err(VerificationError::from)?;
    on_phase("after_first_layer_verify");

    let next_queries = queries.fold(fri_verifier.params.fold_step);
    let next_evals = sparse.fold_circle(
        fri_verifier.first_layer.folding_alpha,
        fri_verifier.first_layer.column_commitment_domain,
        fri_verifier.params.fold_step,
    );
    core::hint::black_box((&next_queries, &next_evals));

    on_phase("step_end");
    Ok(())
}

/// Tag 17: Single inner FRI layer `inner_idx` alone (`replay_fri_commit` + `inner_layers[inner_idx].verify_and_fold`),
/// calling upstream's own vendored method.
pub fn step_fri_inner_layer(
    proof_bytes: &[u8],
    ctx_bytes: &[u8],
    shape: &ProofShape,
    inner_idx: usize,
    mut on_phase: impl FnMut(&'static str),
) -> Result<(), VerifierError> {
    let ctx = CtxView::new(ctx_bytes)?;
    on_phase("step_start");

    let fri_verifier = replay_fri_commit(proof_bytes, shape, &ctx, Some(1 + inner_idx))?;
    on_phase("after_commit_replay");

    let queries = ctx.layer_queries();
    let evals = ctx.layer_evals();
    let (next_queries, next_evals) = fri_verifier
        .inner_layers
        .get(inner_idx)
        .ok_or(VerifierError::InvalidStatement)?
        .verify_and_fold(queries, evals)
        .map_err(VerificationError::from)?;
    core::hint::black_box((&next_queries, &next_evals));

    on_phase("step_end");
    Ok(())
}

/// Tag 18: Last-layer check alone (`replay_fri_commit` + `decommit_last_layer`),
/// calling upstream's own vendored method.
pub fn step_fri_last_layer(
    proof_bytes: &[u8],
    ctx_bytes: &[u8],
    shape: &ProofShape,
    mut on_phase: impl FnMut(&'static str),
) -> Result<(), VerifierError> {
    let ctx = CtxView::new(ctx_bytes)?;
    on_phase("step_start");

    let fri_verifier = replay_fri_commit(proof_bytes, shape, &ctx, None)?;
    on_phase("after_commit_replay");

    let queries = ctx.layer_queries();
    let evals = ctx.layer_evals();
    fri_verifier
        .decommit_last_layer(queries, evals)
        .map_err(VerificationError::from)?;

    on_phase("step_end");
    Ok(())
}

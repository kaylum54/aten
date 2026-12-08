//! The proof's large fields read in place from the account (brief 1.1b, item 2): the decode walks
//! the bincode bytes once, keeps the small fields, and records where each tree's decommitment, each
//! queried column and each FRI layer proof start. Each part of `verify_values` then reads only its
//! own bytes and drops them when done. The values read are the ones `bincode::deserialize` would
//! produce: the same decoder is used for every structured field except the plain ones read as
//! bytes, each with derived serde and no check to keep: a queried value `M31(pub u32)` (four
//! little-endian bytes), a FRI witness value (four of them) and a hash `Keccak256Hash(pub [u8; 32])`.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use bincode::Options;
use num_traits::Zero;
use serde::Serialize;
use serde::de::DeserializeOwned;
use solana_program_error::ProgramError;
use stwo::core::fields::cm31::CM31;
use stwo::core::fields::m31::{BaseField, M31};
use stwo::core::fields::qm31::{QM31, SecureField};
use stwo::core::fri::{FriLayerProof, FriProof};
use stwo::core::pcs::TreeVec;
use stwo::core::pcs::quotients::CommitmentSchemeProof;
use stwo::core::proof::StarkProof;
use stwo::core::vcs_lifted::merkle_hasher::MerkleHasherLifted;
use stwo::core::vcs::keccak256_hash::Keccak256Hash;
use stwo::core::vcs_lifted::verifier::MerkleDecommitmentLifted;

use crate::syscall_keccak::SolanaKeccak256Hasher;

const BAD: ProgramError = ProgramError::InvalidInstructionData;

fn options() -> impl Options {
    bincode::DefaultOptions::new().with_fixint_encoding().allow_trailing_bytes()
}

/// The value at the start of `bytes`, as `bincode::deserialize` reads it (fixint, trailing bytes
/// allowed), on the heap; not inlined, so each type decodes in its own frame.
#[inline(never)]
fn at<T: DeserializeOwned>(bytes: &[u8]) -> Result<Box<T>, ProgramError> {
    options().deserialize(bytes).map(Box::new).map_err(|_| BAD)
}

/// The next value from the reader, which then moves past it. Decoded from the slice (run
/// 48023799068's `io::Read` path cost about twice as much); with fixint encoding a value's
/// serialized size is exactly the bytes it was read from.
pub fn next<T: DeserializeOwned + Serialize>(r: &mut &[u8]) -> Result<Box<T>, ProgramError> {
    let value = at::<T>(*r)?;
    let used = usize::try_from(options().serialized_size(&*value).map_err(|_| BAD)?).map_err(|_| BAD)?;
    skip(r, used)?;
    Ok(value)
}

fn skip(r: &mut &[u8], n: usize) -> Result<(), ProgramError> {
    *r = r.get(n..).ok_or(BAD)?;
    Ok(())
}

/// Moves `r` past a `Vec` of `n_bytes`-sized items, returning its length.
fn skip_vec(r: &mut &[u8], item_bytes: usize) -> Result<usize, ProgramError> {
    let n = usize::try_from(*next::<u64>(r)?).map_err(|_| BAD)?;
    skip(r, n.checked_mul(item_bytes).ok_or(BAD)?)?;
    Ok(n)
}

/// A hasher whose hash is its bytes as the encoder writes them, so it can be read without serde.
pub trait RawHash: MerkleHasherLifted {
    fn from_bytes(bytes: &[u8]) -> Option<Self::Hash>;
}

/// `Keccak256Hash(pub [u8; 32])` with derived serde: bincode writes the 32 bytes as they are.
impl RawHash for SolanaKeccak256Hasher {
    fn from_bytes(bytes: &[u8]) -> Option<Keccak256Hash> {
        bytes.try_into().ok().map(Keccak256Hash)
    }
}

pub struct InPlace<'a> {
    bytes: &'a [u8],
    /// Encoded sizes of a hash and of a field element, from the encoder (`walk`).
    hash: usize,
    felt: usize,
    decommitments: Vec<usize>,
    /// Per tree, per column: the offset of the column's first value and its number of values.
    columns: Vec<Vec<(usize, usize)>>,
    first_layer: usize,
    inner_layers: Vec<usize>,
}

impl InPlace<'_> {
    pub fn n_trees(&self) -> (usize, usize) {
        (self.decommitments.len(), self.columns.len())
    }

    /// The length prefix of the `Vec` at `offset`, and where its items start.
    fn len_at(&self, offset: usize) -> Result<(usize, usize), ProgramError> {
        let prefix = self.bytes.get(offset..offset + 8).ok_or(BAD)?;
        let n = usize::try_from(u64::from_le_bytes(prefix.try_into().unwrap())).map_err(|_| BAD)?;
        Ok((n, offset + 8))
    }

    /// The `Vec<Hash>` at `offset` copied hash by hash (item 3 (d): serde reads a hash as 32
    /// separate `u8`s), and the offset after it.
    fn hashes<H: RawHash>(&self, offset: usize) -> Result<(Vec<H::Hash>, usize), ProgramError> {
        let (n, start) = self.len_at(offset)?;
        let end = n.checked_mul(self.hash).and_then(|len| len.checked_add(start)).ok_or(BAD)?;
        let hashes = self.bytes.get(start..end).ok_or(BAD)?.chunks_exact(self.hash).map(H::from_bytes);
        Ok((hashes.collect::<Option<_>>().ok_or(BAD)?, end))
    }

    /// The `Vec<SecureField>` at `offset`: `QM31(CM31(M31, M31), CM31(M31, M31))` with derived
    /// serde, four little-endian `u32`s with no range check, as `value` reads a base field element.
    fn felts(&self, offset: usize) -> Result<(Vec<SecureField>, usize), ProgramError> {
        if self.felt != 16 {
            return Err(BAD);
        }
        let (n, start) = self.len_at(offset)?;
        let end = n.checked_mul(16).and_then(|len| len.checked_add(start)).ok_or(BAD)?;
        let felt = |c: &[u8]| {
            let m = |i: usize| M31(u32::from_le_bytes(c[4 * i..4 * i + 4].try_into().unwrap()));
            QM31(CM31(m(0), m(1)), CM31(m(2), m(3)))
        };
        Ok((self.bytes.get(start..end).ok_or(BAD)?.chunks_exact(16).map(felt).collect(), end))
    }

    pub fn decommitment<H: RawHash>(&self, tree: usize) -> Result<MerkleDecommitmentLifted<H>, ProgramError> {
        Ok(MerkleDecommitmentLifted { hash_witness: self.hashes::<H>(self.decommitments[tree])?.0 })
    }

    /// One tree's queried values, as `ColumnVec<Vec<BaseField>>`.
    pub fn tree_values(&self, tree: usize) -> Vec<Vec<BaseField>> {
        self.columns[tree].iter().map(|&(offset, n)| (0..n).map(|i| self.value(offset, i)).collect()).collect()
    }

    /// Every column of every tree, in `TreeVec::flatten` order.
    pub fn all_columns(&self) -> impl Iterator<Item = &(usize, usize)> {
        self.columns.iter().flatten()
    }

    pub fn value(&self, offset: usize, index: usize) -> BaseField {
        let at = offset + 4 * index;
        M31(u32::from_le_bytes(self.bytes[at..at + 4].try_into().unwrap()))
    }

    /// The first FRI layer's proof (`None`) or inner layer `j`'s.
    pub fn layer<H: RawHash>(&self, j: Option<usize>) -> Result<FriLayerProof<H>, ProgramError> {
        let offset = j.map_or(self.first_layer, |j| self.inner_layers[j]);
        let (fri_witness, offset) = self.felts(offset)?;
        let (hash_witness, offset) = self.hashes::<H>(offset)?;
        let commitment = H::from_bytes(self.bytes.get(offset..offset + self.hash).ok_or(BAD)?).ok_or(BAD)?;
        Ok(FriLayerProof { fri_witness, decommitment: MerkleDecommitmentLifted { hash_witness }, commitment })
    }
}

/// A FRI layer proof holding only its commitment, which is all `FriVerifier::commit` reads; the
/// layer's witness and decommitment are read in place when the layer is verified.
pub fn placeholder<H: MerkleHasherLifted>(commitment: H::Hash) -> FriLayerProof<H> {
    FriLayerProof { fri_witness: vec![], decommitment: MerkleDecommitmentLifted { hash_witness: vec![] }, commitment }
}

/// Reads `StarkProof` from `r` (which starts at it, inside `bytes`): the small fields decoded, the
/// large ones located. Decommitments, queried columns and FRI layer proofs are skipped by their
/// length prefixes and decoded once, by the part that uses them; a malformed one fails there
/// instead of here, with the same rejection.
#[inline(never)]
pub fn walk<'a, H: MerkleHasherLifted>(
    bytes: &'a [u8],
    r: &mut &'a [u8],
) -> Result<(Box<StarkProof<H>>, InPlace<'a>), ProgramError>
where
    TreeVec<H::Hash>: DeserializeOwned + Serialize,
    H::Hash: DeserializeOwned + Serialize,
{
    let pos = |r: &&[u8]| bytes.len() - r.len();
    let config = *next(r)?;
    let commitments = *next::<TreeVec<H::Hash>>(r)?;
    let oods_proof_of_work = *next::<u64>(r)?;
    let sampled_values = *next(r)?;
    // Sizes of a hash and of a field element as the encoder writes them.
    let hash = usize::try_from(options().serialized_size(commitments.first().ok_or(BAD)?).map_err(|_| BAD)?).map_err(|_| BAD)?;
    let felt = usize::try_from(options().serialized_size(&SecureField::zero()).map_err(|_| BAD)?).map_err(|_| BAD)?;
    // `FriLayerProof` is `fri_witness: Vec<SecureField>`, `decommitment` (`hash_witness: Vec<Hash>`), `commitment`.
    let layer = |r: &mut &[u8]| -> Result<H::Hash, ProgramError> {
        skip_vec(r, felt)?;
        skip_vec(r, hash)?;
        Ok(*next::<H::Hash>(r)?)
    };
    let mut decommitments = vec![];
    for _ in 0..*next::<u64>(r)? {
        decommitments.push(pos(r));
        skip_vec(r, hash)?;
    }
    let mut columns = vec![];
    for _ in 0..*next::<u64>(r)? {
        let mut tree = vec![];
        for _ in 0..*next::<u64>(r)? {
            let start = pos(r) + 8;
            tree.push((start, skip_vec(r, 4)?));
        }
        columns.push(tree);
    }
    let first_layer = pos(r);
    let first = layer(r)?;
    let mut inner_layers = vec![];
    let mut inner = vec![];
    for _ in 0..*next::<u64>(r)? {
        inner_layers.push(pos(r));
        inner.push(placeholder(layer(r)?));
    }
    let last_layer_poly = *next(r)?;
    let proof_of_work = *next::<u64>(r)?;
    let skeleton = StarkProof(CommitmentSchemeProof {
        config,
        commitments,
        oods_proof_of_work,
        sampled_values,
        decommitments: TreeVec::new(vec![]),
        queried_values: TreeVec::new(vec![]),
        fri_proof: FriProof { first_layer: placeholder(first), inner_layers: inner, last_layer_poly, proof_of_work },
    });
    Ok((Box::new(skeleton), InPlace { bytes, hash, felt, decommitments, columns, first_layer, inner_layers }))
}

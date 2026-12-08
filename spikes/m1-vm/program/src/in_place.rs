//! The proof's large fields read in place from the account (brief 1.1b, item 2): the decode walks
//! the bincode bytes once, keeps the small fields, and records where each tree's decommitment, each
//! queried column and each FRI layer proof start. Each part of `verify_values` then reads only its
//! own bytes and drops them when done. The values read are the ones `bincode::deserialize` would
//! produce: the same decoder is used for every structured field, and a queried value is
//! `M31(pub u32)` with derived serde, four little-endian bytes with no check to keep.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use bincode::Options;
use serde::de::DeserializeOwned;
use solana_program_error::ProgramError;
use stwo::core::fields::m31::{BaseField, M31};
use stwo::core::fri::{FriLayerProof, FriProof};
use stwo::core::pcs::TreeVec;
use stwo::core::pcs::quotients::CommitmentSchemeProof;
use stwo::core::proof::StarkProof;
use stwo::core::vcs_lifted::merkle_hasher::MerkleHasherLifted;
use stwo::core::vcs_lifted::verifier::MerkleDecommitmentLifted;

const BAD: ProgramError = ProgramError::InvalidInstructionData;

/// The next value from the reader, as `bincode::deserialize` reads it (fixint, trailing bytes
/// allowed), on the heap; not inlined, so each type decodes in its own frame.
#[inline(never)]
pub fn next<T: DeserializeOwned>(r: &mut &[u8]) -> Result<Box<T>, ProgramError> {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .allow_trailing_bytes()
        .deserialize_from(r)
        .map(Box::new)
        .map_err(|_| BAD)
}

pub struct InPlace<'a> {
    bytes: &'a [u8],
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

    pub fn decommitment<H: MerkleHasherLifted>(&self, tree: usize) -> Result<MerkleDecommitmentLifted<H>, ProgramError>
    where
        MerkleDecommitmentLifted<H>: DeserializeOwned,
    {
        Ok(*next(&mut &self.bytes[self.decommitments[tree]..])?)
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
    pub fn layer<H: MerkleHasherLifted>(&self, j: Option<usize>) -> Result<FriLayerProof<H>, ProgramError>
    where
        FriLayerProof<H>: DeserializeOwned,
    {
        let offset = j.map_or(self.first_layer, |j| self.inner_layers[j]);
        Ok(*next(&mut &self.bytes[offset..])?)
    }
}

/// A FRI layer proof holding only its commitment, which is all `FriVerifier::commit` reads; the
/// layer's witness and decommitment are read in place when the layer is verified.
pub fn placeholder<H: MerkleHasherLifted>(commitment: H::Hash) -> FriLayerProof<H> {
    FriLayerProof { fri_witness: vec![], decommitment: MerkleDecommitmentLifted { hash_witness: vec![] }, commitment }
}

/// Reads `StarkProof` from `r` (which starts at it, inside `bytes`): the small fields decoded, the
/// large ones located. Every decommitment and layer proof is decoded once here and dropped, so a
/// malformed one fails here as it would in a full decode; queried columns are length-checked and
/// skipped, their values read later.
#[inline(never)]
pub fn walk<'a, H: MerkleHasherLifted>(
    bytes: &'a [u8],
    r: &mut &'a [u8],
) -> Result<(Box<StarkProof<H>>, InPlace<'a>), ProgramError>
where
    MerkleDecommitmentLifted<H>: DeserializeOwned,
    FriLayerProof<H>: DeserializeOwned,
    TreeVec<H::Hash>: DeserializeOwned,
{
    let pos = |r: &&[u8]| bytes.len() - r.len();
    let config = *next(r)?;
    let commitments = *next::<TreeVec<H::Hash>>(r)?;
    let oods_proof_of_work = *next::<u64>(r)?;
    let sampled_values = *next(r)?;
    let mut decommitments = vec![];
    for _ in 0..*next::<u64>(r)? {
        decommitments.push(pos(r));
        next::<MerkleDecommitmentLifted<H>>(r)?;
    }
    let mut columns = vec![];
    for _ in 0..*next::<u64>(r)? {
        let mut tree = vec![];
        for _ in 0..*next::<u64>(r)? {
            let n = usize::try_from(*next::<u64>(r)?).map_err(|_| BAD)?;
            tree.push((pos(r), n));
            *r = r.get(n.checked_mul(4).ok_or(BAD)?..).ok_or(BAD)?;
        }
        columns.push(tree);
    }
    let first_layer = pos(r);
    let first = next::<FriLayerProof<H>>(r)?.commitment;
    let mut inner_layers = vec![];
    let mut inner = vec![];
    for _ in 0..*next::<u64>(r)? {
        inner_layers.push(pos(r));
        inner.push(placeholder(next::<FriLayerProof<H>>(r)?.commitment));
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
    Ok((Box::new(skeleton), InPlace { bytes, decommitments, columns, first_layer, inner_layers }))
}

// Copied unchanged from crates/aten-verifier/src/syscall_keccak.rs (on main at 41b9223), which is
// public only under aten-verifier's test-params feature.
//! Keccak-256 `MerkleHasherLifted`, `Channel`, and `MerkleChannel` backed by
//! Solana's `sol_keccak256` syscall on SBF (`target_os = "solana"`) and `sha3`
//! on the host. Produces byte-identical digests and transcripts to upstream
//! `stwo`'s `Keccak256MerkleChannel`.

use alloc::vec::Vec;
use core::{array, iter};

use serde::{Deserialize, Serialize};
use stwo::core::channel::{Channel, MerkleChannel};
use stwo::core::fields::m31::{BaseField, P};
use stwo::core::fields::qm31::{SECURE_EXTENSION_DEGREE, SecureField};
use stwo::core::vcs::keccak256_hash::Keccak256Hash;
use stwo::core::vcs_lifted::hasher::Hasher;
use stwo::core::vcs_lifted::merkle_hasher::MerkleHasherLifted;

pub const KECCAK_BYTES_PER_HASH: usize = 32;
pub const FELTS_PER_HASH: usize = 8;

#[inline]
pub fn keccak256v(slices: &[&[u8]]) -> Keccak256Hash {
    #[cfg(target_os = "solana")]
    {
        Keccak256Hash(solana_keccak_hasher::hashv(slices).to_bytes())
    }
    #[cfg(not(target_os = "solana"))]
    {
        use sha3::{Digest, Keccak256};
        let mut hasher = Keccak256::new();
        for s in slices {
            hasher.update(s);
        }
        Keccak256Hash(hasher.finalize().into())
    }
}

#[derive(Clone, Debug, Default)]
pub struct SolanaKeccak256Hasher {
    buf: Vec<u8>,
}

impl Hasher for SolanaKeccak256Hasher {
    type Hash = Keccak256Hash;

    fn hash_u32s(words: &[u32]) -> Self::Hash {
        if words.len() <= 16 {
            let mut buf = [0u8; 64];
            for (i, word) in words.iter().enumerate() {
                buf[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
            }
            keccak256v(&[&buf[..words.len() * 4]])
        } else {
            let mut buf = Vec::with_capacity(words.len() * 4);
            for word in words {
                buf.extend_from_slice(&word.to_be_bytes());
            }
            keccak256v(&[&buf])
        }
    }

    fn hash_u32s_followed_by_digest(words: &[u32], digest: Self::Hash) -> Self::Hash {
        if words.len() <= 16 {
            let mut buf = [0u8; 64];
            for (i, word) in words.iter().enumerate() {
                buf[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
            }
            keccak256v(&[&buf[..words.len() * 4], &digest.0])
        } else {
            let mut buf = Vec::with_capacity(words.len() * 4);
            for word in words {
                buf.extend_from_slice(&word.to_be_bytes());
            }
            keccak256v(&[&buf, &digest.0])
        }
    }
}

impl MerkleHasherLifted for SolanaKeccak256Hasher {
    fn hash_children(children_hashes: (Self::Hash, Self::Hash)) -> Self::Hash {
        let (left_child, right_child) = children_hashes;
        keccak256v(&[&left_child.0, &right_child.0])
    }

    fn update_leaf(&mut self, column_values: &[BaseField]) {
        self.buf.reserve(column_values.len() * 4);
        for x in column_values {
            self.buf.extend_from_slice(&x.0.to_be_bytes());
        }
    }

    fn finalize(self) -> Self::Hash {
        keccak256v(&[&self.buf])
    }
}

/// Wire-compatible dummy serde matching upstream `Keccak256Hasher` (0 bytes in bincode).
impl Serialize for SolanaKeccak256Hasher {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let ser = serializer.serialize_struct("Keccak256Hasher", 1)?;
        serde::ser::SerializeStruct::end(ser)
    }
}

impl<'de> Deserialize<'de> for SolanaKeccak256Hasher {
    fn deserialize<D>(_deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        Ok(Self::default())
    }
}

#[derive(Default, Clone, Debug)]
pub struct SolanaKeccak256Channel {
    digest: Keccak256Hash,
    n_draws: u32,
}

impl SolanaKeccak256Channel {
    pub const POW_PREFIX: u32 = 0x12345678;

    pub const fn digest(&self) -> Keccak256Hash {
        self.digest
    }

    pub const fn update_digest(&mut self, new_digest: Keccak256Hash) {
        self.digest = new_digest;
        self.n_draws = 0;
    }

    fn draw_base_felts(&mut self) -> [BaseField; FELTS_PER_HASH] {
        loop {
            let u32s: [u32; FELTS_PER_HASH] = self.draw_u32s().try_into().unwrap();
            if u32s.iter().all(|x| *x < 2 * P) {
                return array::from_fn(|i| BaseField::partial_reduce(u32s[i]));
            }
        }
    }
}

impl Channel for SolanaKeccak256Channel {
    const BYTES_PER_HASH: usize = KECCAK_BYTES_PER_HASH;

    fn mix_felts(&mut self, felts: &[SecureField]) {
        let mut felts_bytes = Vec::with_capacity(felts.len() * SECURE_EXTENSION_DEGREE * 4);
        for qm31 in felts {
            for m31 in qm31.to_m31_array() {
                felts_bytes.extend_from_slice(&m31.0.to_be_bytes());
            }
        }
        let next = keccak256v(&[&self.digest.0, &felts_bytes]);
        self.update_digest(next);
    }

    fn mix_u32s(&mut self, data: &[u32]) {
        let next = if data.len() <= 16 {
            let mut buf = [0u8; 64];
            for (i, word) in data.iter().enumerate() {
                buf[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
            }
            keccak256v(&[&self.digest.0, &buf[..data.len() * 4]])
        } else {
            let mut buf = Vec::with_capacity(data.len() * 4);
            for word in data {
                buf.extend_from_slice(&word.to_be_bytes());
            }
            keccak256v(&[&self.digest.0, &buf])
        };
        self.update_digest(next);
    }

    fn mix_u64(&mut self, value: u64) {
        self.mix_u32s(&[(value >> 32) as u32, value as u32]);
    }

    fn draw_secure_felt(&mut self) -> SecureField {
        let felts = self.draw_base_felts();
        SecureField::from_m31_array(felts[..SECURE_EXTENSION_DEGREE].try_into().unwrap())
    }

    fn draw_secure_felts(&mut self, n_felts: usize) -> Vec<SecureField> {
        let mut felts = iter::from_fn(|| Some(self.draw_base_felts())).flatten();
        let secure_felts = iter::from_fn(|| {
            Some(SecureField::from_m31_array([
                felts.next()?,
                felts.next()?,
                felts.next()?,
                felts.next()?,
            ]))
        });
        secure_felts.take(n_felts).collect()
    }

    fn draw_u32s(&mut self) -> Vec<u32> {
        let n_draws_be = self.n_draws.to_be_bytes();
        let zero = [0u8; 1];
        self.n_draws += 1;
        let hash = keccak256v(&[&self.digest.0, &n_draws_be, &zero]);
        hash.0
            .chunks_exact(4)
            .map(|chunk| u32::from_be_bytes(chunk.try_into().unwrap()))
            .collect()
    }

    fn verify_pow_nonce(&self, n_bits: u32, nonce: u64) -> bool {
        let prefix_be = Self::POW_PREFIX.to_be_bytes();
        let zeros = [0u8; 12];
        let n_bits_be = n_bits.to_be_bytes();
        let prefixed = keccak256v(&[&prefix_be, &zeros, &self.digest.0, &n_bits_be]);

        let nonce_be = nonce.to_be_bytes();
        let res = keccak256v(&[&prefixed.0, &nonce_be]);

        let n_zeros = u128::from_be_bytes(array::from_fn(|i| res.0[i])).leading_zeros();
        n_zeros >= n_bits
    }
}

#[derive(Default)]
pub struct SolanaKeccak256MerkleChannel;

impl MerkleChannel for SolanaKeccak256MerkleChannel {
    type C = SolanaKeccak256Channel;
    type H = SolanaKeccak256Hasher;

    fn mix_hash(channel: &mut Self::C, hash: <Self::H as Hasher>::Hash) {
        channel.update_digest(keccak256v(&[&channel.digest().0, &hash.0]));
    }
}

#![allow(dead_code)]

/// The authority, and three signers that differ from it in only the last, the first
/// or an interior byte.
pub const A: [u8; 32] = [7; 32];
pub const B: [u8; 32] = {
    let mut k = A;
    k[31] = 8;
    k
};
pub const C: [u8; 32] = {
    let mut k = A;
    k[0] = 8;
    k
};
pub const D: [u8; 32] = {
    let mut k = A;
    k[15] = 8;
    k
};

/// Test hash: four FNV-1a lanes. The library takes any hasher; this one only needs
/// to differ when the input does.
pub fn hash(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (lane, word) in out.chunks_mut(8).enumerate() {
        let mut h = 0xcbf2_9ce4_8422_2325u64 ^ lane as u64;
        for &b in bytes {
            h = (h ^ b as u64).wrapping_mul(0x0000_0100_0000_01b3);
        }
        word.copy_from_slice(&h.to_le_bytes());
    }
    out
}

//! One test per rule, plus the explicit cases from the brief. NOTES-0.3a.md maps
//! each test to the line it guards.

mod common;

use aten_buffer::BufferError::*;
use aten_buffer::*;
use common::{hash, A, B, C, D};

const PROOF: [u8; 10] = [11, 12, 13, 14, 15, 16, 17, 18, 19, 20];

fn account(total_len: u32) -> Vec<u8> {
    vec![0; HEADER_LEN + total_len as usize]
}

fn open(total_len: u32) -> Vec<u8> {
    let mut d = account(total_len);
    init(&mut d, &A, total_len).unwrap();
    d
}

fn sealed(proof: &[u8]) -> Vec<u8> {
    let mut d = open(proof.len() as u32);
    write(&mut d, &A, 0, proof).unwrap();
    seal(&mut d, &A, hash).unwrap();
    d
}

/// `op` must fail with `want` and leave every byte of the account as it was.
fn rejects(d: &mut [u8], want: BufferError, op: impl FnOnce(&mut [u8]) -> Result<(), BufferError>) {
    let before = d.to_vec();
    assert_eq!(op(&mut *d), Err(want));
    assert!(*d == before[..], "account changed on error");
}

/// Every operation that reads a header must fail with `want`.
fn all_reject(d: &mut [u8], want: BufferError) {
    rejects(d, want, |d| write(d, &A, 0, &[1]));
    rejects(d, want, |d| seal(d, &A, hash));
    rejects(d, want, |d| sealed_proof(d).map(|_| ()));
    rejects(d, want, |d| can_close(d, &A));
}

#[test]
fn overflow_checks_are_on() {
    let x = std::hint::black_box(u32::MAX);
    assert!(std::panic::catch_unwind(|| x + 1).is_err(), "build without overflow checks");
}

// init

#[test]
fn init_rejects_nonzero_account() {
    let mut d = open(4);
    rejects(&mut d, NotZeroed, |d| init(d, &B, 4));
    // Someone else's bytes: zero except the last byte.
    let mut d = account(4);
    *d.last_mut().unwrap() = 1;
    rejects(&mut d, NotZeroed, |d| init(d, &A, 4));
    // The only non-zero byte in the middle of the header, then of the proof region.
    for at in [HEADER_LEN / 2, HEADER_LEN + 5] {
        let mut d = account(10);
        d[at] = 1;
        rejects(&mut d, NotZeroed, |d| init(d, &A, 10));
    }
    // The block scan: each word of the first block, the last block and the remainder.
    // 96 bytes: three 32-byte blocks, no remainder; 82 bytes: two blocks and an 18-byte remainder.
    for (total_len, at) in [(18, 0), (18, 8), (18, 16), (18, 24), (18, 95), (4, 0), (4, 63), (4, 64), (4, 81)] {
        let mut d = account(total_len);
        d[at] = 1;
        rejects(&mut d, NotZeroed, |d| init(d, &A, total_len));
    }
}

#[test]
fn init_rejects_zero_total_len() {
    let mut d = account(0);
    rejects(&mut d, BadTotalLen, |d| init(d, &A, 0));
}

#[test]
fn init_rejects_total_len_above_max() {
    let mut d = account(MAX_PROOF_LEN + 1);
    rejects(&mut d, BadTotalLen, |d| init(d, &A, MAX_PROOF_LEN + 1));
    let mut d = account(MAX_PROOF_LEN);
    assert_eq!(init(&mut d, &A, MAX_PROOF_LEN), Ok(()));
    // Checked before the all-zero scan, so an oversized claim never pays for a scan.
    let mut d = open(4);
    rejects(&mut d, BadTotalLen, |d| init(d, &A, MAX_PROOF_LEN + 1));
    rejects(&mut d, BadTotalLen, |d| init(d, &A, 0));
}

#[test]
fn init_rejects_wrong_account_length() {
    // One byte too short, one byte too long, shorter than the header.
    for len in [HEADER_LEN + 3, HEADER_LEN + 5, HEADER_LEN - 1] {
        let mut d = vec![0; len];
        rejects(&mut d, BadLength, |d| init(d, &A, 4));
    }
}

#[test]
fn init_writes_the_header() {
    let d = open(4);
    let mut want = Vec::new();
    want.extend_from_slice(b"ATENBUF\0");
    want.push(1); // version
    want.push(1); // Open
    want.extend_from_slice(&A);
    want.extend_from_slice(&4u32.to_le_bytes());
    want.extend_from_slice(&[0; 32]);
    want.extend_from_slice(&[0; 4]);
    assert_eq!(d, want);
    assert_eq!(HEADER_LEN, 78);
}

// write

#[test]
fn write_requires_open() {
    let mut d = sealed(&PROOF);
    rejects(&mut d, NotOpen, |d| write(d, &A, 0, &[1]));
}

#[test]
fn write_requires_authority() {
    let mut d = open(4);
    rejects(&mut d, WrongSigner, |d| write(d, &B, 0, &[1]));
    rejects(&mut d, WrongSigner, |d| write(d, &C, 0, &[1]));
    rejects(&mut d, WrongSigner, |d| write(d, &D, 0, &[1]));
}

#[test]
fn write_rejects_empty_chunk() {
    let mut d = open(4);
    rejects(&mut d, EmptyChunk, |d| write(d, &A, 0, &[]));
    rejects(&mut d, EmptyChunk, |d| write(d, &A, 4, &[]));
}

#[test]
fn write_chunk_ending_at_total_len() {
    let mut d = open(4);
    assert_eq!(write(&mut d, &A, 2, &[5, 6]), Ok(()));
    assert_eq!(write(&mut d, &A, 0, &[1, 2, 3, 4]), Ok(()));
    assert_eq!(d[HEADER_LEN..], [1, 2, 3, 4]);
}

#[test]
fn write_rejects_chunk_past_total_len() {
    let mut d = open(4);
    rejects(&mut d, OutOfBounds, |d| write(d, &A, 3, &[5, 6]));
    rejects(&mut d, OutOfBounds, |d| write(d, &A, 0, &[1, 2, 3, 4, 5]));
    rejects(&mut d, OutOfBounds, |d| write(d, &A, 4, &[1]));
}

#[test]
fn write_rejects_overflowing_offset() {
    let mut d = open(4);
    rejects(&mut d, OutOfBounds, |d| write(d, &A, u32::MAX, &[1]));
    rejects(&mut d, OutOfBounds, |d| write(d, &A, u32::MAX - 1, &[1, 2, 3]));
}

// seal

#[test]
fn seal_requires_open() {
    let mut d = sealed(&PROOF);
    rejects(&mut d, NotOpen, |d| seal(d, &A, |_| [9; 32]));
}

#[test]
fn seal_requires_authority() {
    let mut d = open(4);
    rejects(&mut d, WrongSigner, |d| seal(d, &B, hash));
    rejects(&mut d, WrongSigner, |d| seal(d, &C, hash));
    rejects(&mut d, WrongSigner, |d| seal(d, &D, hash));
}

#[test]
fn seal_hashes_exactly_the_proof_and_stores_it() {
    let mut d = open(PROOF.len() as u32);
    write(&mut d, &A, 0, &PROOF).unwrap();
    let mut seen = Vec::new();
    seal(&mut d, &A, |p| {
        seen = p.to_vec();
        hash(p)
    })
    .unwrap();
    assert_eq!(seen, PROOF);
    assert_eq!(d[STATE_AT], 2);
    assert_eq!(d[HASH_AT..HEADER_LEN], hash(&PROOF));
    assert_eq!(d[HEADER_LEN..], PROOF);
}

// sealed_proof

#[test]
fn sealed_proof_requires_sealed() {
    let mut d = open(PROOF.len() as u32);
    write(&mut d, &A, 0, &PROOF).unwrap();
    rejects(&mut d, NotSealed, |d| sealed_proof(d).map(|_| ()));
}

#[test]
fn sealed_proof_returns_the_proof_and_its_hash() {
    let d = sealed(&PROOF);
    let (proof, h) = sealed_proof(&d).unwrap();
    assert_eq!(proof, PROOF);
    assert_eq!(*h, hash(&PROOF));
}

// can_close

#[test]
fn can_close_requires_authority_in_any_state() {
    let mut d = open(4);
    assert_eq!(can_close(&d, &A), Ok(()));
    rejects(&mut d, WrongSigner, |d| can_close(d, &B));
    rejects(&mut d, WrongSigner, |d| can_close(d, &D));
    let mut d = sealed(&PROOF);
    assert_eq!(can_close(&d, &A), Ok(()));
    rejects(&mut d, WrongSigner, |d| can_close(d, &C));
}

// Header checks, run by every operation

#[test]
fn every_op_rejects_wrong_tag() {
    for at in [0, 3, 7] {
        let mut d = sealed(&PROOF);
        d[TAG_AT + at] ^= 1;
        all_reject(&mut d, BadTag);
        let mut d = open(4);
        d[TAG_AT + at] ^= 1;
        all_reject(&mut d, BadTag);
    }
    // An account never initialised.
    all_reject(&mut account(4), BadTag);
}

#[test]
fn every_op_rejects_wrong_version() {
    let mut d = sealed(&PROOF);
    d[VERSION_AT] = 2;
    all_reject(&mut d, BadVersion);
}

#[test]
fn every_op_rejects_unknown_state() {
    // 0 is Uninitialized, which a tagged account never holds.
    for state in [0, 3, 255] {
        let mut d = sealed(&PROOF);
        d[STATE_AT] = state;
        all_reject(&mut d, BadState);
    }
}

/// An account of state `state` whose header says `total_len` and whose length agrees.
fn forge_total_len(state: u8, total_len: u32) -> Vec<u8> {
    let mut d = open(1);
    d[STATE_AT] = state;
    d[TOTAL_LEN_AT..HASH_AT].copy_from_slice(&total_len.to_le_bytes());
    d.resize(HEADER_LEN + total_len as usize, 0);
    d
}

#[test]
fn every_op_rejects_forged_total_len() {
    for state in [1, 2] {
        for total_len in [0, MAX_PROOF_LEN + 1] {
            all_reject(&mut forge_total_len(state, total_len), BadTotalLen);
        }
    }
}

#[test]
fn every_op_rejects_inconsistent_length() {
    // One byte short, one byte long.
    let mut d = sealed(&PROOF);
    d.pop();
    all_reject(&mut d, BadLength);
    let mut d = sealed(&PROOF);
    d.push(0);
    all_reject(&mut d, BadLength);
    // Truncated inside the header.
    let mut d = sealed(&PROOF);
    d.truncate(HEADER_LEN - 1);
    all_reject(&mut d, BadLength);
}

// After sealing nothing changes the proof bytes or the hash.

#[test]
fn sealed_account_is_frozen() {
    let mut d = sealed(&PROOF);
    rejects(&mut d, NotOpen, |d| write(d, &A, 0, &[0]));
    rejects(&mut d, NotOpen, |d| seal(d, &A, |_| [0; 32]));
    rejects(&mut d, NotZeroed, |d| init(d, &A, PROOF.len() as u32));
    rejects(&mut d, NotOpen, |d| write(d, &B, 0, &[0]));
}

// Explicit upload cases

#[test]
fn out_of_order_chunks() {
    let mut d = open(PROOF.len() as u32);
    write(&mut d, &A, 6, &PROOF[6..]).unwrap();
    write(&mut d, &A, 0, &PROOF[..3]).unwrap();
    write(&mut d, &A, 3, &PROOF[3..6]).unwrap();
    seal(&mut d, &A, hash).unwrap();
    assert_eq!(sealed_proof(&d).unwrap(), (&PROOF[..], &hash(&PROOF)));
}

#[test]
fn repeated_chunks() {
    let mut d = open(PROOF.len() as u32);
    write(&mut d, &A, 0, &[99; 5]).unwrap();
    write(&mut d, &A, 0, &PROOF).unwrap();
    write(&mut d, &A, 0, &PROOF[..5]).unwrap();
    write(&mut d, &A, 5, &PROOF[5..]).unwrap();
    seal(&mut d, &A, hash).unwrap();
    assert_eq!(sealed_proof(&d).unwrap(), (&PROOF[..], &hash(&PROOF)));
}

#[test]
fn truncated_upload_sealed_has_another_identity() {
    let mut d = open(PROOF.len() as u32);
    write(&mut d, &A, 0, &PROOF[..6]).unwrap();
    seal(&mut d, &A, hash).unwrap();
    let (proof, h) = sealed_proof(&d).unwrap();
    assert_eq!(proof[..6], PROOF[..6]);
    assert_eq!(proof[6..], [0; 4]);
    assert_ne!(*h, hash(&PROOF));
    assert_ne!(h, sealed_proof(&sealed(&PROOF)).unwrap().1);
}

#![allow(dead_code)]

use aten_vstate::{Binding, StateError};

/// The creator, and three signers that differ from it in only the last, the first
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

/// Field `k`, byte `i` holds `40 * k + i`: every byte of every field differs, so a
/// shifted or swapped field cannot pass for another.
const fn field(k: u8) -> [u8; 32] {
    let mut f = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        f[i] = 40 * k + i as u8;
        i += 1;
    }
    f
}

pub const BIND: Binding =
    Binding { buffer: field(1), proof_hash: field(2), statement_id: field(3), config_id: field(4) };

/// BIND with one byte changed: `which` is 0 buffer, 1 proof hash, 2 statement id,
/// 3 config id; `at` is the byte.
pub fn bind_with(which: usize, at: usize) -> Binding {
    let mut b = BIND;
    let f = match which {
        0 => &mut b.buffer,
        1 => &mut b.proof_hash,
        2 => &mut b.statement_id,
        _ => &mut b.config_id,
    };
    f[at] ^= 1;
    b
}

/// The error type a program would give `step`: the library's errors and its own.
#[derive(Debug, PartialEq)]
pub enum TestErr {
    State(StateError),
    Work,
}

impl From<StateError> for TestErr {
    fn from(e: StateError) -> Self {
        TestErr::State(e)
    }
}

pub type R = Result<(), TestErr>;

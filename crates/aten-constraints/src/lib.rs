//! Aten's constraint programs (route A, D7). Each Cairo AIR component's constraints at the
//! out-of-domain point are a straight-line program over the secure field, generated from the pinned
//! upstream by `tools/gen-constraints` and committed under `programs/` with its Keccak hash
//! (`src/generated.rs`). CI regenerates them and fails on any byte of difference, and checks the
//! interpreter's result against upstream's `PointEvaluator` on every component.
//!
//! The interpreter runs a program only by component: `evaluate` looks the pinned bytes up itself,
//! and nothing here takes program bytes from a caller. The caller supplies the inputs (mask values,
//! lookup elements, claimed sum, size), which are not pinned and are the caller's to get right.
//!
//! Program format, little-endian, every field read with a bounds check:
//! - header (16 bytes): magic `ACP1`, registers u16, inputs u16, constants u16, zero u16, ops u32;
//! - inputs, 8 bytes each: kind u8, tree u8, index u8, zero u8, value u32 (see `Input`);
//! - constants, 16 bytes each: four limbs u32, each below P;
//! - ops, 12 bytes each: opcode u8, zero u8, then five u16 (destination register and operands).
//!
//! An op's operands are registers, except `Input` and `Const`, whose operand indexes the inputs or
//! constants. Fields an op or input does not use must be zero, so each program has one encoding.
//! The last op of a program is not special: one `Accumulate` per constraint, in the component's
//! order, does `acc = acc * random_coeff + denom_inverse * value`, which is upstream's
//! `PointEvaluator::add_constraint` with `PointEvaluationAccumulator::accumulate`.

#![no_std]

extern crate alloc;

mod field;
mod generated;

use alloc::vec;

pub use field::{P, QM31};
pub use generated::{Component, UPSTREAM_REV};

/// The most registers a program may ask for (16 bytes each on the heap).
pub const MAX_REGISTERS: usize = 1024;

const MAGIC: &[u8; 4] = b"ACP1";
const HEADER: usize = 16;
const INPUT: usize = 8;
const CONSTANT: usize = 16;
const OP: usize = 12;

/// A value the caller supplies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Input {
    /// kind 0: tree 1 (base trace) or 2 (lookup trace), the column counted from the component's
    /// first column in that tree, and the position of the mask offset in that column's offsets.
    Mask { tree: u8, column: u32, index: u8 },
    /// kind 1: a preprocessed column (tree 0) by its index in the preprocessed trace.
    Preprocessed(u32),
    /// kind 2: the preprocessed `seq_<log size>` column of the component's own size.
    Seq,
    /// kind 3: the component's row count, 2^log size, as a field element.
    ColumnSize,
    /// kind 4: the lookup elements' `alpha` to this power.
    AlphaPower(u32),
    /// kind 5: the lookup elements' `z`.
    Z,
    /// kind 6: the component's claimed lookup sum.
    ClaimedSum,
    /// kind 7: the component's offset from the claim, as a field element (`M31::from(u32)`): a
    /// builtin's segment start (`start_ptr.value` of its public segment), or a `memory_id_to_big`
    /// component's first id (the sum of 2^log size of the ones before it). Zero for the others.
    Offset,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The pinned bytes do not parse (never expected; CI checks every program).
    Malformed,
    /// The program asks for more than `MAX_REGISTERS`.
    TooManyRegisters,
    /// The caller has no value for this input.
    MissingInput(Input),
    /// A value to invert is zero.
    ZeroInverse,
}

impl Component {
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|c| c.name() == name)
    }

    /// The pinned program.
    pub fn program(self) -> &'static [u8] {
        generated::pinned(self).0
    }

    /// The Keccak-256 hash of the pinned program, as committed.
    pub fn program_hash(self) -> [u8; 32] {
        generated::pinned(self).1
    }
}

/// Runs `component`'s pinned program, continuing the accumulation `acc` (zero for one component
/// alone; the previous component's result to chain the composition in component order).
pub fn evaluate(
    component: Component,
    input: &mut dyn FnMut(Input) -> Option<QM31>,
    random_coeff: QM31,
    denom_inverse: QM31,
    acc: QM31,
) -> Result<QM31, Error> {
    run(component.program(), input, random_coeff, denom_inverse, acc)
}

/// The register count a program's header asks for.
pub fn registers(component: Component) -> Result<usize, Error> {
    Ok(Header::read(component.program())?.registers)
}

struct Header {
    registers: usize,
    inputs: usize,
    constants: usize,
    ops: usize,
}

fn u8_at(b: &[u8], at: usize) -> Result<u8, Error> {
    b.get(at).copied().ok_or(Error::Malformed)
}

fn u16_at(b: &[u8], at: usize) -> Result<u16, Error> {
    Ok(u16::from_le_bytes(b.get(at..at + 2).ok_or(Error::Malformed)?.try_into().unwrap()))
}

fn u32_at(b: &[u8], at: usize) -> Result<u32, Error> {
    Ok(u32::from_le_bytes(b.get(at..at + 4).ok_or(Error::Malformed)?.try_into().unwrap()))
}

impl Header {
    fn read(b: &[u8]) -> Result<Self, Error> {
        if b.get(..4) != Some(&MAGIC[..]) || u16_at(b, 10)? != 0 {
            return Err(Error::Malformed);
        }
        let h = Header {
            registers: usize::from(u16_at(b, 4)?),
            inputs: usize::from(u16_at(b, 6)?),
            constants: usize::from(u16_at(b, 8)?),
            ops: u32_at(b, 12)? as usize,
        };
        if h.registers > MAX_REGISTERS {
            return Err(Error::TooManyRegisters);
        }
        let len = h.ops.checked_mul(OP).and_then(|o| o.checked_add(HEADER + INPUT * h.inputs + CONSTANT * h.constants));
        if len != Some(b.len()) {
            return Err(Error::Malformed);
        }
        Ok(h)
    }
}

fn input_at(b: &[u8], h: &Header, i: usize) -> Result<Input, Error> {
    if i >= h.inputs {
        return Err(Error::Malformed);
    }
    let at = HEADER + INPUT * i;
    let (kind, tree, index, zero, value) = (u8_at(b, at)?, u8_at(b, at + 1)?, u8_at(b, at + 2)?, u8_at(b, at + 3)?, u32_at(b, at + 4)?);
    let plain = tree == 0 && index == 0 && zero == 0;
    Ok(match kind {
        0 if zero == 0 => Input::Mask { tree, column: value, index },
        1 if plain => Input::Preprocessed(value),
        2 if plain && value == 0 => Input::Seq,
        3 if plain && value == 0 => Input::ColumnSize,
        4 if plain => Input::AlphaPower(value),
        5 if plain && value == 0 => Input::Z,
        6 if plain && value == 0 => Input::ClaimedSum,
        7 if plain && value == 0 => Input::Offset,
        _ => return Err(Error::Malformed),
    })
}

fn constant_at(b: &[u8], h: &Header, i: usize) -> Result<QM31, Error> {
    if i >= h.constants {
        return Err(Error::Malformed);
    }
    let at = HEADER + INPUT * h.inputs + CONSTANT * i;
    let limbs = [u32_at(b, at)?, u32_at(b, at + 4)?, u32_at(b, at + 8)?, u32_at(b, at + 12)?];
    QM31::from_u32s(limbs).ok_or(Error::Malformed)
}

fn run(
    b: &[u8],
    input: &mut dyn FnMut(Input) -> Option<QM31>,
    random_coeff: QM31,
    denom_inverse: QM31,
    mut acc: QM31,
) -> Result<QM31, Error> {
    let h = Header::read(b)?;
    let mut r = vec![QM31::ZERO; h.registers];
    let ops_at = HEADER + INPUT * h.inputs + CONSTANT * h.constants;
    for k in 0..h.ops {
        let at = ops_at + OP * k;
        let f = |j: usize| u16_at(b, at + 2 + 2 * j).map(usize::from);
        let (opcode, zero, d, x) = (u8_at(b, at)?, u8_at(b, at + 1)?, f(0)?, [f(1)?, f(2)?, f(3)?, f(4)?]);
        // How many of the four operands the opcode reads; the rest must be zero.
        let used = match opcode {
            0..=1 | 5..=6 | 8 => 1,
            2..=4 => 2,
            7 => 4,
            _ => return Err(Error::Malformed),
        };
        if zero != 0 || x[used..].iter().any(|&v| v != 0) || (opcode != 8 && d >= h.registers) {
            return Err(Error::Malformed);
        }
        let reg = |j: usize| r.get(x[j]).copied().ok_or(Error::Malformed);
        let value = match opcode {
            0 => {
                let source = input_at(b, &h, x[0])?;
                input(source).ok_or(Error::MissingInput(source))?
            }
            1 => constant_at(b, &h, x[0])?,
            2 => reg(0)? + reg(1)?,
            3 => reg(0)? - reg(1)?,
            4 => reg(0)? * reg(1)?,
            5 => -reg(0)?,
            6 => reg(0)?.inverse().ok_or(Error::ZeroInverse)?,
            7 => QM31::from_partial_evals([reg(0)?, reg(1)?, reg(2)?, reg(3)?]),
            _ => {
                // 8, Accumulate: the destination field is unused and must be zero.
                if d != 0 {
                    return Err(Error::Malformed);
                }
                acc = acc * random_coeff + denom_inverse * reg(0)?;
                continue;
            }
        };
        *r.get_mut(d).ok_or(Error::Malformed)? = value;
    }
    Ok(acc)
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::*;

    fn program(registers: u16, inputs: &[[u8; 8]], constants: &[[u32; 4]], ops: &[(u8, [u16; 5])]) -> Vec<u8> {
        let mut b = Vec::from(&MAGIC[..]);
        for v in [registers, inputs.len() as u16, constants.len() as u16, 0] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.extend_from_slice(&(ops.len() as u32).to_le_bytes());
        inputs.iter().for_each(|i| b.extend_from_slice(i));
        constants.iter().flatten().for_each(|l| b.extend_from_slice(&l.to_le_bytes()));
        for (opcode, f) in ops {
            b.extend_from_slice(&[*opcode, 0]);
            f.iter().for_each(|v| b.extend_from_slice(&v.to_le_bytes()));
        }
        b
    }

    fn go(b: &[u8]) -> Result<QM31, Error> {
        run(b, &mut |_| Some(QM31::ONE), QM31::ONE, QM31::ONE, QM31::ZERO)
    }

    #[test]
    fn runs_a_small_program() {
        // r0 = input (1), r1 = 5, r0 = r0 + r1, accumulate r0: 0 * 1 + 1 * 6.
        let b = program(2, &[[3, 0, 0, 0, 0, 0, 0, 0]], &[[5, 0, 0, 0]], &[(0, [0, 0, 0, 0, 0]), (1, [1, 0, 0, 0, 0]), (2, [0, 0, 1, 0, 0]), (8, [0, 0, 0, 0, 0])]);
        assert_eq!(go(&b), Ok(QM31::from_m31(6).unwrap()));
    }

    #[test]
    fn malformed_programs_are_errors() {
        let good = program(2, &[[3, 0, 0, 0, 0, 0, 0, 0]], &[[5, 0, 0, 0]], &[(0, [0, 0, 0, 0, 0]), (8, [0, 0, 0, 0, 0])]);
        assert!(go(&good).is_ok());
        // Every truncation, and one byte too many.
        for n in 0..good.len() {
            assert_eq!(go(&good[..n]).err().map(|_| ()), Some(()), "truncated to {n}");
        }
        let mut long = good.clone();
        long.push(0);
        assert_eq!(go(&long), Err(Error::Malformed));
        assert_eq!(go(&program(1025, &[], &[], &[])), Err(Error::TooManyRegisters));
        // Register, input and constant indexes out of range; unknown opcode and input kind;
        // a nonzero unused field; a constant limb not below P.
        let bad: [Vec<u8>; 7] = [
            program(1, &[], &[], &[(2, [0, 0, 1, 0, 0])]),
            program(1, &[], &[], &[(0, [0, 0, 0, 0, 0])]),
            program(1, &[], &[], &[(1, [0, 0, 0, 0, 0])]),
            program(1, &[], &[], &[(9, [0, 0, 0, 0, 0])]),
            program(1, &[[8, 0, 0, 0, 0, 0, 0, 0]], &[], &[(0, [0, 0, 0, 0, 0])]),
            program(1, &[], &[], &[(5, [0, 0, 0, 1, 0])]),
            program(1, &[], &[[P, 0, 0, 0]], &[(1, [0, 0, 0, 0, 0])]),
        ];
        for (i, b) in bad.iter().enumerate() {
            assert_eq!(go(b), Err(Error::Malformed), "case {i}");
        }
        // Inverting zero.
        assert_eq!(go(&program(1, &[], &[], &[(6, [0, 0, 0, 0, 0])])), Err(Error::ZeroInverse));
    }

    #[test]
    fn pinned_hashes_match_the_programs() {
        use sha3::{Digest, Keccak256};
        for &c in Component::ALL {
            let hash: [u8; 32] = Keccak256::digest(c.program()).into();
            assert_eq!(hash, c.program_hash(), "{}", c.name());
            assert!(registers(c).unwrap() <= MAX_REGISTERS);
        }
    }
}

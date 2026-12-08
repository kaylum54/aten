//! Route A (brief 1.1b step 2): one component's constraints at the OODS point as a straight-line
//! program over secure field values, and the interpreter that runs it. The same file is compiled
//! into the SBF program and into the host generator (`gen/`, by `#[path]`), so the host test runs
//! this code. Values live in a register file on the heap; nothing here holds more than one op's
//! operands on the stack.
//!
//! At the OODS point every mask value is a secure field element, so `PointEvaluator` does all its
//! arithmetic in the secure field; so does this. A program ends with one `Accumulate` per
//! constraint, in the component's order, which is `PointEvaluator::add_constraint` followed by
//! `PointEvaluationAccumulator::accumulate`.

use alloc::vec;
use alloc::vec::Vec;

use num_traits::Zero;
use serde::{Deserialize, Serialize};
use stwo::core::fields::FieldExpOps;
use stwo::core::fields::qm31::SecureField;

/// Where an input value comes from; the caller resolves it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Source {
    /// `sampled_values[tree][column][index]`: a mask value at the OODS point.
    Sampled { tree: u8, column: u32, index: u8 },
    /// The lookup elements' `alpha` to the power `n` (`LookupElements::alpha_powers[n]`).
    AlphaPower(u16),
    /// The lookup elements' `z`.
    Z,
    /// The component's claimed lookup sum.
    ClaimedSum,
}

/// One instruction; the first field is the destination register.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Op {
    Input(u16, u16),
    Const(u16, u16),
    Add(u16, u16, u16),
    Sub(u16, u16, u16),
    Mul(u16, u16, u16),
    Neg(u16, u16),
    Inv(u16, u16),
    /// `SecureField::from_partial_evals`, `PointEvaluator::combine_ef`.
    Combine(u16, [u16; 4]),
    /// `acc = acc * random_coeff + denom_inverse * value`.
    Accumulate(u16),
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Program {
    pub registers: u16,
    pub inputs: Vec<Source>,
    pub constants: Vec<SecureField>,
    pub ops: Vec<Op>,
}

/// Runs `program`, continuing the accumulation `acc` (zero for a single component; the previous
/// component's result to chain the whole composition, as `Components` does).
pub fn run(
    program: &Program,
    input: impl Fn(Source) -> SecureField,
    random_coeff: SecureField,
    denom_inverse: SecureField,
    mut acc: SecureField,
) -> SecureField {
    let mut r = vec![SecureField::zero(); usize::from(program.registers)];
    for op in &program.ops {
        match *op {
            Op::Input(d, i) => r[usize::from(d)] = input(program.inputs[usize::from(i)]),
            Op::Const(d, i) => r[usize::from(d)] = program.constants[usize::from(i)],
            Op::Add(d, a, b) => r[usize::from(d)] = r[usize::from(a)] + r[usize::from(b)],
            Op::Sub(d, a, b) => r[usize::from(d)] = r[usize::from(a)] - r[usize::from(b)],
            Op::Mul(d, a, b) => r[usize::from(d)] = r[usize::from(a)] * r[usize::from(b)],
            Op::Neg(d, a) => r[usize::from(d)] = -r[usize::from(a)],
            Op::Inv(d, a) => r[usize::from(d)] = r[usize::from(a)].inverse(),
            Op::Combine(d, v) => r[usize::from(d)] = SecureField::from_partial_evals(v.map(|a| r[usize::from(a)])),
            Op::Accumulate(a) => acc = acc * random_coeff + denom_inverse * r[usize::from(a)],
        }
    }
    acc
}

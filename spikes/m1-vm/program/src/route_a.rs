//! Route A in the VM (brief 1.1b step 2): the constraint value computed by the interpreter
//! (`interp.rs`) from the generator's programs, one component at a time, each read from the
//! programs account when its turn comes and dropped after it. The host constraint value is still
//! checked first (a measuring tool); this value must then equal the proof's composition value too,
//! or the proof is rejected. Also measures one multiplication and one addition, interpreted and
//! compiled.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::hint::black_box;
use core::iter::{repeat_n, zip};

use cairo_air::claims::CairoInteractionClaim;
use cairo_air::relations::CommonLookupElements;
use num_traits::{One, Zero};
use stwo::core::fields::m31::M31;
use stwo::core::fields::qm31::SecureField;
use stwo_constraint_framework::Relation;

use crate::in_place::next;
use crate::interp::{Op, Program, Source, run};
use crate::phase;

/// What the programs read besides the mask: each component's claimed sum, in
/// `CairoComponents::components()` order, and the lookup elements' `z` and `alpha`.
pub struct Inputs {
    claimed_sums: Vec<SecureField>,
    z: SecureField,
    alpha: SecureField,
}

/// Taken while the claims are live. `z` and `alpha` through `Relation::combine`, the elements'
/// only public reader: `combine([]) = -z`, `combine([0, 1]) = alpha - z`.
#[inline(never)]
pub fn inputs(ic: &CairoInteractionClaim, elements: &CommonLookupElements) -> Box<Inputs> {
    let mut claimed_sums = vec![];
    macro_rules! each {
        ($($f:ident),* $(,)?) => {$(
            if let Some(c) = &ic.$f {
                claimed_sums.push(c.claimed_sum);
            }
        )*};
    }
    // The generator's order (gen/src/main.rs), which it checks against `CairoComponents::components()`.
    each!(
        add_opcode, add_opcode_small, add_ap_opcode, assert_eq_opcode, assert_eq_opcode_imm,
        assert_eq_opcode_double_deref, blake_compress_opcode, call_opcode_abs, call_opcode_rel_imm,
        jnz_opcode_non_taken, jnz_opcode_taken, jump_opcode_abs, jump_opcode_double_deref, jump_opcode_rel,
        jump_opcode_rel_imm, mul_opcode, mul_opcode_small, qm_31_add_mul_opcode, ret_opcode, verify_instruction,
        blake_round, blake_g, blake_round_sigma, triple_xor_32, verify_bitwise_xor_12, add_mod_builtin,
        bitwise_builtin, mul_mod_builtin, pedersen_builtin, pedersen_builtin_narrow_windows, poseidon_builtin,
        range_check96_builtin, range_check_builtin, ec_op_builtin, partial_ec_mul_generic,
        pedersen_aggregator_window_bits_18, partial_ec_mul_window_bits_18, pedersen_points_table_window_bits_18,
        pedersen_aggregator_window_bits_9, partial_ec_mul_window_bits_9, pedersen_points_table_window_bits_9,
        poseidon_aggregator, poseidon_3_partial_rounds_chain, poseidon_full_round_chain, cube_252,
        poseidon_round_keys, range_check_252_width_27, memory_address_to_id,
    );
    if let Some(c) = &ic.memory_id_to_big {
        claimed_sums.extend_from_slice(&c.big_claimed_sums);
    }
    each!(
        memory_id_to_small, range_check_6, range_check_8, range_check_11, range_check_12, range_check_18,
        range_check_20, range_check_4_3, range_check_4_4, range_check_9_9, range_check_7_2_5, range_check_3_6_6_3,
        range_check_4_4_4_4, range_check_3_3_3_3_3, verify_bitwise_xor_4, verify_bitwise_xor_7, verify_bitwise_xor_8,
        verify_bitwise_xor_9,
    );
    let combine = |v: &[M31]| <CommonLookupElements as Relation<M31, SecureField>>::combine(elements, v);
    let z = -combine(&[]);
    let alpha = combine(&[M31::zero(), M31::one()]) + z;
    Box::new(Inputs { claimed_sums, z, alpha })
}

/// The composition value at the OODS point: each component's program from `bytes` (bincode
/// `Vec<(String, Program)>`, the generator's output) run in turn, the accumulation chained as
/// `Components::eval_composition_polynomial_at_point` does. A phase per component's decode and run.
#[inline(never)]
pub fn evaluate(
    bytes: &[u8],
    inputs: &Inputs,
    sampled: &[Vec<Vec<SecureField>>],
    random_coeff: SecureField,
    denom_inverse: SecureField,
) -> Result<SecureField, &'static str> {
    const BAD: &str = "route A programs";
    let r = &mut &bytes[..];
    let n = usize::try_from(*next::<u64>(r).map_err(|_| BAD)?).map_err(|_| BAD)?;
    if n != inputs.claimed_sums.len() {
        return Err("route A: one program per component");
    }
    let mut powers = vec![SecureField::one()];
    let mut acc = SecureField::zero();
    for (i, &claimed_sum) in inputs.claimed_sums.iter().enumerate() {
        let entry = next::<(String, Program)>(r).map_err(|_| BAD)?;
        let (name, program) = &*entry;
        phase(&format!("ra_decode_{i:02}_{name}"));
        // Every input must exist, so the interpreter's reads cannot go out of range.
        for &source in &program.inputs {
            match source {
                Source::Sampled { tree, column, index } => {
                    sampled.get(usize::from(tree)).and_then(|t| t.get(column as usize)).and_then(|c| c.get(usize::from(index))).ok_or(BAD)?;
                }
                Source::AlphaPower(k) => {
                    while powers.len() <= usize::from(k) {
                        let next = *powers.last().unwrap() * inputs.alpha;
                        powers.push(next);
                    }
                }
                Source::Z | Source::ClaimedSum => {}
            }
        }
        let input = |s: Source| match s {
            Source::Sampled { tree, column, index } => sampled[usize::from(tree)][column as usize][usize::from(index)],
            Source::AlphaPower(k) => powers[usize::from(k)],
            Source::Z => inputs.z,
            Source::ClaimedSum => claimed_sum,
        };
        acc = run(program, input, random_coeff, denom_inverse, acc);
        let label = format!("ra_run_{i:02}_{name}");
        drop(entry);
        phase(&label);
    }
    Ok(acc)
}

/// One multiplication and one addition, compiled and interpreted, at two counts so the difference
/// cancels the phase's own cost: per op = (units at 3,000 - units at 1,000) / 2,000.
#[inline(never)]
pub fn bench() {
    let a = black_box(SecureField::from_u32_unchecked(1, 2, 3, 4));
    let b = SecureField::from_u32_unchecked(5, 6, 7, 8);
    let program = |op: Op, n: usize| Program {
        registers: 2,
        inputs: vec![],
        constants: vec![a, b],
        ops: [Op::Const(0, 0), Op::Const(1, 1)].into_iter().chain(repeat_n(op, n)).chain([Op::Accumulate(0)]).collect(),
    };
    for n in [1_000, 3_000] {
        let (mul, add) = (program(Op::Mul(0, 0, 1), n), program(Op::Add(0, 0, 1), n));
        phase(&format!("bench_setup_{n}"));
        let mut x = a;
        for _ in 0..n {
            x *= black_box(b);
        }
        black_box(x);
        phase(&format!("bench_mul_compiled_{n}"));
        let mut x = a;
        for _ in 0..n {
            x += black_box(b);
        }
        black_box(x);
        phase(&format!("bench_add_compiled_{n}"));
        // The closing `Accumulate` (random coefficient 0, denominator 1) returns register 0.
        for (label, p) in zip(["mul", "add"], [&mul, &add]) {
            black_box(run(p, |_| SecureField::zero(), SecureField::zero(), SecureField::one(), SecureField::zero()));
            phase(&format!("bench_{label}_interpreted_{n}"));
        }
    }
}

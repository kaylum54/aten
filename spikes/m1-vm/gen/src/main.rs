//! Route A generator and host test (brief 1.1b step 2). For each component a proof uses, runs the
//! component's own `evaluate` under upstream's `ExprEvaluator` (stwo-constraint-framework, the
//! pinned commit), lowers the expressions it records to a straight-line `Program`
//! (`program/src/interp.rs`, the interpreter the SBF program runs), and checks that the interpreter
//! gives exactly upstream's `PointEvaluator` result: per component, on the proof's real OODS point,
//! mask and coefficients, and on 100 random ones (point, mask, random coefficient and lookup
//! elements). The chained result on the real point must also equal `Components`' composition
//! value and the value the proof's composition columns give. Any mismatch exits 1.
//!
//! Why this source: `ExprEvaluator` runs the same generated `evaluate` functions the verifier runs
//! (lookup batching included), so the program is derived from the code whose result it must equal.
//! The compiled AIR JSONs under `outputs/compiled_casm_air` are the input to those functions'
//! generator; lowering from them would add a second path to the same constraints.
//!
//! Usage: m1-route-a <out dir> <label>=<proof.bincode>...
//! Writes <out dir>/<label>.route_a.bincode: `Vec<(String, Program)>` in the components' order.

extern crate alloc;

#[path = "../../program/src/interp.rs"]
mod interp;

use std::collections::HashMap;
use std::iter::zip;

use cairo_air::CairoProofForRustVerifier;
use cairo_air::cairo_components::CairoComponents;
use cairo_air::claims::CairoInteractionClaim;
use cairo_air::relations::CommonLookupElements;
use interp::{Op, Program, Source, run};
use num_traits::{One, Zero};
use stwo::core::air::accumulation::PointEvaluationAccumulator;
use stwo::core::air::{Component, Components};
use stwo::core::channel::{Channel, MerkleChannel};
use stwo::core::circle::CirclePoint;
use stwo::core::constraints::coset_vanishing;
use stwo::core::fields::FieldExpOps;
use stwo::core::fields::m31::M31;
use stwo::core::fields::qm31::{SECURE_EXTENSION_DEGREE, SecureField};
use stwo::core::pcs::{CommitmentSchemeVerifier, TreeSubspan, TreeVec};
use stwo::core::poly::circle::CanonicCoset;
use stwo::core::vcs_lifted::keccak256_merkle::{Keccak256MerkleChannel, Keccak256MerkleHasher};
use stwo::core::verifier::{COMPOSITION_LOG_SPLIT, PREPROCESSED_TRACE_IDX};
use stwo_constraint_framework::expr::{BaseExpr, ColumnExpr, ExprEvaluator, ExtExpr};
use stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId;
use stwo_constraint_framework::{FrameworkComponent, FrameworkEval, Relation};

type MC = Keccak256MerkleChannel;
type Proof = CairoProofForRustVerifier<Keccak256MerkleHasher>;
type Mask = TreeVec<Vec<Vec<SecureField>>>;

const RANDOM_RUNS: u64 = 100;

/// What the generator needs from a component, whatever its `FrameworkEval`.
trait Lower {
    fn exprs(&self) -> ExprEvaluator;
    fn component(&self) -> &dyn Component;
    fn eval_log_size(&self) -> u32;
    fn locations(&self) -> &[TreeSubspan];
}

impl<E: FrameworkEval> Lower for FrameworkComponent<E> {
    fn exprs(&self) -> ExprEvaluator {
        FrameworkEval::evaluate(&**self, ExprEvaluator::new())
    }
    fn component(&self) -> &dyn Component {
        self
    }
    fn eval_log_size(&self) -> u32 {
        FrameworkEval::log_size(&**self)
    }
    fn locations(&self) -> &[TreeSubspan] {
        self.trace_locations()
    }
}

/// Each component with its claimed sum, in `CairoComponents::components`' order (checked against it
/// by address in `listed`).
fn components<'a>(c: &'a CairoComponents, ic: &CairoInteractionClaim) -> Vec<(&'static str, &'a dyn Lower, SecureField)> {
    let mut v: Vec<(&'static str, &'a dyn Lower, SecureField)> = vec![];
    macro_rules! each {
        ($($f:ident),* $(,)?) => {$(
            if let Some(x) = &c.$f {
                v.push((stringify!($f), x as &dyn Lower, ic.$f.as_ref().expect(stringify!($f)).claimed_sum));
            }
        )*};
    }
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
    let big = &ic.memory_id_to_big.as_ref().expect("memory_id_to_big").big_claimed_sums;
    assert_eq!(big.len(), c.memory_id_to_big.len(), "memory_id_to_big claimed sums");
    for (x, sum) in zip(&c.memory_id_to_big, big) {
        v.push(("memory_id_to_big", x as &dyn Lower, *sum));
    }
    each!(
        memory_id_to_small, range_check_6, range_check_8, range_check_11, range_check_12, range_check_18,
        range_check_20, range_check_4_3, range_check_4_4, range_check_9_9, range_check_7_2_5, range_check_3_6_6_3,
        range_check_4_4_4_4, range_check_3_3_3_3_3, verify_bitwise_xor_4, verify_bitwise_xor_7, verify_bitwise_xor_8,
        verify_bitwise_xor_9,
    );
    v
}

/// The list above, checked to be `CairoComponents::components()` element for element.
fn listed<'a>(c: &'a CairoComponents, ic: &CairoInteractionClaim) -> Vec<(&'static str, &'a dyn Lower, SecureField)> {
    let list = components(c, ic);
    let upstream = c.components();
    assert_eq!(list.len(), upstream.len(), "component count");
    for ((name, x, _), u) in zip(&list, &upstream) {
        assert!(std::ptr::addr_eq(x.component(), *u), "order at {name}");
    }
    list
}

/// Builds one component's program: SSA nodes with common subexpressions shared, then registers.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Node {
    Input(Source),
    Const(SecureField),
    Add(usize, usize),
    Sub(usize, usize),
    Mul(usize, usize),
    Neg(usize),
    Inv(usize),
    Combine([usize; 4]),
}

struct Lowering<'a> {
    ev: &'a ExprEvaluator,
    columns: HashMap<ColumnExpr, Source>,
    preprocessed: &'a HashMap<String, usize>,
    log_size: u32,
    nodes: Vec<Node>,
    memo: HashMap<Node, usize>,
    named: HashMap<String, usize>,
    /// `Ok(node)` defines a node, `Err(node)` accumulates it as the next constraint.
    events: Vec<Result<usize, usize>>,
}

impl Lowering<'_> {
    fn node(&mut self, node: Node) -> usize {
        if let Some(&id) = self.memo.get(&node) {
            return id;
        }
        let id = self.nodes.len();
        self.nodes.push(node);
        self.memo.insert(node, id);
        self.events.push(Ok(id));
        id
    }

    fn is_zero(&self, id: usize) -> bool {
        self.nodes[id] == Node::Const(SecureField::zero())
    }

    fn param(&mut self, name: &str) -> usize {
        if let Some(&id) = self.named.get(name) {
            return id;
        }
        let id = if let Some(e) = self.ev.intermediates.get(name) {
            self.base(e)
        } else if let Some(e) = self.ev.ext_intermediates.get(name) {
            self.ext(e)
        } else if name == "claimed_sum" {
            self.node(Node::Input(Source::ClaimedSum))
        } else if name == "column_size" {
            self.node(Node::Const(M31::from_u32_unchecked(1 << self.log_size).into()))
        } else if name == "CommonLookupElements_z" {
            self.node(Node::Input(Source::Z))
        } else if let Some(n) = name.strip_prefix("CommonLookupElements_alpha") {
            self.node(Node::Input(Source::AlphaPower(n.parse().expect("alpha index"))))
        } else if let Some(&column) = self.preprocessed.get(name) {
            let column = u32::try_from(column).unwrap();
            self.node(Node::Input(Source::Sampled { tree: PREPROCESSED_TRACE_IDX as u8, column, index: 0 }))
        } else {
            panic!("unknown parameter {name}");
        };
        self.named.insert(name.to_string(), id);
        id
    }

    fn base(&mut self, e: &BaseExpr) -> usize {
        match e {
            BaseExpr::Col(c) => {
                let source = *self.columns.get(c).unwrap_or_else(|| panic!("column {c:?} not in the mask"));
                self.node(Node::Input(source))
            }
            BaseExpr::Const(v) => self.node(Node::Const((*v).into())),
            BaseExpr::Param(name) => self.param(name),
            BaseExpr::Add(a, b) => {
                let (a, b) = (self.base(a), self.base(b));
                self.node(Node::Add(a, b))
            }
            BaseExpr::Sub(a, b) => {
                let (a, b) = (self.base(a), self.base(b));
                self.node(Node::Sub(a, b))
            }
            BaseExpr::Mul(a, b) => {
                let (a, b) = (self.base(a), self.base(b));
                self.node(Node::Mul(a, b))
            }
            BaseExpr::Neg(a) => {
                let a = self.base(a);
                self.node(Node::Neg(a))
            }
            BaseExpr::Inv(a) => {
                let a = self.base(a);
                self.node(Node::Inv(a))
            }
        }
    }

    fn ext(&mut self, e: &ExtExpr) -> usize {
        match e {
            ExtExpr::SecureCol(parts) => {
                let ids = [0, 1, 2, 3].map(|i| self.base(&parts[i]));
                // from_partial_evals([a, 0, 0, 0]) is a.
                if ids[1..].iter().all(|&id| self.is_zero(id)) { ids[0] } else { self.node(Node::Combine(ids)) }
            }
            ExtExpr::Const(v) => self.node(Node::Const(*v)),
            ExtExpr::Param(name) => self.param(name),
            ExtExpr::Add(a, b) => {
                let (a, b) = (self.ext(a), self.ext(b));
                self.node(Node::Add(a, b))
            }
            ExtExpr::Sub(a, b) => {
                let (a, b) = (self.ext(a), self.ext(b));
                self.node(Node::Sub(a, b))
            }
            ExtExpr::Mul(a, b) => {
                let (a, b) = (self.ext(a), self.ext(b));
                self.node(Node::Mul(a, b))
            }
            ExtExpr::Neg(a) => {
                let a = self.ext(a);
                self.node(Node::Neg(a))
            }
        }
    }

    /// Registers by last use: a value's register is free after the op that reads it last.
    fn program(self) -> Program {
        let operands = |node: &Node| -> Vec<usize> {
            match *node {
                Node::Input(_) | Node::Const(_) => vec![],
                Node::Add(a, b) | Node::Sub(a, b) | Node::Mul(a, b) => vec![a, b],
                Node::Neg(a) | Node::Inv(a) => vec![a],
                Node::Combine(v) => v.to_vec(),
            }
        };
        let mut last = vec![0; self.nodes.len()];
        for (at, event) in self.events.iter().enumerate() {
            match *event {
                Ok(id) => {
                    last[id] = at;
                    operands(&self.nodes[id]).into_iter().for_each(|a| last[a] = at);
                }
                Err(id) => last[id] = at,
            }
        }
        let mut program = Program::default();
        let mut inputs = HashMap::new();
        let mut constants = HashMap::new();
        let mut reg = vec![u16::MAX; self.nodes.len()];
        let mut free: Vec<u16> = vec![];
        for (at, event) in self.events.iter().enumerate() {
            match *event {
                Ok(id) => {
                    let node = self.nodes[id];
                    let args = operands(&node);
                    let op_args: Vec<u16> = args.iter().map(|&a| reg[a]).collect();
                    let mut seen = vec![];
                    for &a in &args {
                        if !seen.contains(&a) {
                            seen.push(a);
                            if last[a] == at {
                                free.push(reg[a]);
                            }
                        }
                    }
                    let d = free.pop().unwrap_or_else(|| {
                        program.registers += 1;
                        program.registers - 1
                    });
                    reg[id] = d;
                    program.ops.push(match node {
                        Node::Input(s) => {
                            let n = inputs.len();
                            let i = *inputs.entry(s).or_insert(n);
                            if i == n {
                                program.inputs.push(s);
                            }
                            Op::Input(d, u16::try_from(i).unwrap())
                        }
                        Node::Const(v) => {
                            let n = constants.len();
                            let i = *constants.entry(v).or_insert(n);
                            if i == n {
                                program.constants.push(v);
                            }
                            Op::Const(d, u16::try_from(i).unwrap())
                        }
                        Node::Add(..) => Op::Add(d, op_args[0], op_args[1]),
                        Node::Sub(..) => Op::Sub(d, op_args[0], op_args[1]),
                        Node::Mul(..) => Op::Mul(d, op_args[0], op_args[1]),
                        Node::Neg(_) => Op::Neg(d, op_args[0]),
                        Node::Inv(_) => Op::Inv(d, op_args[0]),
                        Node::Combine(_) => Op::Combine(d, op_args.try_into().unwrap()),
                    });
                    // A value nothing reads (none expected) frees its register at once.
                    if last[id] == at {
                        free.push(d);
                    }
                }
                Err(id) => {
                    program.ops.push(Op::Accumulate(reg[id]));
                    if last[id] == at {
                        free.push(reg[id]);
                    }
                }
            }
        }
        program
    }
}

/// Lowers one component. `points` is the component's mask from `Component::mask_points`.
fn lower(x: &dyn Lower, points: &TreeVec<Vec<Vec<CirclePoint<SecureField>>>>, offset: &dyn Fn(&CirclePoint<SecureField>) -> isize, preprocessed: &HashMap<String, usize>) -> Program {
    let ev = x.exprs();
    // ExprEvaluator numbers mask columns in call order across interactions; the components read
    // all base trace columns before their lookup columns, so interaction 2's numbers follow
    // interaction 1's. A wrong guess leaves a column out of the map (a panic below) or fails the test.
    let n1 = points[1].len();
    let mut columns = HashMap::new();
    for tree in [1, 2] {
        let span = &x.locations()[tree];
        assert_eq!(span.tree_index, tree);
        for (c, column_points) in points[tree].iter().enumerate() {
            let idx = if tree == 1 { c } else { n1 + c };
            for (k, p) in column_points.iter().enumerate() {
                let source = Source::Sampled {
                    tree: tree as u8,
                    column: u32::try_from(span.col_start + c).unwrap(),
                    index: u8::try_from(k).unwrap(),
                };
                columns.insert(ColumnExpr::from((tree, idx, offset(p))), source);
            }
        }
    }
    let mut l = Lowering {
        ev: &ev,
        columns,
        preprocessed,
        log_size: x.eval_log_size(),
        nodes: vec![],
        memo: HashMap::new(),
        named: HashMap::new(),
        events: vec![],
    };
    for c in &ev.constraints {
        let id = l.ext(c);
        l.events.push(Err(id));
    }
    l.program()
}

/// `z` and `alpha` through `Relation::combine`, the elements' only public reader:
/// `combine([]) = -z` and `combine([0, 1]) = alpha - z`.
fn alpha_powers_and_z(elements: &CommonLookupElements, n: usize) -> (Vec<SecureField>, SecureField) {
    let combine = |v: &[M31]| <CommonLookupElements as Relation<M31, SecureField>>::combine(elements, v);
    let z = -combine(&[]);
    let alpha = combine(&[M31::zero(), M31::one()]) + z;
    let mut powers = Vec::with_capacity(n);
    let mut cur = SecureField::one();
    for _ in 0..n {
        powers.push(cur);
        cur *= alpha;
    }
    (powers, z)
}

struct Replay {
    proof: Proof,
    elements: CommonLookupElements,
    oods_point: CirclePoint<SecureField>,
    random_coeff: SecureField,
    max_log_degree_bound: u32,
    ids: Vec<PreProcessedColumnId>,
}

/// `verify_cairo_ex`'s channel up to the OODS point, as the harness's `layout` (proof-of-work
/// nonces mixed, not checked).
fn replay(bytes: &[u8]) -> Replay {
    let proof: Proof = bincode::deserialize(bytes).expect("decode");
    let channel = &mut <MC as MerkleChannel>::C::default();
    channel.mix_felts(&[proof.channel_salt.into()]);
    let pcs_config = proof.stark_proof.config;
    pcs_config.fri_params.mix_into(channel);
    let cs = &mut CommitmentSchemeVerifier::<MC>::new(pcs_config);
    let preprocessed_trace = proof.preprocessed_trace_variant.to_preprocessed_trace();
    let mut log_sizes = proof.claim.log_sizes();
    log_sizes.insert(PREPROCESSED_TRACE_IDX, preprocessed_trace.log_sizes());
    cs.commit(proof.stark_proof.commitments[0], &log_sizes[0], channel);
    proof.claim.mix_into::<MC>(channel);
    cs.commit(proof.stark_proof.commitments[1], &log_sizes[1], channel);
    channel.mix_u64(proof.interaction_pow);
    let elements = CommonLookupElements::draw(channel);
    proof.interaction_claim.mix_into(channel);
    cs.commit(proof.stark_proof.commitments[2], &log_sizes[2], channel);
    let ids = preprocessed_trace.ids();
    let generator = CairoComponents::new(&proof.claim, &elements, &proof.interaction_claim, &ids);
    let components = Components {
        components: generator.components(),
        n_preprocessed_columns: cs.trees[PREPROCESSED_TRACE_IDX].column_log_sizes.len(),
    };
    let bound = components.composition_log_degree_bound();
    let blowup = cs.config.fri_params.log_blowup_factor;
    let max_log_degree_bound = cs.config.trace_lifting_log_size.max(bound - COMPOSITION_LOG_SPLIT + blowup) - blowup;
    let random_coeff = channel.draw_secure_felt();
    cs.commit(*proof.stark_proof.commitments.last().unwrap(), &[max_log_degree_bound; 2 * SECURE_EXTENSION_DEGREE], channel);
    channel.mix_u64(proof.stark_proof.oods_proof_of_work);
    let oods_point = CirclePoint::<SecureField>::get_random_point(channel);
    drop(components);
    drop(generator);
    Replay { proof, elements, oods_point, random_coeff, max_log_degree_bound, ids }
}

/// Upstream's value for one component, alone: a fresh accumulator, as `Components` would chain.
fn upstream(x: &dyn Lower, point: CirclePoint<SecureField>, mask: &Mask, random_coeff: SecureField, bound: u32) -> SecureField {
    let mut acc = PointEvaluationAccumulator::new(random_coeff);
    x.component().evaluate_constraint_quotients_at_point(point, mask, &mut acc, bound);
    acc.finalize()
}

fn interpreted(
    program: &Program,
    claimed_sum: SecureField,
    elements: &CommonLookupElements,
    mask: &Mask,
    random_coeff: SecureField,
    denom_inverse: SecureField,
    acc: SecureField,
) -> SecureField {
    let n = program.inputs.iter().filter_map(|s| if let Source::AlphaPower(n) = s { Some(usize::from(*n) + 1) } else { None }).max().unwrap_or(0);
    let (powers, z) = alpha_powers_and_z(elements, n);
    let input = |s: Source| match s {
        Source::Sampled { tree, column, index } => mask[usize::from(tree)][column as usize][usize::from(index)],
        Source::AlphaPower(n) => powers[usize::from(n)],
        Source::Z => z,
        Source::ClaimedSum => claimed_sum,
    };
    run(program, input, random_coeff, denom_inverse, acc)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let out_dir = std::path::Path::new(&args[1]);
    let figure = |name: String, value: &dyn std::fmt::Display| println!("FIGURE {name} {value}");
    let mut failed = false;
    let mut by_proof: Vec<HashMap<String, Vec<Program>>> = vec![];
    for spec in &args[2..] {
        let (label, path) = spec.split_once('=').expect("label=path");
        let bytes = std::fs::read(path).expect("read proof");
        let r = replay(&bytes);
        let p = &r.proof;
        let bound = r.max_log_degree_bound;
        let step = CanonicCoset::new(bound).step();
        let point = r.oods_point;
        // shortcut: offsets searched in -16..=16 (the AIR's are -1..=1), as the harness's layout.
        let offset = |q: &CirclePoint<SecureField>| (-16isize..=16).find(|&k| point + step.mul_signed(k).into_ef() == *q).expect("mask offset");

        let ids = &r.ids;
        let preprocessed: HashMap<String, usize> = ids.iter().enumerate().map(|(i, id)| (id.id.clone(), i)).collect();
        let generator = CairoComponents::new(&p.claim, &r.elements, &p.interaction_claim, ids);
        let list = listed(&generator, &p.interaction_claim);
        let programs: Vec<(String, Program)> = list
            .iter()
            .map(|(name, x, _)| (name.to_string(), lower(*x, &x.component().mask_points(point, bound), &offset, &preprocessed)))
            .collect();

        // The real point.
        let mask = &p.stark_proof.sampled_values;
        let denom_inverse = coset_vanishing(CanonicCoset::new(bound).coset, point).inverse();
        let mut chained = SecureField::zero();
        let mut mismatches = 0;
        for ((name, x, sum), (_, program)) in zip(&list, &programs) {
            let theirs = upstream(*x, point, mask, r.random_coeff, bound);
            let ours = interpreted(program, *sum, &r.elements, mask, r.random_coeff, denom_inverse, SecureField::zero());
            if theirs != ours {
                mismatches += 1;
                println!("MISMATCH {label} real point {name}: upstream {theirs:?} interpreted {ours:?}");
            }
            chained = interpreted(program, *sum, &r.elements, mask, r.random_coeff, denom_inverse, chained);
        }
        let components = Components {
            components: generator.components(),
            n_preprocessed_columns: mask[PREPROCESSED_TRACE_IDX].len(),
        };
        let composition = components.eval_composition_polynomial_at_point(point, mask, r.random_coeff, bound);
        let from_proof = p.stark_proof.extract_composition_oods_eval(point, bound);
        figure(format!("{label}.route_a.real.mismatches"), &mismatches);
        figure(format!("{label}.route_a.real.chained_equals_components"), &(chained == composition));
        figure(format!("{label}.route_a.real.chained_equals_proof"), &(Some(chained) == from_proof));
        failed |= mismatches > 0 || chained != composition || Some(chained) != from_proof;

        // Random points, masks, coefficients and lookup elements; the programs stay as generated.
        let mut random_mismatches = 0;
        for run_index in 0..RANDOM_RUNS {
            let ch = &mut <MC as MerkleChannel>::C::default();
            ch.mix_u64(0xa7e0_0000 + run_index);
            let elements = CommonLookupElements::draw(ch);
            let point = CirclePoint::<SecureField>::get_random_point(ch);
            let random_coeff = ch.draw_secure_felt();
            let mut random_mask: Mask = mask.clone();
            for value in random_mask.iter_mut().flatten().flatten() {
                *value = ch.draw_secure_felt();
            }
            let mask = &random_mask;
            let denom_inverse = coset_vanishing(CanonicCoset::new(bound).coset, point).inverse();
            let random_components = CairoComponents::new(&p.claim, &elements, &p.interaction_claim, ids);
            for ((name, x, sum), (_, program)) in zip(listed(&random_components, &p.interaction_claim), &programs) {
                let theirs = upstream(x, point, &mask, random_coeff, bound);
                let ours = interpreted(program, sum, &elements, &mask, random_coeff, denom_inverse, SecureField::zero());
                if theirs != ours {
                    random_mismatches += 1;
                    if random_mismatches <= 10 {
                        println!("MISMATCH {label} random run {run_index} {name}");
                    }
                }
            }
        }
        figure(format!("{label}.route_a.random.runs"), &RANDOM_RUNS);
        figure(format!("{label}.route_a.random.mismatches"), &random_mismatches);
        failed |= random_mismatches > 0;

        // Per component: constraints, ops by kind, registers (values live at once), bytes.
        let mut totals = [0usize; 4];
        for ((name, x, _), (_, program)) in zip(&list, &programs) {
            let count = |f: fn(&Op) -> bool| program.ops.iter().filter(|op| f(op)).count();
            let mul = count(|op| matches!(op, Op::Mul(..)));
            let add = count(|op| matches!(op, Op::Add(..) | Op::Sub(..) | Op::Neg(..)));
            let inv = count(|op| matches!(op, Op::Inv(..)));
            let combine = count(|op| matches!(op, Op::Combine(..)));
            let load = count(|op| matches!(op, Op::Input(..) | Op::Const(..)));
            let constraints = count(|op| matches!(op, Op::Accumulate(..)));
            let bytes = bincode::serialize(program).expect("encode").len();
            figure(
                format!("{label}.route_a.component.{name}"),
                &format!(
                    "log_size={} constraints={constraints} ops={} mul={mul} add={add} inv={inv} combine={combine} load={load} registers={} inputs={} constants={} bytes={bytes}",
                    x.eval_log_size(),
                    program.ops.len(),
                    program.registers,
                    program.inputs.len(),
                    program.constants.len(),
                ),
            );
            totals[0] += program.ops.len();
            totals[1] = totals[1].max(usize::from(program.registers));
            totals[2] += bytes;
            totals[3] += constraints;
        }
        figure(format!("{label}.route_a.components"), &programs.len());
        figure(format!("{label}.route_a.total"), &format!("constraints={} ops={} max_registers={} bytes={}", totals[3], totals[0], totals[1], totals[2]));
        let file = out_dir.join(format!("{label}.route_a.bincode"));
        std::fs::write(&file, bincode::serialize(&programs).expect("encode")).expect("write programs");
        by_proof.push(programs.into_iter().fold(HashMap::new(), |mut m, (n, p)| {
            m.entry(n).or_insert_with(Vec::new).push(p);
            m
        }));
    }
    // Is a component's program the same for both proofs (only the claim's sizes could differ)?
    if let [a, b] = &by_proof[..] {
        let shared = a.keys().filter(|k| b.contains_key(*k)).count();
        let same = a.iter().filter(|(k, v)| b.get(*k) == Some(*v)).count();
        figure("route_a.shared_components".into(), &shared);
        figure("route_a.shared_components_identical".into(), &same);
    }
    figure("route_a.host_test".into(), &if failed { "failed" } else { "ok" });
    std::process::exit(i32::from(failed));
}

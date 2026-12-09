//! Generates `crates/aten-constraints`' pinned programs from the pinned upstream and holds their
//! equality gate (brief 1.4a, decision D7).
//!
//! Source: upstream's `ExprEvaluator` (stwo-constraint-framework at the pinned commit) run over each
//! component's own `evaluate`, the function the verifier runs, so lookup batching and every
//! intermediate come from the code whose result the program must equal (spike 1.1b, NOTES-1.1.md).
//!
//! Commands:
//! - `generate <out dir> <label>=<proof.bincode>...`: one program for every component either proof
//!   uses, written as `<out dir>/programs/<component>.bin` and `<out dir>/generated.rs` (the
//!   crate's `src/generated.rs`). Each component is also lowered under two altered claims (every
//!   log size and public value changed, more `memory_id_to_big` ranges); a constant that changes
//!   must be the component's offset or a fixed multiple of its row count, which become inputs, and
//!   every instance's program must then be byte-identical. Fails on anything else, or if two proofs give one component different
//!   programs.
//! - `test <label>=<proof.bincode>...`: for every component of every proof, the crate's
//!   `evaluate` (the committed, pinned programs) equals upstream's `PointEvaluator` on the proof's
//!   real out-of-domain point and on 100 random points, masks, coefficients and lookup elements,
//!   under the real claim and under each altered one (more `memory_id_to_big` ranges); the
//!   chained result equals `Components`' composition value, and upstream's `verify_cairo` accepts
//!   the proof, so it also equals the proof's own composition value. Any mismatch exits 1.
//! - `flip-op <program.bin>`: makes the program's first addition a subtraction (the gate's bite).

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::iter::zip;
use std::path::Path;

use aten_constraints::{Component as Pinned, Input, MAX_REGISTERS, P, QM31};
use cairo_air::CairoProofForRustVerifier;
use cairo_air::cairo_components::CairoComponents;
use cairo_air::claims::{CairoClaim, CairoInteractionClaim};
use cairo_air::relations::CommonLookupElements;
use cairo_air::verifier::verify_cairo;
use num_traits::{One, Zero};
use sha3::{Digest, Keccak256};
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

const UPSTREAM_REV: &str = "303c0167b2cfaab57d1e4eb9e22bb76b605a6e28";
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

/// The components that read their public segment's start (`CairoComponents::new`).
const BUILTINS: &[&str] = &[
    "add_mod_builtin", "bitwise_builtin", "mul_mod_builtin", "pedersen_builtin", "pedersen_builtin_narrow_windows",
    "poseidon_builtin", "range_check96_builtin", "range_check_builtin", "ec_op_builtin",
];

/// Each component with its name, claimed sum and offset (`Input::Offset`), in
/// `CairoComponents::components()` order (checked against it by address). The `memory_id_to_big`
/// components, one per id range, share a name and differ by offset.
fn components<'a>(c: &'a CairoComponents, claim: &CairoClaim, ic: &CairoInteractionClaim) -> Vec<(String, &'a dyn Lower, SecureField, M31)> {
    let segments = &claim.public_data.public_memory.public_segments;
    let offset = |name: &str| match BUILTINS.contains(&name) {
        true => segments.get_segment_range_by_name(name).expect(name).start_ptr.value,
        false => 0,
    };
    let mut v: Vec<(String, &'a dyn Lower, SecureField, M31)> = vec![];
    macro_rules! each {
        ($($f:ident),* $(,)?) => {$(
            if let Some(x) = &c.$f {
                let name = stringify!($f);
                v.push((name.to_string(), x as &dyn Lower, ic.$f.as_ref().expect(name).claimed_sum, M31::from(offset(name))));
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
    // Each range starts where the one before ends (`big_components_from_claim`).
    let mut first = 0u32;
    for (x, sum) in zip(&c.memory_id_to_big, big) {
        v.push(("memory_id_to_big".to_string(), x as &dyn Lower, *sum, M31::from(first)));
        first += 1 << x.eval_log_size();
    }
    each!(
        memory_id_to_small, range_check_6, range_check_8, range_check_11, range_check_12, range_check_18,
        range_check_20, range_check_4_3, range_check_4_4, range_check_9_9, range_check_7_2_5, range_check_3_6_6_3,
        range_check_4_4_4_4, range_check_3_3_3_3_3, verify_bitwise_xor_4, verify_bitwise_xor_7, verify_bitwise_xor_8,
        verify_bitwise_xor_9,
    );
    let upstream = c.components();
    assert_eq!(v.len(), upstream.len(), "component count");
    for ((name, x, _, _), u) in zip(&v, &upstream) {
        assert!(std::ptr::addr_eq(x.component(), *u), "order at {name}");
    }
    v
}

/// SSA nodes, with equal subexpressions shared.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Node {
    Input(Input),
    Const(SecureField),
    Add(usize, usize),
    Sub(usize, usize),
    Mul(usize, usize),
    Neg(usize),
    Inv(usize),
    Combine([usize; 4]),
}

/// What a claim-dependent constant is read as instead.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Claimed {
    Offset,
    /// This multiple of the row count.
    Size(SecureField),
}

struct Lowering<'a> {
    ev: &'a ExprEvaluator,
    claimed: HashMap<SecureField, Claimed>,
    columns: HashMap<ColumnExpr, Input>,
    preprocessed: &'a HashMap<String, usize>,
    seq: String,
    nodes: Vec<Node>,
    memo: HashMap<Node, usize>,
    named: HashMap<String, usize>,
    /// `Ok(node)` defines a node, `Err(node)` accumulates it as the next constraint.
    events: Vec<Result<usize, usize>>,
}

impl Lowering<'_> {
    fn node(&mut self, node: Node) -> usize {
        match node {
            Node::Const(v) => match self.claimed.get(&v).copied() {
                Some(Claimed::Offset) => self.raw(Node::Input(Input::Offset)),
                Some(Claimed::Size(k)) => {
                    let (k, size) = (self.raw(Node::Const(k)), self.raw(Node::Input(Input::ColumnSize)));
                    self.raw(Node::Mul(k, size))
                }
                None => self.raw(node),
            },
            _ => self.raw(node),
        }
    }

    fn raw(&mut self, node: Node) -> usize {
        if let Some(&id) = self.memo.get(&node) {
            return id;
        }
        let id = self.nodes.len();
        self.nodes.push(node);
        self.memo.insert(node, id);
        self.events.push(Ok(id));
        id
    }

    fn param(&mut self, name: &str) -> usize {
        if let Some(&id) = self.named.get(name) {
            return id;
        }
        let input = |i| Node::Input(i);
        let id = if let Some(e) = self.ev.intermediates.get(name) {
            self.base(e)
        } else if let Some(e) = self.ev.ext_intermediates.get(name) {
            self.ext(e)
        } else if name == "claimed_sum" {
            self.node(input(Input::ClaimedSum))
        } else if name == "column_size" {
            self.node(input(Input::ColumnSize))
        } else if name == "CommonLookupElements_z" {
            self.node(input(Input::Z))
        } else if let Some(n) = name.strip_prefix("CommonLookupElements_alpha") {
            self.node(input(Input::AlphaPower(n.parse().expect("alpha index"))))
        } else if name == self.seq {
            self.node(input(Input::Seq))
        } else if let Some(&column) = self.preprocessed.get(name) {
            self.node(input(Input::Preprocessed(u32::try_from(column).unwrap())))
        } else {
            panic!("unknown parameter {name}");
        };
        self.named.insert(name.to_string(), id);
        id
    }

    fn base(&mut self, e: &BaseExpr) -> usize {
        match e {
            BaseExpr::Col(c) => {
                let input = *self.columns.get(c).unwrap_or_else(|| panic!("column {c:?} not in the mask"));
                self.node(Node::Input(input))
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
                let zero = Node::Const(SecureField::zero());
                if ids[1..].iter().all(|&id| self.nodes[id] == zero) { ids[0] } else { self.node(Node::Combine(ids)) }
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

    /// The program in the crate's format, with registers reused after each value's last use.
    fn encode(self) -> Program {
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
        let mut p = Program::default();
        let (mut inputs, mut constants) = (HashMap::new(), HashMap::new());
        let mut reg = vec![u16::MAX; self.nodes.len()];
        let mut free: Vec<u16> = vec![];
        for (at, event) in self.events.iter().enumerate() {
            match *event {
                Ok(id) => {
                    let node = self.nodes[id];
                    let args = operands(&node);
                    let regs: Vec<u16> = args.iter().map(|&a| reg[a]).collect();
                    let mut seen = vec![];
                    for &a in &args {
                        if !seen.contains(&a) && last[a] == at {
                            free.push(reg[a]);
                        }
                        seen.push(a);
                    }
                    let d = free.pop().unwrap_or_else(|| {
                        p.registers += 1;
                        p.registers - 1
                    });
                    reg[id] = d;
                    p.ops.push(match node {
                        Node::Input(s) => (0, [d, index_of(&mut inputs, &mut p.inputs, s), 0, 0, 0]),
                        Node::Const(v) => (1, [d, index_of(&mut constants, &mut p.constants, v), 0, 0, 0]),
                        Node::Add(..) => (2, [d, regs[0], regs[1], 0, 0]),
                        Node::Sub(..) => (3, [d, regs[0], regs[1], 0, 0]),
                        Node::Mul(..) => (4, [d, regs[0], regs[1], 0, 0]),
                        Node::Neg(_) => (5, [d, regs[0], 0, 0, 0]),
                        Node::Inv(_) => (6, [d, regs[0], 0, 0, 0]),
                        Node::Combine(_) => (7, [d, regs[0], regs[1], regs[2], regs[3]]),
                    });
                    // A value nothing reads (none expected) frees its register at once.
                    if last[id] == at {
                        free.push(d);
                    }
                }
                Err(id) => {
                    p.ops.push((8, [0, reg[id], 0, 0, 0]));
                    if last[id] == at {
                        free.push(reg[id]);
                    }
                }
            }
        }
        p
    }
}

/// The index of `key` in `list`, appended if new.
fn index_of<K: Copy + Eq + std::hash::Hash>(map: &mut HashMap<K, usize>, list: &mut Vec<K>, key: K) -> u16 {
    let n = map.len();
    let i = *map.entry(key).or_insert(n);
    if i == n {
        list.push(key);
    }
    u16::try_from(i).unwrap()
}

#[derive(Default)]
struct Program {
    registers: u16,
    inputs: Vec<Input>,
    constants: Vec<SecureField>,
    ops: Vec<(u8, [u16; 5])>,
}

impl Program {
    /// The crate's format (crates/aten-constraints/src/lib.rs).
    fn bytes(&self) -> Vec<u8> {
        assert!(usize::from(self.registers) <= MAX_REGISTERS, "registers");
        let mut b = b"ACP1".to_vec();
        for v in [self.registers, u16::try_from(self.inputs.len()).unwrap(), u16::try_from(self.constants.len()).unwrap(), 0] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.extend_from_slice(&u32::try_from(self.ops.len()).unwrap().to_le_bytes());
        for input in &self.inputs {
            let (kind, tree, index, value) = match *input {
                Input::Mask { tree, column, index } => (0, tree, index, column),
                Input::Preprocessed(c) => (1, 0, 0, c),
                Input::Seq => (2, 0, 0, 0),
                Input::ColumnSize => (3, 0, 0, 0),
                Input::AlphaPower(n) => (4, 0, 0, n),
                Input::Z => (5, 0, 0, 0),
                Input::ClaimedSum => (6, 0, 0, 0),
                Input::Offset => (7, 0, 0, 0),
            };
            b.extend_from_slice(&[kind, tree, index, 0]);
            b.extend_from_slice(&value.to_le_bytes());
        }
        for c in &self.constants {
            for limb in c.to_m31_array() {
                b.extend_from_slice(&limb.0.to_le_bytes());
            }
        }
        for (opcode, fields) in &self.ops {
            b.extend_from_slice(&[*opcode, 0]);
            fields.iter().for_each(|f| b.extend_from_slice(&f.to_le_bytes()));
        }
        b
    }
}

type Points = TreeVec<Vec<Vec<CirclePoint<SecureField>>>>;

/// Lowers one component. `points` is its mask from `Component::mask_points`.
fn lower<'a>(
    x: &dyn Lower,
    ev: &'a ExprEvaluator,
    points: &Points,
    offset: &dyn Fn(&CirclePoint<SecureField>) -> isize,
    preprocessed: &'a HashMap<String, usize>,
    claimed: HashMap<SecureField, Claimed>,
) -> Lowering<'a> {
    // ExprEvaluator numbers mask columns in call order across interactions; the components read
    // all base trace columns before their lookup columns, so interaction 2's numbers follow
    // interaction 1's. A wrong guess leaves a column out of the map (a panic) or fails the gate.
    let n1 = points[1].len();
    let mut columns = HashMap::new();
    for tree in [1, 2] {
        assert_eq!(x.locations()[tree].tree_index, tree);
        for (c, column_points) in points[tree].iter().enumerate() {
            let idx = if tree == 1 { c } else { n1 + c };
            for (k, p) in column_points.iter().enumerate() {
                let input = Input::Mask { tree: tree as u8, column: u32::try_from(c).unwrap(), index: u8::try_from(k).unwrap() };
                columns.insert(ColumnExpr::from((tree, idx, offset(p))), input);
            }
        }
    }
    let mut l = Lowering {
        ev,
        claimed,
        columns,
        preprocessed,
        seq: format!("seq_{}", x.eval_log_size()),
        nodes: vec![],
        memo: HashMap::new(),
        named: HashMap::new(),
        events: vec![],
    };
    for c in &ev.constraints {
        let id = l.ext(c);
        l.events.push(Err(id));
    }
    l
}

/// One component's program from its versions, each with its offset: every instance of it under the
/// real claim (first) and the altered ones. The versions' constants that differ are read from the claim instead: the
/// offset if every version's value is its offset, else a multiple of the row count if every value
/// is the same multiple of its version's. After that every version's program must be the same.
/// The mask points are the first version's; the others' columns are mapped through them.
fn pinned_program(
    versions: &[(&dyn Lower, M31)],
    points: &Points,
    offset: &dyn Fn(&CirclePoint<SecureField>) -> isize,
    preprocessed: &HashMap<String, usize>,
) -> Result<Program, String> {
    let evs: Vec<ExprEvaluator> = versions.iter().map(|(x, _)| x.exprs()).collect();
    let naive: Vec<Lowering> = zip(versions, &evs).map(|((x, _), ev)| lower(*x, ev, points, offset, preprocessed, HashMap::new())).collect();
    if naive.iter().any(|l| l.events != naive[0].events || l.nodes.len() != naive[0].nodes.len()) {
        return Err("its constraints' shape depends on the claim".into());
    }
    let mut claimed = vec![HashMap::new(); versions.len()];
    for i in 0..naive[0].nodes.len() {
        let nodes: Vec<Node> = naive.iter().map(|l| l.nodes[i]).collect();
        if nodes.iter().all(|n| *n == nodes[0]) {
            continue;
        }
        let values: Vec<SecureField> = nodes
            .iter()
            .map(|n| if let Node::Const(v) = n { Ok(*v) } else { Err(format!("node {i} depends on the claim")) })
            .collect::<Result<_, _>>()?;
        let multiples: Vec<SecureField> = zip(&values, versions)
            .map(|(v, (x, _))| *v * M31::from(1u32 << x.eval_log_size()).inverse())
            .collect();
        let how = if zip(&values, versions).all(|(v, (_, o))| *v == SecureField::from(*o)) {
            Claimed::Offset
        } else if multiples.iter().all(|m| *m == multiples[0]) {
            Claimed::Size(multiples[0])
        } else {
            return Err(format!("constant {:?} depends on the claim but is neither the offset nor a multiple of the row count", values[0]));
        };
        for (c, v) in zip(&mut claimed, &values) {
            if c.insert(*v, how).is_some_and(|before| before != how) {
                return Err(format!("constant {v:?} is read two ways"));
            }
        }
    }
    let mut programs = zip(zip(versions, &evs), claimed).map(|(((x, _), ev), c)| lower(*x, ev, points, offset, preprocessed, c).encode());
    let program = programs.next().expect("the real version");
    match programs.all(|p| p.bytes() == program.bytes()) {
        true => Ok(program),
        false => Err("its programs differ under the altered claims after reading the claim".into()),
    }
}

/// The claim with every component's log size moved by 1 to 3 (`step` and its position pick the
/// amount; down where up would pass the largest `seq` column), `step` more `memory_id_to_big`
/// ranges (each copying the last one's claimed sum), so that every range's first id changes and is
/// nonzero in some version, and every public value (registers, program, output, segment starts and
/// ends) moved by `1000 * step`.
fn altered(claim: &CairoClaim, ic: &CairoInteractionClaim, step: u64, max_seq: u64) -> (CairoClaim, CairoInteractionClaim) {
    let mut position = 0;
    let mut resize = |v: &mut serde_json::Value| {
        position += 1;
        let (size, by) = (v.as_u64().expect("log size"), 1 + (position + step) % 3);
        *v = (if size + by <= max_seq { size + by } else { size - by }).into();
    };
    let more = |v: &mut serde_json::Value| {
        let list = v.as_array_mut().expect("a list");
        let last = list.last().cloned().expect("one memory_id_to_big range");
        list.extend(std::iter::repeat_n(last, step as usize));
    };
    let mut json = serde_json::to_value(claim).expect("claim to json");
    for (key, c) in json.as_object_mut().expect("claim object") {
        if key == "public_data" {
            shift(c, step);
        } else if let Some(v) = c.get_mut("log_size") {
            resize(v);
        } else if let Some(sizes) = c.get_mut("big_log_sizes") {
            more(sizes);
            sizes.as_array_mut().expect("big_log_sizes").iter_mut().for_each(&mut resize);
        }
    }
    let mut ic_json = serde_json::to_value(ic).expect("interaction claim to json");
    more(&mut ic_json["memory_id_to_big"]["big_claimed_sums"]);
    (serde_json::from_value(json).expect("claim from json"), serde_json::from_value(ic_json).expect("interaction claim from json"))
}

/// Every number in `v` moved by `1000 * step`, kept below P.
fn shift(v: &mut serde_json::Value, step: u64) {
    match v {
        serde_json::Value::Number(n) => *v = ((n.as_u64().expect("public value") + 1000 * step) % u64::from(P)).into(),
        serde_json::Value::Array(a) => a.iter_mut().for_each(|v| shift(v, step)),
        serde_json::Value::Object(o) => o.values_mut().for_each(|v| shift(v, step)),
        _ => {}
    }
}

/// The two altered claims (`altered`) of a replayed proof.
fn altered_claims(r: &Replay) -> [(CairoClaim, CairoInteractionClaim); 2] {
    let max_seq = r.ids.iter().filter_map(|id| id.id.strip_prefix("seq_")?.parse().ok()).max().expect("seq columns");
    [1, 2].map(|step| altered(&r.proof.claim, &r.proof.interaction_claim, step, max_seq))
}

/// `z` and `alpha` through `Relation::combine`, the elements' only public reader:
/// `combine([]) = -z` and `combine([0, 1]) = alpha - z`.
fn z_and_alpha(elements: &CommonLookupElements) -> (SecureField, SecureField) {
    let combine = |v: &[M31]| <CommonLookupElements as Relation<M31, SecureField>>::combine(elements, v);
    let z = -combine(&[]);
    (z, combine(&[M31::zero(), M31::one()]) + z)
}

fn to_qm31(v: SecureField) -> QM31 {
    QM31::from_u32s(v.to_m31_array().map(|m| m.0)).expect("canonical limbs")
}

struct Replay {
    proof: Proof,
    elements: CommonLookupElements,
    oods_point: CirclePoint<SecureField>,
    random_coeff: SecureField,
    max_log_degree_bound: u32,
    ids: Vec<PreProcessedColumnId>,
}

/// `verify_cairo_ex`'s channel up to the out-of-domain point (proof-of-work nonces mixed, not
/// checked here; `test` runs upstream's whole `verify_cairo` on the proof).
fn replay(path: &str) -> Replay {
    let proof: Proof = bincode::deserialize(&std::fs::read(path).expect("read proof")).expect("decode");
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

fn specs(args: &[String]) -> Vec<(&str, &str)> {
    args.iter().map(|s| s.split_once('=').expect("label=path")).collect()
}

fn camel(name: &str) -> String {
    name.split('_').map(|w| w[..1].to_uppercase() + &w[1..]).collect()
}

fn generate(out: &Path, proofs: &[(&str, &str)]) -> bool {
    let figure = |name: String, value: &dyn std::fmt::Display| println!("FIGURE {name} {value}");
    let mut programs: BTreeMap<String, (Vec<u8>, Program, Vec<&str>)> = BTreeMap::new();
    let mut ok = true;
    for &(label, path) in proofs {
        let r = replay(path);
        let p = &r.proof;
        let bound = r.max_log_degree_bound;
        let step = CanonicCoset::new(bound).step();
        let point = r.oods_point;
        // shortcut: offsets searched in -16..=16 (the AIR's are -1..=1); a larger one stops the run.
        let offset = |q: &CirclePoint<SecureField>| (-16isize..=16).find(|&k| point + step.mul_signed(k).into_ef() == *q).expect("mask offset");
        let preprocessed: HashMap<String, usize> = r.ids.iter().enumerate().map(|(i, id)| (id.id.clone(), i)).collect();
        let generator = CairoComponents::new(&p.claim, &r.elements, &p.interaction_claim, &r.ids);
        let claims = altered_claims(&r);
        let generators = claims.each_ref().map(|(c, ic)| CairoComponents::new(c, &r.elements, ic, &r.ids));
        let all: Vec<_> = std::iter::once(components(&generator, &p.claim, &p.interaction_claim))
            .chain(zip(&generators, &claims).map(|(g, (c, ic))| components(g, c, ic)))
            .collect();
        let mut names: Vec<String> = all[0].iter().map(|(name, ..)| name.clone()).collect();
        names.dedup();
        for name in names {
            let versions: Vec<(&dyn Lower, M31)> = all.iter().flatten().filter(|v| v.0 == name).map(|v| (v.1, v.3)).collect();
            if versions.len() > 1 + claims.len() {
                let offsets: Vec<u32> = versions.iter().map(|v| v.1.0).collect();
                figure(format!("constraints.repeated.{name}.{label}"), &format!("{} instances, offsets {offsets:?}", versions.len()));
            }
            let x = versions[0].0;
            let program = match pinned_program(&versions, &x.component().mask_points(point, bound), &offset, &preprocessed) {
                Ok(program) => program,
                Err(e) => {
                    println!("CLAIM-DEPENDENT {name} ({label}): {e}");
                    ok = false;
                    continue;
                }
            };
            let bytes = program.bytes();
            if let Some((existing, _, labels)) = programs.get_mut(&name) {
                if *existing == bytes {
                    if !labels.contains(&label) {
                        labels.push(label);
                    }
                } else {
                    println!("DIFFERENT {name}: {label}'s program differs from {labels:?}'s");
                    ok = false;
                }
            } else {
                programs.insert(name, (bytes, program, vec![label]));
            }
        }
    }
    std::fs::create_dir_all(out.join("programs")).expect("create out dir");
    let mut rs = String::new();
    writeln!(rs, "// Generated by tools/gen-constraints from starkware-libs/proving@{UPSTREAM_REV}; do not edit.").unwrap();
    writeln!(rs, "// CI regenerates this file and programs/ and fails on any difference.\n").unwrap();
    writeln!(rs, "pub const UPSTREAM_REV: &str = \"{UPSTREAM_REV}\";\n").unwrap();
    writeln!(rs, "#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]\npub enum Component {{").unwrap();
    for name in programs.keys() {
        writeln!(rs, "    {},", camel(name)).unwrap();
    }
    writeln!(rs, "}}\n\nimpl Component {{\n    pub const ALL: &'static [Component] = &[").unwrap();
    for name in programs.keys() {
        writeln!(rs, "        Component::{},", camel(name)).unwrap();
    }
    writeln!(rs, "    ];\n\n    pub fn name(self) -> &'static str {{\n        match self {{").unwrap();
    for name in programs.keys() {
        writeln!(rs, "            Component::{} => \"{name}\",", camel(name)).unwrap();
    }
    writeln!(rs, "        }}\n    }}\n}}\n\npub(crate) fn pinned(component: Component) -> (&'static [u8], [u8; 32]) {{\n    match component {{").unwrap();
    let (mut total, mut max_registers) = (0, (0, String::new()));
    for (name, (bytes, program, labels)) in &programs {
        std::fs::write(out.join("programs").join(format!("{name}.bin")), bytes).expect("write program");
        let hash: [u8; 32] = Keccak256::digest(bytes).into();
        let hash = hash.iter().map(|b| format!("0x{b:02x}")).collect::<Vec<_>>().join(", ");
        writeln!(rs, "        Component::{} => (include_bytes!(\"../programs/{name}.bin\"), [{hash}]),", camel(name)).unwrap();
        let count = |op: u8| program.ops.iter().filter(|(o, _)| *o == op).count();
        figure(
            format!("constraints.program.{name}"),
            &format!(
                "bytes={} ops={} constraints={} mul={} add={} inv={} combine={} registers={} inputs={} constants={} fixtures={}",
                bytes.len(),
                program.ops.len(),
                count(8),
                count(4),
                count(2) + count(3) + count(5),
                count(6),
                count(7),
                program.registers,
                program.inputs.len(),
                program.constants.len(),
                labels.join("+"),
            ),
        );
        total += bytes.len();
        if program.registers > max_registers.0 {
            max_registers = (program.registers, name.clone());
        }
    }
    writeln!(rs, "    }}\n}}").unwrap();
    std::fs::write(out.join("generated.rs"), rs).expect("write generated.rs");
    let shared: Vec<_> = programs.iter().filter(|(_, (_, _, l))| l.len() == proofs.len()).map(|(n, _)| n.as_str()).collect();
    figure("constraints.programs".into(), &programs.len());
    figure("constraints.programs_total_bytes".into(), &total);
    figure("constraints.max_registers".into(), &format!("{} ({}) of {MAX_REGISTERS}", max_registers.0, max_registers.1));
    figure("constraints.shared_by_all_fixtures".into(), &format!("{} identical: {}", shared.len(), shared.join(",")));
    figure("constraints.one_program_per_component".into(), &ok);
    let names: Vec<_> = programs.keys().map(|n| camel(n)).collect();
    assert_eq!(names.len(), names.iter().collect::<std::collections::BTreeSet<_>>().len(), "two components with one Rust name");
    ok
}

fn test(proofs: &[(&str, &str)]) -> bool {
    let figure = |name: String, value: &dyn std::fmt::Display| println!("FIGURE {name} {value}");
    let mut failed = false;
    for &(label, path) in proofs {
        let r = replay(path);
        let p = &r.proof;
        let bound = r.max_log_degree_bound;
        let preprocessed: HashMap<String, usize> = r.ids.iter().enumerate().map(|(i, id)| (id.id.clone(), i)).collect();
        let accepted = verify_cairo::<MC>(p.clone()).is_ok();
        figure(format!("constraints.test.{label}.upstream_accepts"), &accepted);
        failed |= !accepted;

        // One component through the crate: its pinned program on these inputs.
        let ours = |name: &str, x: &dyn Lower, sum: SecureField, offset: M31, elements: &CommonLookupElements, mask: &Mask, random_coeff: SecureField, point: CirclePoint<SecureField>, acc: QM31| -> Result<QM31, String> {
            let pinned = Pinned::from_name(name).ok_or_else(|| format!("no pinned program for {name}"))?;
            let (z, alpha) = z_and_alpha(elements);
            let log_size = x.eval_log_size();
            let seq = preprocessed.get(&format!("seq_{log_size}")).copied();
            let spans = x.locations();
            let mut input = |i: Input| -> Option<QM31> {
                let v = match i {
                    Input::Mask { tree, column, index } => {
                        let tree = usize::from(tree);
                        let column = spans.get(tree)?.col_start + column as usize;
                        *mask.get(tree)?.get(column)?.get(usize::from(index))?
                    }
                    Input::Preprocessed(c) => *mask.first()?.get(c as usize)?.first()?,
                    Input::Seq => *mask.first()?.get(seq?)?.first()?,
                    Input::ColumnSize => M31::from_u32_unchecked(1 << log_size).into(),
                    Input::AlphaPower(n) => alpha.pow(u128::from(n)),
                    Input::Z => z,
                    Input::ClaimedSum => sum,
                    Input::Offset => offset.into(),
                };
                Some(to_qm31(v))
            };
            let denom_inverse = coset_vanishing(CanonicCoset::new(bound).coset, point).inverse();
            aten_constraints::evaluate(pinned, &mut input, to_qm31(random_coeff), to_qm31(denom_inverse), acc).map_err(|e| format!("{e:?}"))
        };
        let theirs = |x: &dyn Lower, mask: &Mask, random_coeff: SecureField, point: CirclePoint<SecureField>| {
            let mut acc = PointEvaluationAccumulator::new(random_coeff);
            x.component().evaluate_constraint_quotients_at_point(point, mask, &mut acc, bound);
            to_qm31(acc.finalize())
        };

        // The real point.
        let mask = &p.stark_proof.sampled_values;
        let generator = CairoComponents::new(&p.claim, &r.elements, &p.interaction_claim, &r.ids);
        let mut chained = QM31::ZERO;
        let mut mismatches = 0;
        for (name, x, sum, offset) in components(&generator, &p.claim, &p.interaction_claim) {
            let alone = ours(&name, x, sum, offset, &r.elements, mask, r.random_coeff, r.oods_point, QM31::ZERO);
            if alone != Ok(theirs(x, mask, r.random_coeff, r.oods_point)) {
                mismatches += 1;
                println!("MISMATCH {label} real point {name}: {alone:?}");
            }
            match ours(&name, x, sum, offset, &r.elements, mask, r.random_coeff, r.oods_point, chained) {
                Ok(v) => chained = v,
                Err(e) => println!("MISMATCH {label} chained {name}: {e}"),
            }
        }
        let components_value = Components {
            components: generator.components(),
            n_preprocessed_columns: mask[PREPROCESSED_TRACE_IDX].len(),
        }
        .eval_composition_polynomial_at_point(r.oods_point, mask, r.random_coeff, bound);
        let chained_ok = chained == to_qm31(components_value);
        figure(format!("constraints.test.{label}.real.mismatches"), &mismatches);
        figure(format!("constraints.test.{label}.real.chained_equals_composition"), &chained_ok);
        failed |= mismatches > 0 || !chained_ok;

        // Random points, masks, coefficients and lookup elements, under the real claim and the
        // altered ones, whose extra `memory_id_to_big` ranges have nonzero offsets.
        let alt = altered_claims(&r);
        let claims = [("random", &p.claim, &p.interaction_claim), ("altered1", &alt[0].0, &alt[0].1), ("altered2", &alt[1].0, &alt[1].1)];
        for (tag, claim, ic) in claims {
            let (mut random_mismatches, mut instances) = (0, BTreeMap::<String, Vec<u32>>::new());
            for run in 0..RANDOM_RUNS {
                let ch = &mut <MC as MerkleChannel>::C::default();
                ch.mix_u64(0xa7e0_0000 + run);
                let elements = CommonLookupElements::draw(ch);
                let point = CirclePoint::<SecureField>::get_random_point(ch);
                let random_coeff = ch.draw_secure_felt();
                let random_components = CairoComponents::new(claim, &elements, ic, &r.ids);
                let shape = Components { components: random_components.components(), n_preprocessed_columns: mask[PREPROCESSED_TRACE_IDX].len() }
                    .mask_points(point, bound, true);
                let mut random_mask: Mask = TreeVec::new(shape.iter().map(|tree| tree.iter().map(|column| vec![SecureField::zero(); column.len()]).collect()).collect());
                for value in random_mask.iter_mut().flatten().flatten() {
                    *value = ch.draw_secure_felt();
                }
                for (name, x, sum, offset) in components(&random_components, claim, ic) {
                    if run == 0 {
                        instances.entry(name.clone()).or_default().push(offset.0);
                    }
                    let alone = ours(&name, x, sum, offset, &elements, &random_mask, random_coeff, point, QM31::ZERO);
                    if alone != Ok(theirs(x, &random_mask, random_coeff, point)) {
                        random_mismatches += 1;
                        if random_mismatches <= 10 {
                            println!("MISMATCH {label} {tag} run {run} {name} (offset {}): {alone:?}", offset.0);
                        }
                    }
                }
            }
            for (name, offsets) in instances.iter().filter(|(_, o)| o.len() > 1) {
                figure(format!("constraints.test.{label}.{tag}.repeated.{name}"), &format!("{} instances, offsets {offsets:?}", offsets.len()));
            }
            figure(format!("constraints.test.{label}.{tag}.runs"), &RANDOM_RUNS);
            figure(format!("constraints.test.{label}.{tag}.mismatches"), &random_mismatches);
            failed |= random_mismatches > 0;
        }
    }
    figure("constraints.equality_gate".into(), &if failed { "failed" } else { "ok" });
    !failed
}

/// The first addition (opcode 2) of a program file becomes a subtraction (opcode 3).
fn flip_op(path: &str) {
    let mut b = std::fs::read(path).expect("read program");
    let u16_at = |at: usize| usize::from(u16::from_le_bytes([b[at], b[at + 1]]));
    let ops_at = 16 + 8 * u16_at(6) + 16 * u16_at(8);
    let at = (ops_at..b.len()).step_by(12).find(|&at| b[at] == 2).expect("an addition");
    b[at] = 3;
    std::fs::write(path, b).expect("write program");
    println!("flip-op: {path}: op at byte {at} is now a subtraction");
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let ok = match args.get(1).map(String::as_str) {
        Some("generate") => generate(Path::new(&args[2]), &specs(&args[3..])),
        Some("test") => test(&specs(&args[2..])),
        Some("flip-op") => {
            flip_op(&args[2]);
            true
        }
        _ => panic!("usage: gen-constraints generate <out dir> <label>=<proof>... | test <label>=<proof>... | flip-op <program.bin>"),
    };
    std::process::exit(i32::from(!ok));
}

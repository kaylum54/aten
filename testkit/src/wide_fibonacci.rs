// Copied from upstream `crates/examples/src/wide_fibonacci/mod.rs` at
// starkware-libs/proving commit 303c0167b2cfaab57d1e4eb9e22bb76b605a6e28 (Apache-2.0).
// Copied rather than depended on because `stwo-examples` turns on upstream's `parallel` feature.
// Only the component, the trace generator and the test inputs are kept; the logic is unchanged.

use stwo::core::ColumnVec;
use stwo::core::fields::FieldExpOps;
use stwo::core::fields::m31::BaseField;
use stwo::core::poly::circle::CanonicCoset;
use stwo::prover::backend::{Backend, Col, Column};
use stwo::prover::poly::BitReversedOrder;
use stwo::prover::poly::circle::CircleEvaluation;
use stwo_constraint_framework::{EvalAtRow, FrameworkComponent, FrameworkEval};

pub type WideFibonacciComponent<const N: usize> = FrameworkComponent<WideFibonacciEval<N>>;

pub struct FibInput {
    pub a: BaseField,
    pub b: BaseField,
}

pub fn generate_trace<const N: usize, B: Backend>(
    inputs: &[FibInput],
) -> ColumnVec<CircleEvaluation<B, BaseField, BitReversedOrder>> {
    assert!(inputs.len().is_power_of_two());
    let log_size = inputs.len().ilog2();
    let mut trace = (0..N).map(|_| Col::<B, BaseField>::zeros(1 << log_size)).collect::<Vec<_>>();
    for (vec_index, input) in inputs.iter().enumerate() {
        let mut a = input.a;
        let mut b = input.b;
        trace[0].set(vec_index, a);
        trace[1].set(vec_index, b);
        trace.iter_mut().skip(2).for_each(|col| {
            (a, b) = (b, a.square() + b.square());
            col.set(vec_index, b);
        });
    }
    let domain = CanonicCoset::new(log_size).circle_domain();
    trace.into_iter().map(|eval| CircleEvaluation::<B, _, BitReversedOrder>::new(domain, eval)).collect()
}

/// A component that enforces the Fibonacci sequence.
/// Each row contains a separate Fibonacci sequence of length `N`.
#[derive(Clone)]
pub struct WideFibonacciEval<const N: usize> {
    pub log_n_rows: u32,
}
impl<const N: usize> FrameworkEval for WideFibonacciEval<N> {
    fn log_size(&self) -> u32 {
        self.log_n_rows
    }
    fn max_constraint_log_degree_bound(&self) -> u32 {
        self.log_n_rows + 1
    }
    fn evaluate<E: EvalAtRow>(&self, mut eval: E) -> E {
        let mut a = eval.next_trace_mask();
        let mut b = eval.next_trace_mask();
        for _ in 2..N {
            let c = eval.next_trace_mask();
            eval.add_constraint(c.clone() - (a.square() + b.square()));
            a = b;
            b = c;
        }
        eval
    }
}

/// Upstream test inputs (`generate_test_inputs` in the same file).
pub fn generate_test_inputs(log_n_instances: u32) -> Vec<FibInput> {
    (0..1u32 << log_n_instances)
        .map(|i| FibInput { a: BaseField::from_u32_unchecked(1), b: BaseField::from_u32_unchecked(i) })
        .collect()
}

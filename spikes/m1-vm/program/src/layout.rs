//! What the verifier needs from the components, computed on the host for one proof (brief 1.1b
//! step 1, D5) so the program never builds `CairoComponents`. Shared with the harness by `#[path]`.

use alloc::vec::Vec;

use serde::{Deserialize, Serialize};
use stwo::core::fields::qm31::SecureField;

#[derive(Serialize, Deserialize, Clone)]
pub struct Layout {
    /// `Components::composition_log_degree_bound`: the largest constraint log degree bound.
    pub composition_log_degree_bound: u32,
    /// Trees 1 (trace) and 2 (interaction): each column's mask offsets, in component order.
    pub mask_offsets: Vec<Vec<Vec<isize>>>,
    /// The preprocessed columns some component reads, sampled at the OODS point.
    pub preprocessed_columns: Vec<usize>,
    /// Upstream's `eval_composition_polynomial_at_point` on the host, the value the constraints give.
    pub composition_eval: SecureField,
}

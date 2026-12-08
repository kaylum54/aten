//! Brief 1.1b item 3 (b): upstream's `PublicData::logup_sum` (cairo-air `air.rs`) cut into its
//! steps, a phase each, then again in chunks of public memory entries with a carried running sum.
//! Both must equal upstream's value. Measuring only: `logup_sum` in `commit_traces` still makes the
//! check, on upstream's own computation.

use alloc::format;
use alloc::vec::Vec;
use core::iter::zip;

use cairo_air::air::{PubMemoryEntry, PublicData};
use cairo_air::relations::{
    CommonLookupElements, MEMORY_ADDRESS_TO_ID_RELATION_ID, MEMORY_ID_TO_BIG_RELATION_ID,
    OPCODES_RELATION_ID,
};
use num_traits::Zero;
use stwo::core::fields::batch_inverse;
use stwo::core::fields::m31::M31;
use stwo::core::fields::qm31::QM31;
use stwo_cairo_common::prover_types::cpu::{CasmState, FELT252_N_WORDS};
use stwo_cairo_common::prover_types::felt::split_f252;
use stwo_constraint_framework::Relation;

use crate::{phase, state};

/// Entries per chunk: about 0.7 million units at run 48027668188's 5,658 a public memory entry.
const CHUNK: usize = 128;

fn combine(elements: &CommonLookupElements, values: &[M31]) -> QM31 {
    <CommonLookupElements as Relation<M31, QM31>>::combine(elements, values)
}

fn entries(public_data: &PublicData) -> impl Iterator<Item = PubMemoryEntry> + '_ {
    let PublicData { public_memory, initial_state, final_state } = public_data;
    public_memory.get_entries(initial_state.pc.0, initial_state.ap.0, final_state.ap.0)
}

/// Upstream's two terms for one entry: the address-to-id relation and the id-to-value relation.
fn entry_terms(elements: &CommonLookupElements, (addr, id, val): PubMemoryEntry) -> [QM31; 2] {
    let id = M31::from_u32_unchecked(id);
    [
        combine(elements, &[MEMORY_ADDRESS_TO_ID_RELATION_ID, M31::from_u32_unchecked(addr), id]),
        combine(elements, &[[MEMORY_ID_TO_BIG_RELATION_ID, id].as_slice(), split_f252(val).as_slice()].concat()),
    ]
}

/// Upstream's state terms: the final state used, the initial yielded.
fn state_terms(elements: &CommonLookupElements, public_data: &PublicData) -> [QM31; 2] {
    let tuple = |s: &CasmState| {
        let [pc, ap, fp] = s.values();
        [OPCODES_RELATION_ID, pc, ap, fp]
    };
    [combine(elements, &tuple(&public_data.final_state)), -combine(elements, &tuple(&public_data.initial_state))]
}

/// The same terms as upstream, grouped by step so each step is its own phase; the sum does not
/// depend on the order of its terms.
#[inline(never)]
pub fn by_step(public_data: &PublicData, elements: &CommonLookupElements, expected: QM31) -> Result<(), &'static str> {
    let entries: Vec<PubMemoryEntry> = entries(public_data).collect();
    phase("pl_entries");
    let words: Vec<[M31; FELT252_N_WORDS]> = entries.iter().map(|&(_, _, val)| split_f252(val)).collect();
    phase("pl_split");
    let mut values = Vec::with_capacity(2 * entries.len() + 2);
    for &(addr, id, _) in &entries {
        values.push(combine(elements, &[MEMORY_ADDRESS_TO_ID_RELATION_ID, M31::from_u32_unchecked(addr), M31::from_u32_unchecked(id)]));
    }
    phase("pl_combine_address");
    for (&(_, id, _), words) in zip(&entries, &words) {
        values.push(combine(elements, &[[MEMORY_ID_TO_BIG_RELATION_ID, M31::from_u32_unchecked(id)].as_slice(), words.as_slice()].concat()));
    }
    drop(words);
    drop(entries);
    phase("pl_combine_value");
    values.extend(state_terms(elements, public_data));
    let inverses = batch_inverse(&values);
    drop(values);
    phase("pl_batch_inverse");
    let sum: QM31 = inverses.iter().sum();
    phase("pl_sum");
    if sum != expected {
        return Err("public logup by step");
    }
    Ok(())
}

/// `CHUNK` entries a part, each part rebuilt from the claim and the index of its first entry, with
/// its own batch inverse, added to a running sum: the state a part carries is the sum and the index.
#[inline(never)]
pub fn chunked(public_data: &PublicData, elements: &CommonLookupElements, expected: QM31) -> Result<(), &'static str> {
    let mut sum = QM31::zero();
    let mut start = 0;
    let mut values = Vec::with_capacity(2 * CHUNK + 2);
    loop {
        values.clear();
        for entry in entries(public_data).skip(start).take(CHUNK) {
            values.extend(entry_terms(elements, entry));
        }
        let last = values.len() < 2 * CHUNK;
        if last {
            values.extend(state_terms(elements, public_data));
        }
        sum += batch_inverse(&values).iter().sum::<QM31>();
        start += CHUNK;
        state(core::mem::size_of::<QM31>() + core::mem::size_of::<usize>());
        phase(&format!("pl_chunk{}", start / CHUNK - 1));
        if last {
            break;
        }
    }
    if sum != expected {
        return Err("public logup in chunks");
    }
    Ok(())
}

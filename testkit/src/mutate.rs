//! Mutation engine: altered copies of a valid proof, each labelled with what was changed.
//! Labels start with `byte:`, `struct:` or `statement:`. Byte-level labels name the proof region hit.

use std::ops::Range;

use serde::Serialize;
use stwo::core::fields::m31::{M31, P};
use stwo::core::fields::qm31::SecureField;
use stwo::core::fri::{FriLayerProof, FriParams};
use stwo::core::vcs_lifted::keccak256_merkle::Keccak256MerkleHasher;

use crate::{Proof, Statement, decode, encode};

pub struct Mutant {
    pub label: String,
    pub statement: Statement,
    pub fri_params: FriParams,
    pub bytes: Vec<u8>,
}

/// Bit positions sampled across the whole proof, on top of every byte of the header and the trailing nonce.
const SAMPLED_POSITIONS: usize = 256;

fn wire_len<T: Serialize>(value: &T) -> usize {
    bincode::serialized_size(value).unwrap() as usize
}

/// Byte range of each part of an encoded proof, in wire order (bincode writes struct fields back to back).
pub fn regions(proof: &Proof) -> Vec<(&'static str, Range<usize>)> {
    let p = &proof.0;
    let f = &p.fri_proof;
    let parts = [
        ("config", wire_len(&p.config)),
        ("commitments", wire_len(&p.commitments)),
        ("oods_proof_of_work", 8),
        ("sampled_values", wire_len(&p.sampled_values)),
        ("decommitments", wire_len(&p.decommitments)),
        ("queried_values", wire_len(&p.queried_values)),
        ("fri.first_layer.fri_witness", wire_len(&f.first_layer.fri_witness)),
        ("fri.first_layer.decommitment", wire_len(&f.first_layer.decommitment)),
        ("fri.first_layer.commitment", wire_len(&f.first_layer.commitment)),
        ("fri.inner_layers", wire_len(&f.inner_layers)),
        ("fri.last_layer_poly", wire_len(&f.last_layer_poly)),
        ("fri.proof_of_work", 8),
    ];
    let mut start = 0;
    parts
        .into_iter()
        .map(|(name, len)| {
            start += len;
            (name, start - len..start)
        })
        .collect()
}

fn region_at(regions: &[(&'static str, Range<usize>)], pos: usize) -> &'static str {
    regions.iter().find(|(_, r)| r.contains(&pos)).map_or("past end", |(name, _)| name)
}

/// Deterministic positions in `0..len` (xorshift64, fixed seed).
fn sample_positions(len: usize, n: usize) -> Vec<usize> {
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % len as u64) as usize
        })
        .collect()
}

fn bump_m31(x: &mut M31) {
    x.0 = (x.0 + 1) % P;
}

fn bump_qm31(x: &mut SecureField) {
    bump_m31(&mut x.0.0);
}

/// FRI layer `i`: layer 0 is `first_layer`, layer i > 0 is `inner_layers[i - 1]`.
fn fri_layer(q: &mut Proof, i: usize) -> &mut FriLayerProof<Keccak256MerkleHasher> {
    if i == 0 { &mut q.0.fri_proof.first_layer } else { &mut q.0.fri_proof.inner_layers[i - 1] }
}

/// Same field element, encoded as `x + P`: the decoder accepts any u32.
fn non_canonical(x: &mut M31) {
    x.0 += P;
}

/// Calls `visit` with each mutant of a valid proof, one at a time, so only one mutant is in memory.
/// Mutants identical to the original (same bytes, statement and parameters) are skipped, so every
/// mutant visited is a real change.
pub fn for_each_mutant(statement: &Statement, fri_params: &FriParams, bytes: &[u8], mut visit: impl FnMut(Mutant)) {
    let proof = decode(bytes).expect("mutants need a valid proof");
    let regions = regions(&proof);
    assert_eq!(regions.last().unwrap().1.end, bytes.len(), "region map must cover the proof");
    let (original_statement, original_fri_params) = (*statement, *fri_params);
    let mut push = |label: String, statement: Statement, fri_params: FriParams, mutated: Vec<u8>| {
        if !(mutated == bytes && statement == original_statement && fri_params == original_fri_params) {
            visit(Mutant { label, statement, fri_params, bytes: mutated });
        }
    };

    // Byte level.
    let header_end = regions[2].1.end; // config, commitments and the OODS nonce
    let mut positions: Vec<usize> = (0..header_end).chain(bytes.len() - 8..bytes.len()).collect();
    positions.extend(sample_positions(bytes.len(), SAMPLED_POSITIONS));
    positions.sort();
    positions.dedup();
    for &pos in &positions {
        for bit in 0..8 {
            let mut b = bytes.to_vec();
            b[pos] ^= 1 << bit;
            push(format!("byte:flip {pos}.{bit} [{}]", region_at(&regions, pos)), *statement, *fri_params, b);
        }
    }

    let mut lengths: Vec<usize> = vec![0, 1, 7, 8, 31, 32, bytes.len() / 2];
    lengths.extend([1, 2, 8, 16, 32].map(|k| bytes.len() - k));
    lengths.extend(regions.iter().flat_map(|(_, r)| [r.start, r.start + 1, r.end - 1]));
    lengths.extend((1..64).map(|i| i * bytes.len() / 64));
    lengths.sort();
    lengths.dedup();
    for len in lengths.into_iter().filter(|&l| l < bytes.len()) {
        push(format!("byte:truncate to {len} [{}]", region_at(&regions, len)), *statement, *fri_params, bytes[..len].to_vec());
    }

    for (name, tail) in [("1 zero", vec![0]), ("8 zeros", vec![0; 8]), ("32 x 0xff", vec![0xff; 32]), ("the proof again", bytes.to_vec())] {
        push(format!("byte:append {name}"), *statement, *fri_params, [bytes, &tail].concat());
    }

    for width in [4, 32, 256] {
        for start in sample_positions(bytes.len(), 32) {
            let end = (start + width).min(bytes.len());
            let mut b = bytes.to_vec();
            b[start..end].fill(0);
            push(format!("byte:zero {start}..{end} [{}]", region_at(&regions, start)), *statement, *fri_params, b);
        }
    }

    // Structure level: decode, change, encode.
    let mut edit = |label: String, f: &dyn Fn(&mut Proof)| {
        let mut p = proof.clone();
        f(&mut p);
        push(format!("struct:{label}"), *statement, *fri_params, encode(&p));
    };
    let p = &proof.0;
    for t in 0..p.commitments.len() {
        edit(format!("commitments[{t}] changed"), &|q| q.0.commitments[t].0[0] ^= 1);
    }
    edit("commitments: extra root inserted before the last".into(), &|q| {
        let last = *q.0.commitments.last().unwrap();
        let n = q.0.commitments.len();
        q.0.commitments.0.insert(n - 1, last);
    });
    edit("commitments: last root removed".into(), &|q| { q.0.commitments.0.pop(); });

    for (t, tree) in p.sampled_values.iter().enumerate() {
        let cols: Vec<usize> = (0..tree.len()).filter(|&c| !tree[c].is_empty()).collect();
        for c in [cols.first(), cols.last()].into_iter().flatten().copied() {
            edit(format!("sampled_values[{t}][{c}][0] changed"), &|q| bump_qm31(&mut q.0.sampled_values[t][c][0]));
        }
        if let Some(&c) = cols.first() {
            edit(format!("sampled_values[{t}][{c}][0] non-canonical"), &|q| {
                non_canonical(&mut q.0.sampled_values[t][c][0].0.0)
            });
        }
    }

    for (t, tree) in p.queried_values.iter().enumerate() {
        let cols: Vec<usize> = (0..tree.len()).filter(|&c| !tree[c].is_empty()).collect();
        for c in [cols.first(), cols.last()].into_iter().flatten().copied() {
            edit(format!("queried_values[{t}][{c}][0] changed"), &|q| bump_m31(&mut q.0.queried_values[t][c][0]));
        }
        if let Some(&c) = cols.first() {
            edit(format!("queried_values[{t}][{c}][0] non-canonical"), &|q| non_canonical(&mut q.0.queried_values[t][c][0]));
        }
        if tree.iter().any(|col| col.len() >= 2) {
            edit(format!("queried_values[{t}]: openings of queries 0 and 1 swapped"), &|q| {
                q.0.queried_values[t].iter_mut().filter(|col| col.len() >= 2).for_each(|col| col.swap(0, 1))
            });
        }
    }

    for t in 0..p.decommitments.len() {
        if p.decommitments[t].hash_witness.is_empty() {
            continue;
        }
        edit(format!("decommitments[{t}] node 0 changed"), &|q| q.0.decommitments[t].hash_witness[0].0[0] ^= 1);
        edit(format!("decommitments[{t}] last node changed"), &|q| {
            q.0.decommitments[t].hash_witness.last_mut().unwrap().0[0] ^= 1
        });
        edit(format!("decommitments[{t}] last node removed"), &|q| { q.0.decommitments[t].hash_witness.pop(); });
        edit(format!("decommitments[{t}] extra node appended"), &|q| {
            q.0.decommitments[t].hash_witness.push(Default::default())
        });
    }

    let n_layers = 1 + p.fri_proof.inner_layers.len();
    for i in 0..n_layers {
        edit(format!("fri layer {i} commitment changed"), &|q| fri_layer(q, i).commitment.0[0] ^= 1);
        edit(format!("fri layer {i} witness[0] changed"), &|q| {
            if let Some(v) = fri_layer(q, i).fri_witness.first_mut() {
                bump_qm31(v)
            }
        });
        edit(format!("fri layer {i} last witness changed"), &|q| {
            if let Some(v) = fri_layer(q, i).fri_witness.last_mut() {
                bump_qm31(v)
            }
        });
        edit(format!("fri layer {i} decommitment node 0 changed"), &|q| {
            if let Some(h) = fri_layer(q, i).decommitment.hash_witness.first_mut() {
                h.0[0] ^= 1
            }
        });
        edit(format!("fri layer {i} decommitment last node removed"), &|q| {
            { fri_layer(q, i).decommitment.hash_witness.pop(); }
        });
        edit(format!("fri layer {i} decommitment extra node appended"), &|q| {
            fri_layer(q, i).decommitment.hash_witness.push(Default::default())
        });
    }
    edit("fri: last inner layer removed".into(), &|q| { q.0.fri_proof.inner_layers.pop(); });
    edit("fri: last inner layer duplicated".into(), &|q| {
        if let Some(l) = q.0.fri_proof.inner_layers.last().cloned() {
            q.0.fri_proof.inner_layers.push(l)
        }
    });
    edit("fri: last_layer_poly coefficient 0 changed".into(), &|q| bump_qm31(&mut q.0.fri_proof.last_layer_poly[0]));
    edit("fri: last_layer_poly last coefficient changed".into(), &|q| {
        bump_qm31(q.0.fri_proof.last_layer_poly.last_mut().unwrap())
    });
    edit("fri: proof_of_work nonce + 1".into(), &|q| q.0.fri_proof.proof_of_work = q.0.fri_proof.proof_of_work.wrapping_add(1));
    edit("fri: proof_of_work nonce top bit flipped".into(), &|q| q.0.fri_proof.proof_of_work ^= 1 << 63);
    edit("oods_proof_of_work nonce + 1".into(), &|q| q.0.oods_proof_of_work = q.0.oods_proof_of_work.wrapping_add(1));
    edit("oods_proof_of_work nonce top bit flipped".into(), &|q| q.0.oods_proof_of_work ^= 1 << 63);
    edit("config (inside the proof): n_queries + 1".into(), &|q| q.0.config.fri_params.n_queries += 1);
    edit("config (inside the proof): pow_bits - 1".into(), &|q| q.0.config.fri_params.pow_bits -= 1);
    edit("config (inside the proof): log_blowup_factor + 1".into(), &|q| q.0.config.fri_params.log_blowup_factor += 1);
    edit("config (inside the proof): trace_lifting_log_size + 1".into(), &|q| q.0.config.trace_lifting_log_size += 1);

    // Statement level: the right proof, checked against another statement or weaker/other parameters.
    let s = *statement;
    let f = *fri_params;
    let mut other = |label: &str, statement: Statement, fri_params: FriParams| {
        push(format!("statement:{label}"), statement, fri_params, bytes.to_vec());
    };
    other("log_n_rows + 1", Statement { log_n_rows: s.log_n_rows + 1 }, f);
    other("log_n_rows - 1", Statement { log_n_rows: s.log_n_rows - 1 }, f);
    other("n_queries + 1", s, FriParams { n_queries: f.n_queries + 1, ..f });
    other("n_queries - 1", s, FriParams { n_queries: f.n_queries - 1, ..f });
    other("n_queries / 2", s, FriParams { n_queries: f.n_queries / 2, ..f });
    other("pow_bits - 1", s, FriParams { pow_bits: f.pow_bits - 1, ..f });
    other("pow_bits / 2", s, FriParams { pow_bits: f.pow_bits / 2, ..f });
    other("pow_bits = 0", s, FriParams { pow_bits: 0, ..f });
    other("log_blowup_factor + 1", s, FriParams { log_blowup_factor: f.log_blowup_factor + 1, ..f });
    other("fold_step + 1", s, FriParams { fold_step: f.fold_step + 1, ..f });
    other("log_last_layer_degree_bound + 1", s, FriParams { log_last_layer_degree_bound: f.log_last_layer_degree_bound + 1, ..f });
}

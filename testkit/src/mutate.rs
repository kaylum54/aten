//! Mutation engine: altered copies of a valid proof, each labelled with what was changed.
//! [`for_each_mutant`] labels start with `byte:`, `struct:` or `statement:`; byte-level labels name the
//! proof region hit. The sound core's coverage mutants ([`for_each_coverage_mutant`], [`for_each_bit_flip`])
//! start with `shape:`, `value:`, `config:` or `flip:`.
//! A label is `<class>` or `<class> | <detail>`; the gate counts verdicts per class.

use std::ops::Range;

use serde::Serialize;
use stwo::core::fields::m31::{M31, P};
use stwo::core::fields::qm31::SecureField;
use stwo::core::fri::{FriLayerProof, FriParams};
use stwo::core::poly::line::LinePoly;
use stwo::core::vcs_lifted::keccak256_merkle::Keccak256MerkleHasher;
use stwo::core::vcs_lifted::verifier::MerkleDecommitmentLifted;

use crate::{Proof, Statement, decode, encode, pcs_config};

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

/// Limb `k` (0 to 3) of a QM31 value.
pub fn limb(v: &mut SecureField, k: usize) -> &mut M31 {
    match k {
        0 => &mut v.0.0,
        1 => &mut v.0.1,
        2 => &mut v.1.0,
        _ => &mut v.1.1,
    }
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
            push(format!("byte:flip [{}] | {pos}.{bit}", region_at(&regions, pos)), *statement, *fri_params, b);
        }
    }

    let mut lengths: Vec<usize> = vec![0, 1, 7, 8, 31, 32, bytes.len() / 2];
    lengths.extend([1, 2, 8, 16, 32].map(|k| bytes.len() - k));
    lengths.extend(regions.iter().flat_map(|(_, r)| [r.start, r.start + 1, r.end - 1]));
    lengths.extend((1..64).map(|i| i * bytes.len() / 64));
    lengths.sort();
    lengths.dedup();
    for len in lengths.into_iter().filter(|&l| l < bytes.len()) {
        push(format!("byte:truncate [{}] | to {len}", region_at(&regions, len)), *statement, *fri_params, bytes[..len].to_vec());
    }

    for (name, tail) in [("1 zero", vec![0]), ("8 zeros", vec![0; 8]), ("32 x 0xff", vec![0xff; 32]), ("the proof again", bytes.to_vec())] {
        push(format!("byte:append {name}"), *statement, *fri_params, [bytes, &tail].concat());
    }

    for width in [4, 32, 256] {
        for start in sample_positions(bytes.len(), 32) {
            let end = (start + width).min(bytes.len());
            let mut b = bytes.to_vec();
            b[start..end].fill(0);
            push(format!("byte:zero {width} [{}] | {start}..{end}", region_at(&regions, start)), *statement, *fri_params, b);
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

/// Indices 0, len / 2 and len - 1, without repeats; none for an empty list.
fn first_middle_last(len: usize) -> Vec<usize> {
    let mut v = if len == 0 { vec![] } else { vec![0, len / 2, len - 1] };
    v.dedup();
    v
}

/// A last-layer polynomial with any coefficients and any claimed `log_size`. `LinePoly`'s fields are
/// private and its constructor checks them, so this goes through its serde form: coeffs, then log_size.
fn line_poly(coeffs: Vec<SecureField>, log_size: u32) -> LinePoly {
    bincode::deserialize(&bincode::serialize(&(coeffs, log_size)).unwrap()).unwrap()
}

/// The sound core's acceptance mutants (docs/plan/m0/BRIEF-0.2b-coverage.md), one at a time:
/// - `shape:` every vector of the proof emptied, shortened or lengthened, layers reordered, roots swapped;
/// - `value:` one value changed in every column or layer, at its first, middle and last index, in every
///   limb, and an interior node of every Merkle witness;
/// - `config:` a parameter changed in the verifier's parameters and the proof's `config` field together.
///   Raw upstream only: the sound core's configuration is a constant, so it has no such verifier.
pub fn for_each_coverage_mutant(statement: &Statement, fri_params: &FriParams, bytes: &[u8], mut visit: impl FnMut(Mutant)) {
    let proof = decode(bytes).expect("mutants need a valid proof");
    let p = &proof.0;
    let f = &p.fri_proof;
    let n_layers = 1 + f.inner_layers.len();
    let n_queried = p.queried_values.iter().flatten().next().map_or(0, |col| col.len());
    let coeffs = f.last_layer_poly.to_vec();
    let log_size = f.last_layer_poly.len().ilog2();
    let mut edit = |label: String, change: &dyn Fn(&mut Proof)| {
        let mut q = proof.clone();
        change(&mut q);
        let mutated = encode(&q);
        // An edit that changes nothing (emptying an empty tree) is not a mutant.
        if mutated != bytes {
            visit(Mutant { label, statement: *statement, fri_params: *fri_params, bytes: mutated });
        }
    };

    // Shape.
    for t in 0..p.sampled_values.len() {
        edit(format!("shape:sampled_values[{t}] emptied"), &|q| q.0.sampled_values[t].clear());
        edit(format!("shape:sampled_values[{t}] last column removed"), &|q| {
            q.0.sampled_values[t].pop();
        });
        edit(format!("shape:sampled_values[{t}] column added"), &|q| {
            q.0.sampled_values[t].push(vec![SecureField::default()])
        });
        if let Some(c) = p.sampled_values[t].iter().position(|col| !col.is_empty()) {
            edit(format!("shape:sampled_values[{t}][{c}] shortened"), &|q| {
                q.0.sampled_values[t][c].pop();
            });
            edit(format!("shape:sampled_values[{t}][{c}] lengthened"), &|q| {
                q.0.sampled_values[t][c].push(SecureField::default())
            });
        }
    }
    for t in 0..p.queried_values.len() {
        edit(format!("shape:queried_values[{t}] emptied"), &|q| q.0.queried_values[t].clear());
        edit(format!("shape:queried_values[{t}] last column removed"), &|q| {
            q.0.queried_values[t].pop();
        });
        edit(format!("shape:queried_values[{t}] column added"), &|q| {
            q.0.queried_values[t].push(vec![M31(0); n_queried])
        });
        if let Some(c) = p.queried_values[t].iter().position(|col| !col.is_empty()) {
            edit(format!("shape:queried_values[{t}][{c}] shortened"), &|q| {
                q.0.queried_values[t][c].pop();
            });
            edit(format!("shape:queried_values[{t}][{c}] lengthened"), &|q| q.0.queried_values[t][c].push(M31(0)));
        }
    }
    edit("shape:decommitments: empty entry appended".into(), &|q| {
        q.0.decommitments.push(MerkleDecommitmentLifted::<Keccak256MerkleHasher>::empty())
    });
    edit("shape:decommitments: last entry removed".into(), &|q| {
        q.0.decommitments.pop();
    });
    for t in 0..p.decommitments.len() {
        // Only the preprocessed tree has an empty witness: it commits no columns.
        if p.decommitments[t].hash_witness.is_empty() {
            edit(format!("shape:decommitments[{t}] witness: 1 digest appended"), &|q| {
                q.0.decommitments[t].hash_witness.push(Default::default())
            });
            edit(format!("shape:decommitments[{t}] witness: 1000 digests appended"), &|q| {
                q.0.decommitments[t].hash_witness.resize(1000, Default::default())
            });
        }
    }
    if !f.inner_layers.is_empty() {
        edit("shape:fri inner layer 0 removed".into(), &|q| {
            q.0.fri_proof.inner_layers.remove(0);
        });
        edit("shape:fri inner layer 0 duplicated".into(), &|q| {
            let layer = q.0.fri_proof.inner_layers[0].clone();
            q.0.fri_proof.inner_layers.insert(0, layer)
        });
    }
    for i in 1..f.inner_layers.len() {
        edit(format!("shape:fri inner layers {} and {i} swapped", i - 1), &|q| q.0.fri_proof.inner_layers.swap(i - 1, i));
    }
    for i in 0..n_layers {
        edit(format!("shape:fri layer {i} witness shortened"), &|q| {
            fri_layer(q, i).fri_witness.pop();
        });
        edit(format!("shape:fri layer {i} witness lengthened"), &|q| fri_layer(q, i).fri_witness.push(SecureField::default()));
    }
    let mut longer = coeffs.clone();
    longer.push(SecureField::default());
    let last_layers = [
        ("shortened", coeffs[..coeffs.len() - 1].to_vec(), log_size),
        ("lengthened", longer, log_size),
        ("emptied", vec![], log_size),
        ("log_size + 1", coeffs.clone(), log_size + 1),
        // 1 << 64 overflows in LinePoly::len (core/poly/line.rs:146).
        ("log_size = 64", coeffs.clone(), 64),
    ];
    for (label, c, l) in last_layers {
        let poly = line_poly(c, l);
        edit(format!("shape:fri last_layer_poly {label}"), &|q| q.0.fri_proof.last_layer_poly = poly.clone());
    }
    for a in 0..p.commitments.len() {
        for b in a + 1..p.commitments.len() {
            edit(format!("shape:commitments {a} and {b} swapped"), &|q| q.0.commitments.swap(a, b));
        }
    }

    // Values.
    for t in 0..p.sampled_values.len() {
        for c in 0..p.sampled_values[t].len() {
            for i in first_middle_last(p.sampled_values[t][c].len()) {
                for k in 0..4 {
                    edit(format!("value:sampled_values[{t}] changed | [{c}][{i}] limb {k}"), &|q| {
                        bump_m31(limb(&mut q.0.sampled_values[t][c][i], k))
                    });
                }
            }
        }
    }
    for t in 0..p.queried_values.len() {
        for c in 0..p.queried_values[t].len() {
            for i in first_middle_last(p.queried_values[t][c].len()) {
                edit(format!("value:queried_values[{t}] changed | [{c}][{i}]"), &|q| {
                    bump_m31(&mut q.0.queried_values[t][c][i])
                });
            }
        }
    }
    for l in 0..n_layers {
        let layer = if l == 0 { &f.first_layer } else { &f.inner_layers[l - 1] };
        for j in first_middle_last(layer.fri_witness.len()) {
            for k in 0..4 {
                edit(format!("value:fri layer witness changed | layer {l} [{j}] limb {k}"), &|q| {
                    bump_m31(limb(&mut fri_layer(q, l).fri_witness[j], k))
                });
            }
        }
        let nodes = layer.decommitment.hash_witness.len();
        if nodes > 0 {
            let j = nodes / 2;
            edit(format!("value:fri layer decommitment interior node changed | layer {l} node {j}"), &|q| {
                fri_layer(q, l).decommitment.hash_witness[j].0[0] ^= 1
            });
        }
    }
    for j in first_middle_last(coeffs.len()) {
        for k in 0..4 {
            edit(format!("value:fri last_layer_poly changed | [{j}] limb {k}"), &|q| {
                bump_m31(limb(&mut q.0.fri_proof.last_layer_poly[j], k))
            });
        }
    }
    for t in 0..p.decommitments.len() {
        let nodes = p.decommitments[t].hash_witness.len();
        if nodes > 0 {
            let j = nodes / 2;
            edit(format!("value:decommitments[{t}] interior node changed | node {j}"), &|q| {
                q.0.decommitments[t].hash_witness[j].0[0] ^= 1
            });
        }
    }

    // Configuration: the verifier's parameters and the proof's config field changed together.
    let fp = *fri_params;
    let retargets = [
        ("pow_bits = 0", FriParams { pow_bits: 0, ..fp }),
        ("pow_bits - 1", FriParams { pow_bits: fp.pow_bits - 1, ..fp }),
        ("n_queries - 1", FriParams { n_queries: fp.n_queries - 1, ..fp }),
        ("n_queries + 1", FriParams { n_queries: fp.n_queries + 1, ..fp }),
        ("log_blowup_factor + 1", FriParams { log_blowup_factor: fp.log_blowup_factor + 1, ..fp }),
        ("log_last_layer_degree_bound + 1", FriParams { log_last_layer_degree_bound: fp.log_last_layer_degree_bound + 1, ..fp }),
    ];
    for (label, new) in retargets {
        let mut q = proof.clone();
        q.0.config = pcs_config(statement, &new);
        visit(Mutant { label: format!("config:{label}"), statement: *statement, fri_params: new, bytes: encode(&q) });
    }
}

/// Single-bit flips of a proof, labelled `flip:[<region>] | <byte>.<bit>`. With `every_bit`, all eight
/// bits of every byte (exhaustive, for the small fixture); otherwise one bit per byte in rotation
/// (bit `byte % 8`), for fixtures too large to flip exhaustively in five minutes.
pub fn for_each_bit_flip(statement: &Statement, fri_params: &FriParams, bytes: &[u8], every_bit: bool, mut visit: impl FnMut(Mutant)) {
    let regions = regions(&decode(bytes).expect("mutants need a valid proof"));
    for pos in 0..bytes.len() {
        let region = region_at(&regions, pos);
        let bits = if every_bit { 0..8 } else { pos % 8..pos % 8 + 1 };
        for bit in bits {
            let mut b = bytes.to_vec();
            b[pos] ^= 1 << bit;
            visit(Mutant { label: format!("flip:[{region}] | {pos}.{bit}"), statement: *statement, fri_params: *fri_params, bytes: b });
        }
    }
}

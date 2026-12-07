//! The step 0.2 gate on the byte, structure and statement mutants and on the named wrong fixtures:
//! the sound core accepts every base fixture and rejects everything else with an ordinary error.
//! `cargo test --release -- --nocapture` in testkit/ is the whole run; the tables go to stderr
//! uncaptured, so the log is the record. On a shared machine, cap memory:
//! `prlimit --as=1800000000 -- cargo test --release -- --test-threads 1`.

use aten_testkit::gate::{report, run};
use aten_testkit::mutate::{Mutant, for_each_mutant, limb};
use aten_testkit::*;
use stwo::core::fields::m31::{M31, P};
use stwo::core::fri::FriParams;

#[test]
fn every_base_fixture_is_accepted() {
    let fixtures = base_fixtures();
    assert_eq!(fixtures.len(), BASE.len());
    for f in &fixtures {
        verify_native(&f.statement, &f.fri_params, &f.proof).unwrap_or_else(|e| panic!("{}: raw upstream rejects it: {e}", f.name));
        assert_eq!(verify_sound_core(&f.statement, &f.fri_params, &f.proof), Some(Ok(())), "{}: sound core", f.name);
        report(&format!("accepted {} ({} bytes)\n", f.name, f.proof.len()));
    }
}

/// A valid proof above the decode budget: upstream accepts it and the one-transaction path refuses it
/// with the budget error (16), never with a verification error.
#[test]
fn over_budget_fixture_is_valid_upstream_and_refused_by_the_one_transaction_path() {
    for name in OVER_BUDGET {
        let f = fixture(name);
        verify_native(&f.statement, &f.fri_params, &f.proof).unwrap_or_else(|e| panic!("{name}: raw upstream rejects it: {e}"));
        let core = verify_sound_core(&f.statement, &f.fri_params, &f.proof).expect("made with the default configuration");
        let code = core.expect_err("the one-transaction path must refuse a proof above its budget");
        assert!(code.starts_with("16 "), "{name}: expected the budget error, got {code}");
        report(&format!("over budget {name} ({} bytes): {code}
", f.proof.len()));
    }
}

/// Each wrong fixture from tools/gen-fixture, checked under the small configuration the sound core
/// pins (`named:<fixture>`) and, where they differ, under the parameters it was made with
/// (`named:<fixture> under its own parameters`; raw upstream only, the sound core has no such configuration).
#[test]
fn every_named_fixture_is_rejected() {
    let named: Vec<Fixture> = load_fixtures().into_iter().filter(|f| NAMED_REJECTS.contains(&f.name.as_str())).collect();
    assert_eq!(named.len(), NAMED_REJECTS.len());
    run("named", &[fixture("wide_fib_small")], |base, visit| {
        for f in &named {
            assert_eq!(f.statement, base.statement, "{}: the named fixtures share the small fixture's statement", f.name);
            visit(Mutant { label: format!("named:{}", f.name), statement: base.statement, fri_params: base.fri_params, bytes: f.proof.clone() });
            if f.fri_params != base.fri_params {
                let label = format!("named:{} under its own parameters", f.name);
                visit(Mutant { label, statement: f.statement, fri_params: f.fri_params, bytes: f.proof.clone() });
            }
        }
    });
}

#[test]
fn every_mutant_is_rejected() {
    run("corpus", &base_fixtures(), |f, visit| for_each_mutant(&f.statement, &f.fri_params, &f.proof, visit));
}

/// Every container of field elements in a proof, every limb: P and u32::MAX must be rejected by the
/// sound core as non-canonical (error 14), whatever upstream would later do with them.
#[test]
fn sound_core_rejects_non_canonical_values_in_every_container() {
    type Edit = fn(&mut Proof, usize, u32) -> bool; // false: this proof has no such container
    let containers: [(&str, usize, Edit); 5] = [
        ("sampled_values", 4, |p, k, v| {
            p.0.sampled_values.0.iter_mut().flatten().flatten().next().map(|x| *limb(x, k) = M31(v)).is_some()
        }),
        ("queried_values", 1, |p, _, v| {
            p.0.queried_values.0.iter_mut().flatten().flatten().next().map(|x| *x = M31(v)).is_some()
        }),
        ("fri first layer witness", 4, |p, k, v| {
            p.0.fri_proof.first_layer.fri_witness.first_mut().map(|x| *limb(x, k) = M31(v)).is_some()
        }),
        ("fri inner layer witness", 4, |p, k, v| {
            let mut witnesses = p.0.fri_proof.inner_layers.iter_mut().flat_map(|l| l.fri_witness.iter_mut());
            witnesses.next().map(|x| *limb(x, k) = M31(v)).is_some()
        }),
        ("fri last layer coefficients", 4, |p, k, v| {
            p.0.fri_proof.last_layer_poly.first_mut().map(|x| *limb(x, k) = M31(v)).is_some()
        }),
    ];
    let fixtures = base_fixtures();
    for (name, limbs, edit) in containers {
        let mut checked = 0;
        for f in &fixtures {
            let proof = decode(&f.proof).unwrap();
            for k in 0..limbs {
                for v in [P, u32::MAX] {
                    let mut q = proof.clone();
                    if !edit(&mut q, k, v) {
                        continue;
                    }
                    let verdict = quietly(|| verify_sound_core(&f.statement, &f.fri_params, &encode(&q)));
                    assert_eq!(verdict, Some(Err("14 NonCanonicalFieldElement".into())), "{}: {name} limb {k} = {v}", f.name);
                    checked += 1;
                }
            }
        }
        assert!(checked > 0, "no fixture has any {name}");
        report(&format!("SOUND CORE REJECTS NON-CANONICAL {name}: {checked} cases\n"));
    }
}

/// Why `decode` rejects trailing bytes: plain `bincode::deserialize` accepts them.
#[test]
fn plain_bincode_ignores_trailing_bytes() {
    let f = fixture("wide_fib_small");
    let padded = [f.proof.as_slice(), &[0u8; 8]].concat();
    assert!(bincode::deserialize::<Proof>(&padded).is_ok());
    assert!(decode(&padded).is_err());
}

#[test]
fn oracle_does_not_panic_on_hostile_statement_or_parameters() {
    let f = fixture("wide_fib_small");
    let p = f.fri_params;
    let cases = [
        // Huge log_n_rows values (31, u32::MAX) are left out until checked under a memory cap: the
        // statement is fixed by the program, not hostile input, and it sizes the verifier's work.
        (Statement { log_n_rows: 0 }, p),
        (f.statement, FriParams { log_blowup_factor: 0, ..p }),
        (f.statement, FriParams { fold_step: 0, ..p }),
        // n_queries = 0 is left out: upstream's draw_queries (core/queries.rs) pushes before comparing
        // the count, so it loops forever allocating. The program pins n_queries > 0.
        (f.statement, FriParams { pow_bits: u32::MAX, ..p }),
    ];
    let verdicts = quietly(|| {
        cases.map(|(s, fp)| {
            report(&format!("hostile case: {s:?} {fp:?}\n"));
            verify_native(&s, &fp, &f.proof)
        })
    });
    for ((statement, fri_params), verdict) in cases.iter().zip(verdicts) {
        assert!(verdict.is_err(), "{statement:?} {fri_params:?}");
    }
}

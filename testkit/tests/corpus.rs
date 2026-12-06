//! The differential reference: every fixture is accepted, every mutant is rejected.
//! `cargo test --release` in testkit/ is the whole run; the counts go to stderr uncaptured, so the
//! log is the record. On a shared machine, cap memory:
//! `prlimit --as=1800000000 -- cargo test --release -- --test-threads 1`.

use std::collections::BTreeMap;

/// Like `println!`, but straight to stderr, which libtest does not capture, so counts show in every run.
macro_rules! report {
    ($($t:tt)*) => {{
        use std::io::Write;
        let _ = writeln!(std::io::stderr(), $($t)*);
    }};
}

use aten_testkit::mutate::{Mutant, for_each_mutant, regions};
use aten_testkit::*;
use stwo::core::fields::m31::{M31, P};
use stwo::core::fields::qm31::SecureField;
use stwo::core::fri::FriParams;

/// Classes of mutant the bare oracle accepts. Each one is a finding, listed in
/// docs/plan/m0/NOTES-0.1b.md with the check the program must add.
const CONFIG_ONLY: &str = "only bytes inside the proof's config field changed: verify() never reads that field";
const EXTRA_ROOT: &str = "extra commitment root before the last: the caller reads roots 0 and 1, verify() reads the last";
const POW_BITS_ZERO: &str = "verifier pow_bits = 0: a 0-bit check passes any nonce and FriParams are not in the transcript";
const N_QUERIES_UP: &str = "verifier n_queries + 1: not in the transcript; the 71st query repeats a position (64-position domain)";
const CLASSES: [&str; 4] = [CONFIG_ONLY, EXTRA_ROOT, POW_BITS_ZERO, N_QUERIES_UP];

/// The known class of an accepted mutant, by exact rule: a config acceptance must change bytes only
/// inside the config field's byte range, and the others must match their label exactly.
fn known_class(f: &Fixture, config_end: usize, m: &Mutant) -> Option<&'static str> {
    let same_target = m.statement == f.meta.statement && m.fri_params == f.meta.fri_params;
    let only_config_changed = m.bytes.len() == f.proof.len()
        && m.bytes.iter().zip(&f.proof).enumerate().all(|(i, (a, b))| a == b || i < config_end);
    match m.label.as_str() {
        _ if same_target && only_config_changed => Some(CONFIG_ONLY),
        "struct:commitments: extra root inserted before the last" if same_target => Some(EXTRA_ROOT),
        "statement:pow_bits = 0" => Some(POW_BITS_ZERO),
        "statement:n_queries + 1" if f.meta.name == "wf-keccak-default-log5" => Some(N_QUERIES_UP),
        _ => None,
    }
}

/// How many accepted mutants of each class a fixture must produce. A drift either way fails the test.
/// Config: 32 bytes x 8 bit flips + 4 structural config edits.
fn expected_count(fixture: &str, class: &str) -> usize {
    match class {
        CONFIG_ONLY => 260,
        EXTRA_ROOT | POW_BITS_ZERO => 1,
        N_QUERIES_UP => usize::from(fixture == "wf-keccak-default-log5"),
        _ => unreachable!(),
    }
}

thread_local! {
    static PANIC_AT: std::cell::RefCell<String> = Default::default();
    static QUIET: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Runs `f` with this thread's panic messages silenced (the oracle catches upstream panics; thousands
/// of them would flood the log). The location of the last panic on this thread is kept in `PANIC_AT`.
/// The hook is installed once and is per thread, so tests running in parallel do not interfere.
fn quietly<T>(f: impl FnOnce() -> T) -> T {
    static HOOK: std::sync::Once = std::sync::Once::new();
    HOOK.call_once(|| {
        let default = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let at = info.location().map(|l| format!("{}:{}", l.file(), l.line())).unwrap_or_default();
            PANIC_AT.with(|p| *p.borrow_mut() = at);
            if !QUIET.get() {
                default(info);
            }
        }));
    });
    QUIET.set(true);
    let out = f();
    QUIET.set(false);
    out
}

#[test]
fn every_fixture_is_accepted() {
    let fixtures = load_fixtures();
    assert!(fixtures.iter().any(|f| f.meta.fri_params.n_queries == 3), "need a small-configuration fixture");
    assert!(
        fixtures.iter().any(|f| f.meta.fri_params == FriParams::new(26, 0, 1, 70, 1)),
        "need a Cairo-default-configuration fixture"
    );
    for f in &fixtures {
        verify_native(&f.meta.statement, &f.meta.fri_params, &f.proof)
            .unwrap_or_else(|e| panic!("{}: rejected: {e}", f.meta.name));
        precheck(&f.meta.statement, &f.meta.fri_params, &f.proof)
            .unwrap_or_else(|e| panic!("{}: fails precheck: {e}", f.meta.name));
        report!("accepted {} ({} bytes)", f.meta.name, f.proof.len());
    }
    report!("PROOFS ACCEPTED: {} of {}", fixtures.len(), fixtures.len());
}

#[test]
fn every_mutant_is_rejected() {
    let fixtures = load_fixtures();
    let mut total = 0;
    let mut total_errors = 0;
    let mut accepted = 0;
    let mut unexplained: Vec<String> = Vec::new();
    let mut drift: Vec<String> = Vec::new();
    let mut panics: Vec<String> = Vec::new();
    for f in &fixtures {
        let config_end = regions(&decode(&f.proof).unwrap())[0].1.end;
        let mut by_kind: BTreeMap<String, usize> = BTreeMap::new();
        let mut by_class: BTreeMap<&str, usize> = CLASSES.iter().map(|c| (*c, 0)).collect();
        let mut n_panics = 0;
        let mut n_accepted = 0;
        let mut n_errors = 0;
        let mut n = 0;
        // Streamed: each mutant is built, checked and dropped; only labels of findings are kept.
        quietly(|| {
            for_each_mutant(&f.meta.statement, &f.meta.fri_params, &f.proof, |m| {
                n += 1;
                *by_kind.entry(m.label.split(':').next().unwrap().to_string()).or_default() += 1;
                match verify_native(&m.statement, &m.fri_params, &m.bytes) {
                    Ok(()) => {
                        n_accepted += 1;
                        match known_class(f, config_end, &m) {
                            Some(class) => *by_class.get_mut(class).unwrap() += 1,
                            None => unexplained.push(format!("{}: {}", f.meta.name, m.label)),
                        }
                    }
                    Err(e) if e.starts_with(PANIC_PREFIX) => {
                        n_panics += 1;
                        let at = PANIC_AT.with(|p| p.borrow().clone());
                        let e = e.replace('\n', " ");
                        panics.push(format!("{}: {}: {e} at {}", f.meta.name, m.label, at.split("/src/").last().unwrap()));
                    }
                    Err(_) => n_errors += 1,
                }
            })
        });
        total += n;
        total_errors += n_errors;
        accepted += n_accepted;
        report!(
            "{}: {n} mutants {by_kind:?}, accepted {n_accepted}, rejected by error {n_errors}, rejected by an upstream panic {n_panics}",
            f.meta.name
        );
        for (class, count) in &by_class {
            let expected = expected_count(&f.meta.name, class);
            report!("  known accepted x{count} (expected {expected}): {class}");
            if *count != expected {
                drift.push(format!("{}: {count} accepted, expected {expected}: {class}", f.meta.name));
            }
        }
    }
    report!("MUTANTS CHECKED: {total} across {} proofs", fixtures.len());
    report!("MUTANTS ACCEPTED: {accepted}");
    report!("MUTANTS REJECTED BY AN ERROR: {total_errors}");
    report!("MUTANTS REJECTED BY AN UPSTREAM PANIC: {}", panics.len());
    for p in &panics {
        report!("  panic: {p}");
    }
    for a in &unexplained {
        report!("  UNEXPLAINED ACCEPTED: {a}");
    }
    for d in &drift {
        report!("  KNOWN CLASS COUNT DRIFT: {d}");
    }
    assert!(unexplained.is_empty(), "{} accepted mutants outside the known classes", unexplained.len());
    assert!(drift.is_empty(), "{} known-class counts differ from the expected", drift.len());
}

/// With the D1 byte-level checks (`precheck`) in front of the oracle, no mutant may be accepted:
/// those checks close every class in `CLASSES`.
#[test]
fn every_mutant_is_rejected_with_precheck() {
    let (mut total, mut by_precheck, mut by_verify, mut panics) = (0, 0, 0, 0);
    let mut accepted = Vec::new();
    quietly(|| {
        for f in &load_fixtures() {
            for_each_mutant(&f.meta.statement, &f.meta.fri_params, &f.proof, |m| {
                total += 1;
                if precheck(&m.statement, &m.fri_params, &m.bytes).is_err() {
                    by_precheck += 1;
                    return;
                }
                match verify_native(&m.statement, &m.fri_params, &m.bytes) {
                    Ok(()) => accepted.push(format!("{}: {}", f.meta.name, m.label)),
                    Err(e) if e.starts_with(PANIC_PREFIX) => panics += 1,
                    Err(_) => by_verify += 1,
                }
            })
        }
    });
    report!("STRICT MUTANTS CHECKED: {total}");
    report!("STRICT REJECTED BY PRECHECK: {by_precheck}");
    report!("STRICT REJECTED BY AN ERROR AFTER PRECHECK: {by_verify}");
    report!("STRICT REJECTED BY AN UPSTREAM PANIC AFTER PRECHECK: {panics}");
    report!("STRICT ACCEPTED: {}", accepted.len());
    for a in &accepted {
        report!("  STRICT ACCEPTED: {a}");
    }
    assert!(accepted.is_empty(), "{} mutants pass precheck and verify", accepted.len());
    // Anything that reaches upstream must be well formed enough not to panic it.
    assert_eq!(panics, 0, "mutants that pass precheck still panic upstream");
}

fn limb(v: &mut SecureField, k: usize) -> &mut M31 {
    match k {
        0 => &mut v.0.0,
        1 => &mut v.0.1,
        2 => &mut v.1.0,
        _ => &mut v.1.1,
    }
}

/// Every container of field elements in a proof, every limb: P and u32::MAX must be rejected by
/// `precheck` itself, whatever upstream would later do with them.
#[test]
fn precheck_rejects_non_canonical_values_in_every_container() {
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
    let fixtures = load_fixtures();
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
                    let verdict = precheck(&f.meta.statement, &f.meta.fri_params, &encode(&q));
                    assert_eq!(
                        verdict,
                        Err(String::from("precheck: non-canonical field element")),
                        "{}: {name} limb {k} = {v}",
                        f.meta.name
                    );
                    checked += 1;
                }
            }
        }
        assert!(checked > 0, "no fixture has any {name}");
        report!("PRECHECK REJECTS NON-CANONICAL {name}: {checked} cases");
    }
}

/// Why `decode` rejects trailing bytes: plain `bincode::deserialize` accepts them.
#[test]
fn plain_bincode_ignores_trailing_bytes() {
    let f = &load_fixtures()[0];
    let padded = [f.proof.as_slice(), &[0u8; 8]].concat();
    assert!(bincode::deserialize::<Proof>(&padded).is_ok());
    assert!(decode(&padded).is_err());
}

#[test]
fn oracle_does_not_panic_on_hostile_statement_or_parameters() {
    let f = &load_fixtures()[0];
    let p = f.meta.fri_params;
    let cases = [
        // Huge log_n_rows values (31, u32::MAX) are left out until checked under a memory cap: the
        // statement is fixed by the program, not hostile input, and it sizes the verifier's work.
        (Statement { log_n_rows: 0 }, p),
        (f.meta.statement, FriParams { log_blowup_factor: 0, ..p }),
        (f.meta.statement, FriParams { fold_step: 0, ..p }),
        // n_queries = 0 is left out: upstream's draw_queries (core/queries.rs) pushes before comparing
        // the count, so it loops forever allocating. The program must pin n_queries > 0.
        (f.meta.statement, FriParams { pow_bits: u32::MAX, ..p }),
    ];
    let verdicts = quietly(|| {
        cases.map(|(s, fp)| {
            report!("hostile case: {s:?} {fp:?}");
            verify_native(&s, &fp, &f.proof)
        })
    });
    for ((statement, fri_params), verdict) in cases.iter().zip(verdicts) {
        assert!(verdict.is_err(), "{statement:?} {fri_params:?}");
    }
}

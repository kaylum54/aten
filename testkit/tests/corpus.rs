//! The differential reference: every fixture is accepted, every mutant is rejected.
//! Run with `cargo test -- --nocapture` to see the counts.

use std::collections::BTreeMap;

use aten_testkit::mutate::mutants;
use aten_testkit::*;
use stwo::core::fri::FriParams;

/// Mutants the oracle accepts, with the reason. Each one is a finding, listed in
/// docs/plan/m0/NOTES-0.1b.md. A label matches if it contains the pattern. The test fails on any
/// accepted mutant not listed here, and on any entry here that no longer matches an accepted mutant.
const KNOWN_ACCEPTED: &[(&str, &str)] = &[
    ("[config]", "verify() never reads the proof's own config field; the verifier's config is used"),
    ("struct:config (inside the proof)", "same: the proof's config field is ignored"),
    (
        "struct:commitments: extra root inserted before the last",
        "the harness reads commitments[0..2] and verify() reads commitments.last(); nothing checks the count",
    ),
    (
        "statement:pow_bits = 0",
        "a 0-bit proof of work accepts any nonce and FriParams are not mixed into the channel",
    ),
    (
        "default-log5: statement:n_queries + 1",
        "n_queries is not mixed into the channel; the 71st query lands on a position the 70 already hit (64-position domain)",
    ),
];

thread_local! {
    static PANIC_AT: std::cell::RefCell<String> = Default::default();
}

/// Runs `f` with panic messages silenced (the oracle catches upstream panics; thousands of them would
/// flood the log). The location of the last panic on this thread is kept in `PANIC_AT`.
fn quietly<T>(f: impl FnOnce() -> T) -> T {
    std::panic::set_hook(Box::new(|info| {
        let at = info.location().map(|l| format!("{}:{}", l.file(), l.line())).unwrap_or_default();
        PANIC_AT.with(|p| *p.borrow_mut() = at);
    }));
    let out = f();
    let _ = std::panic::take_hook();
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
        println!("accepted {} ({} bytes)", f.meta.name, f.proof.len());
    }
    println!("PROOFS ACCEPTED: {} of {}", fixtures.len(), fixtures.len());
}

#[test]
fn every_mutant_is_rejected() {
    let fixtures = load_fixtures();
    let mut total = 0;
    let mut accepted: Vec<String> = Vec::new();
    let mut panics: Vec<String> = Vec::new();
    for f in &fixtures {
        let all = mutants(&f.meta.statement, &f.meta.fri_params, &f.proof);
        let mut by_kind: BTreeMap<&str, usize> = BTreeMap::new();
        let mut n_panics = 0;
        let mut n_accepted = 0;
        quietly(|| {
            for m in &all {
                *by_kind.entry(m.label.split(':').next().unwrap()).or_default() += 1;
                match verify_native(&m.statement, &m.fri_params, &m.bytes) {
                    Ok(()) => {
                        n_accepted += 1;
                        accepted.push(format!("{}: {}", f.meta.name, m.label));
                    }
                    Err(e) if e.starts_with(PANIC_PREFIX) => {
                        n_panics += 1;
                        let at = PANIC_AT.with(|p| p.borrow().clone());
                        let e = e.replace('\n', " ");
                        panics.push(format!("{}: {}: {e} at {}", f.meta.name, m.label, at.split("/src/").last().unwrap()));
                    }
                    Err(_) => {}
                }
            }
        });
        total += all.len();
        println!(
            "{}: {} mutants {:?}, accepted {n_accepted}, rejected by an upstream panic {n_panics}",
            f.meta.name,
            all.len(),
            by_kind
        );
    }
    println!("MUTANTS CHECKED: {total} across {} proofs", fixtures.len());
    println!("MUTANTS ACCEPTED: {}", accepted.len());
    println!("MUTANTS REJECTED BY AN UPSTREAM PANIC: {}", panics.len());
    for p in &panics {
        println!("  panic: {p}");
    }

    let mut unexplained = Vec::new();
    let mut hits = vec![0usize; KNOWN_ACCEPTED.len()];
    for a in &accepted {
        match KNOWN_ACCEPTED.iter().position(|(pattern, _)| a.contains(pattern)) {
            Some(i) => hits[i] += 1,
            None => unexplained.push(a),
        }
    }
    for ((pattern, reason), n) in KNOWN_ACCEPTED.iter().zip(&hits) {
        println!("  known accepted x{n}: {pattern} ({reason})");
    }
    for a in &unexplained {
        println!("  UNEXPLAINED ACCEPTED: {a}");
    }
    assert!(unexplained.is_empty(), "{} accepted mutants not explained in KNOWN_ACCEPTED", unexplained.len());
    let stale: Vec<_> = KNOWN_ACCEPTED.iter().zip(&hits).filter(|(_, n)| **n == 0).map(|(k, _)| k.0).collect();
    assert!(stale.is_empty(), "KNOWN_ACCEPTED entries that no mutant hits any more: {stale:?}");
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
        // Huge log_n_rows values are left out: the statement is fixed by the program, not hostile input,
        // and the verifier sizes allocations from it (log_n_rows = 31 exhausted WSL's 4 GB).
        (Statement { log_n_rows: 0 }, p),
        (f.meta.statement, FriParams { log_blowup_factor: 0, ..p }),
        (f.meta.statement, FriParams { fold_step: 0, ..p }),
        (f.meta.statement, FriParams { n_queries: 0, ..p }),
        (f.meta.statement, FriParams { pow_bits: u32::MAX, ..p }),
    ];
    let verdicts = quietly(|| {
        cases.map(|(s, fp)| {
            println!("hostile case: {s:?} {fp:?}");
            verify_native(&s, &fp, &f.proof)
        })
    });
    for ((statement, fri_params), verdict) in cases.iter().zip(verdicts) {
        assert!(verdict.is_err(), "{statement:?} {fri_params:?}");
    }
}

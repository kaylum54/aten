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

use aten_testkit::mutate::for_each_mutant;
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
    let mut accepted: Vec<String> = Vec::new();
    let mut panics: Vec<String> = Vec::new();
    for f in &fixtures {
        let mut by_kind: BTreeMap<String, usize> = BTreeMap::new();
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
                        accepted.push(format!("{}: {}", f.meta.name, m.label));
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
        report!(
            "{}: {n} mutants {by_kind:?}, accepted {n_accepted}, rejected by error {n_errors}, rejected by an upstream panic {n_panics}",
            f.meta.name
        );
    }
    report!("MUTANTS CHECKED: {total} across {} proofs", fixtures.len());
    report!("MUTANTS ACCEPTED: {}", accepted.len());
    report!("MUTANTS REJECTED BY AN ERROR: {total_errors}");
    report!("MUTANTS REJECTED BY AN UPSTREAM PANIC: {}", panics.len());
    for p in &panics {
        report!("  panic: {p}");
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
        report!("  known accepted x{n}: {pattern} ({reason})");
    }
    for a in &unexplained {
        report!("  UNEXPLAINED ACCEPTED: {a}");
    }
    assert!(unexplained.is_empty(), "{} accepted mutants not explained in KNOWN_ACCEPTED", unexplained.len());
    let stale: Vec<_> = KNOWN_ACCEPTED.iter().zip(&hits).filter(|(_, n)| **n == 0).map(|(k, _)| k.0).collect();
    assert!(stale.is_empty(), "KNOWN_ACCEPTED entries that no mutant hits any more: {stale:?}");
}

/// With the D1 byte-level checks (`precheck`) in front of the oracle, no mutant may be accepted:
/// those checks close every class in `KNOWN_ACCEPTED`.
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

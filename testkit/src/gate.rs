//! The step 0.2 gate (docs/plan/m0/BRIEF-0.2c-integration.md). Every mutant gets two verdicts: raw
//! upstream ([`verify_native`]) and the sound core ([`verify_sound_core`]). The sound core must never
//! accept a mutant and never panic. The counts per mutant class must equal `tests/expected/<test>.md`,
//! so drift either way fails.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::Path;
use std::time::Instant;

use crate::mutate::Mutant;
use crate::{Fixture, PANIC_AT, PANIC_PREFIX, quietly, verify_native, verify_sound_core};

const ACCEPTED: &str = "accepted";
const PANICKED: &str = "panicked";
/// The sound core has no such configuration (see [`verify_sound_core`]).
const NOT_APPLICABLE: &str = "n/a";

/// Straight to stderr, which libtest does not capture, in one write so tests running in parallel do
/// not interleave their tables.
pub fn report(text: &str) {
    let _ = std::io::stderr().write_all(text.as_bytes());
}

/// The verdict's label: `accepted`, `panicked at <file:line>`, `n/a`, or the rejection's kind or
/// error code. Call it straight after the verifier, while `PANIC_AT` still holds its panic.
fn label(verdict: Option<Result<(), String>>) -> String {
    match verdict {
        None => NOT_APPLICABLE.into(),
        Some(Ok(())) => ACCEPTED.into(),
        Some(Err(e)) if e.starts_with(PANIC_PREFIX) => {
            let at = PANIC_AT.with(|p| p.borrow().clone());
            // Without the path up to the crate's `src/`, so checkouts in other folders print the same.
            format!("{PANICKED} at {}", at.rsplit("/src/").next().unwrap_or_default())
        }
        Some(Err(e)) => e,
    }
}

#[derive(Default)]
struct Row {
    mutants: usize,
    raw: BTreeMap<String, usize>,
    core: BTreeMap<String, usize>,
}

fn counts(map: &BTreeMap<String, usize>, skip: &[&str]) -> String {
    let parts: Vec<String> = map.iter().filter(|(k, _)| !skip.contains(&k.as_str())).map(|(k, n)| format!("{k} x{n}")).collect();
    if parts.is_empty() { "-".into() } else { parts.join("; ") }
}

fn add(into: &mut Row, from: &Row) {
    into.mutants += from.mutants;
    for (k, n) in &from.raw {
        *into.raw.entry(k.clone()).or_default() += n;
    }
    for (k, n) in &from.core {
        *into.core.entry(k.clone()).or_default() += n;
    }
}

/// One markdown table: a row per key.
fn table(title: &str, key: &str, rows: &BTreeMap<String, Row>) -> String {
    let mut t = format!("#### {title}\n\n| {key} | mutants | raw accepted | raw panicked | raw rejected by | sound core |\n|---|---:|---:|---:|---|---|\n");
    for (k, r) in rows {
        let accepted = r.raw.get(ACCEPTED).copied().unwrap_or_default();
        let panicked: usize = r.raw.iter().filter(|(k, _)| k.starts_with(PANICKED)).map(|(_, n)| n).sum();
        let _ = writeln!(
            t,
            "| {k} | {} | {accepted} | {panicked} | {} | {} |",
            r.mutants,
            counts(&r.raw, &[ACCEPTED]),
            counts(&r.core, &[])
        );
    }
    t.push('\n');
    t
}

/// Checks every mutant `generate` makes from each fixture with both verifiers and prints, per fixture,
/// a summary by label group and the table by class (a label's text before ` | `). Fails on any gate
/// failure (the sound core accepts a mutant, panics, or rejects the fixture itself) and on any
/// difference between the class tables and `tests/expected/<test>.md`.
pub fn run(test: &str, fixtures: &[Fixture], generate: impl Fn(&Fixture, &mut dyn FnMut(Mutant))) {
    let mut gate = Vec::new();
    let mut observed = String::new();
    let (mut total, mut not_applicable) = (0, 0);
    for f in fixtures {
        if let Some(Err(e)) = verify_sound_core(&f.statement, &f.fri_params, &f.proof) {
            gate.push(format!("GATE FAILURE: {}: the fixture itself is rejected by the sound core: {e}", f.name));
        }
        let start = Instant::now();
        let mut classes: BTreeMap<String, Row> = BTreeMap::new();
        // Streamed: each mutant is built, checked both ways and dropped.
        quietly(|| {
            generate(f, &mut |m: Mutant| {
                let raw = label(Some(verify_native(&m.statement, &m.fri_params, &m.bytes)));
                let core = label(verify_sound_core(&m.statement, &m.fri_params, &m.bytes));
                if core == ACCEPTED || core.starts_with(PANICKED) {
                    gate.push(format!("GATE FAILURE: {}: {}: sound core {core}", f.name, m.label));
                }
                let row = classes.entry(m.label.split(" | ").next().unwrap().to_string()).or_default();
                row.mutants += 1;
                *row.raw.entry(raw).or_default() += 1;
                *row.core.entry(core).or_default() += 1;
            })
        });
        let mut groups: BTreeMap<String, Row> = BTreeMap::new();
        for (class, row) in &classes {
            add(groups.entry(class.split(':').next().unwrap().to_string()).or_default(), row);
        }
        let n: usize = classes.values().map(|r| r.mutants).sum();
        let na: usize = classes.values().map(|r| r.core.get(NOT_APPLICABLE).copied().unwrap_or_default()).sum();
        total += n;
        not_applicable += na;
        let class_table = table(&format!("{test}: {} ({n} mutants)", f.name), "class", &classes);
        report(&format!(
            "{test}: {}: {n} mutants in {:.1} s\n\n{}{class_table}",
            f.name,
            start.elapsed().as_secs_f64(),
            table(&format!("{test}: {} by group", f.name), "group", &groups)
        ));
        observed.push_str(&class_table);
    }
    report(&format!(
        "GATE {test}: {total} mutants, {} sound-core gate failures, sound core not applicable to {not_applicable}\n",
        gate.len()
    ));
    for g in &gate {
        report(&format!("  {g}\n"));
    }

    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/expected").join(format!("{test}.md"));
    let expected = std::fs::read_to_string(&path).unwrap_or_default().replace("\r\n", "\n");
    let drift = expected.trim_end() != observed.trim_end();
    if drift {
        report(&format!("COUNT DRIFT: {test}: the class tables above differ from {}\n", path.display()));
        let exp: Vec<&str> = expected.lines().collect();
        let obs: Vec<&str> = observed.lines().collect();
        for l in obs.iter().filter(|l| !exp.contains(l)).take(40) {
            report(&format!("  observed, not expected: {l}\n"));
        }
        for l in exp.iter().filter(|l| !obs.contains(l)).take(40) {
            report(&format!("  expected, not observed: {l}\n"));
        }
    }
    assert!(gate.is_empty(), "{} GATE FAILURES in {test}", gate.len());
    assert!(!drift, "COUNT DRIFT in {test}: update tests/expected/{test}.md from the tables printed above");
}

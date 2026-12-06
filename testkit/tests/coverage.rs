//! The sound core's acceptance test (docs/plan/m0/BRIEF-0.2b-coverage.md). Every mutant gets three
//! verdicts: raw upstream (`verify_native`), today's `precheck` then upstream, and the sound core
//! (`verify_sound_core`, not available until the integration step wires it).
//!
//! The gap list is every mutant class that `precheck` then upstream accepts, or rejects only by an
//! upstream panic. `GAPS` holds its exact counts, so drift either way fails. Once the sound core is
//! wired, every mutant, gap classes included, must get an ordinary error from it.
//! Run: `cargo test --release --test coverage -- --nocapture` in testkit/; counts go to stderr.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

/// Like `println!`, but straight to stderr, which libtest does not capture, so counts show in every run.
macro_rules! report {
    ($($t:tt)*) => {{
        use std::io::Write;
        let _ = writeln!(std::io::stderr(), $($t)*);
    }};
}

use aten_testkit::mutate::{Mutant, for_each_bit_flip, for_each_coverage_mutant};
use aten_testkit::*;

const SHAPE: &str = "D5 decode_checked: every vector length equal to the value the statement and configuration fix";
const EMPTY_TREE: &str =
    "D5 decode_checked: the preprocessed tree commits no columns, so its witness must be empty (upstream skips a height-0 tree)";
const LAST_LAYER: &str =
    "D5 decode_checked: last-layer log_size equal to log_last_layer_degree_bound, and coeffs.len() equal to 1 << log_size";
const CONFIG: &str = "D1/D5: configuration is a program constant and bind_transcript mixes it into the channel";

/// The gap list: (fixture or `*` for every fixture, class, accepted, rejected by an upstream panic, the
/// D1 or D5 rule that closes it). A fixture's own row replaces the `*` row for the same class.
const GAPS: &[(&str, &str, usize, usize, &str)] = &[
    ("*", "shape:sampled_values[1] emptied", 0, 1, SHAPE),
    ("*", "shape:sampled_values[1] last column removed", 0, 1, SHAPE),
    ("*", "shape:sampled_values[1][0] shortened", 0, 1, SHAPE),
    ("*", "shape:sampled_values[1][0] lengthened", 0, 1, SHAPE),
    ("*", "shape:queried_values[1] emptied", 0, 1, SHAPE),
    ("*", "shape:queried_values[1] last column removed", 0, 1, SHAPE),
    ("*", "shape:queried_values[1] column added", 0, 1, SHAPE),
    ("*", "shape:queried_values[1][0] shortened", 0, 1, SHAPE),
    ("*", "shape:queried_values[1][0] lengthened", 0, 1, SHAPE),
    ("*", "shape:queried_values[2] emptied", 0, 1, SHAPE),
    ("*", "shape:queried_values[2] last column removed", 0, 1, SHAPE),
    ("*", "shape:queried_values[2] column added", 0, 1, SHAPE),
    ("*", "shape:queried_values[2][0] shortened", 0, 1, SHAPE),
    ("*", "shape:queried_values[2][0] lengthened", 0, 1, SHAPE),
    ("*", "shape:decommitments: empty entry appended", 0, 1, SHAPE),
    ("*", "shape:decommitments: last entry removed", 0, 1, SHAPE),
    ("*", "shape:decommitments[0] witness: 1 digest appended", 1, 0, EMPTY_TREE),
    ("*", "shape:decommitments[0] witness: 1000 digests appended", 1, 0, EMPTY_TREE),
    ("*", "shape:fri last_layer_poly log_size = 64", 0, 1, LAST_LAYER),
    ("*", "config:pow_bits = 0", 1, 0, CONFIG),
    ("*", "config:n_queries - 1", 0, 1, CONFIG),
    ("*", "config:n_queries + 1", 0, 1, CONFIG),
    ("wf-keccak-default-log5", "config:n_queries + 1", 1, 0, CONFIG),
    ("wf-keccak-default-log5", "config:log_blowup_factor + 1", 0, 1, CONFIG),
    ("wf-keccak-default-log8", "config:log_blowup_factor + 1", 0, 1, CONFIG),
    ("wf-keccak-small-log5", "flip:[fri.last_layer_poly]", 0, 26, LAST_LAYER),
    ("wf-keccak-small-log8", "flip:[fri.last_layer_poly]", 0, 26, LAST_LAYER),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    Accepted,
    Error,
    Panic,
    NotAvailable,
}

fn verdict(result: Option<Result<(), String>>) -> Verdict {
    match result {
        None => Verdict::NotAvailable,
        Some(Ok(())) => Verdict::Accepted,
        Some(Err(e)) if e.starts_with(PANIC_PREFIX) => Verdict::Panic,
        Some(Err(_)) => Verdict::Error,
    }
}

/// Verdict counts of one column, indexed by `Verdict as usize`.
fn column(counts: &[usize; 4]) -> String {
    if counts[Verdict::NotAvailable as usize] > 0 {
        return format!("not available x{}", counts[Verdict::NotAvailable as usize]);
    }
    format!("accepted {}, error {}, panic {}", counts[0], counts[1], counts[2])
}

#[derive(Default)]
struct Tally {
    mutants: usize,
    native: [usize; 4],
    strict: [usize; 4],
    core: [usize; 4],
}

#[derive(Default)]
struct Gap {
    accepted: usize,
    panics: usize,
    at: BTreeSet<String>,
}

fn rule(class: &str) -> &'static str {
    GAPS.iter().find(|g| g.1 == class).map_or("NOT IN GAPS", |g| g.4)
}

/// The expected gap counts for one fixture, restricted to the given label groups.
fn expected_gaps(fixture: &str, groups: &[&str]) -> BTreeMap<String, (usize, usize)> {
    let mut expected = BTreeMap::new();
    for who in ["*", fixture] {
        for &(w, class, accepted, panics, _) in GAPS {
            if w == who && groups.contains(&class.split(':').next().unwrap()) {
                expected.insert(class.to_string(), (accepted, panics));
            }
        }
    }
    expected.retain(|_, v| *v != (0, 0));
    expected
}

/// Checks every mutant `generate` makes for each fixture three ways, prints counts per label group and
/// the gap list, and fails on gap-count drift or on any sound-core verdict other than an ordinary error.
fn run(fixtures: &[Fixture], groups: &[&str], generate: impl Fn(&Fixture, &mut dyn FnMut(Mutant))) {
    let mut drift = Vec::new();
    let mut paste = Vec::new();
    let mut core_failures = Vec::new();
    for f in fixtures {
        let (s, fp) = (&f.meta.statement, &f.meta.fri_params);
        if let Some(Err(e)) = verify_sound_core(s, fp, &f.proof) {
            core_failures.push(format!("{}: the fixture itself is rejected: {e}", f.meta.name));
        }
        let start = Instant::now();
        let mut tallies: BTreeMap<String, Tally> = BTreeMap::new();
        let mut gaps: BTreeMap<String, Gap> = BTreeMap::new();
        // Streamed: each mutant is built, checked three ways and dropped.
        quietly(|| {
            generate(f, &mut |m: Mutant| {
                let native = verdict(Some(verify_native(&m.statement, &m.fri_params, &m.bytes)));
                let at = PANIC_AT.with(|p| p.borrow().clone());
                let strict = if precheck(&m.statement, &m.fri_params, &m.bytes).is_err() { Verdict::Error } else { native };
                let core = verdict(verify_sound_core(&m.statement, &m.fri_params, &m.bytes));
                let t = tallies.entry(m.label.split(':').next().unwrap().to_string()).or_default();
                t.mutants += 1;
                t.native[native as usize] += 1;
                t.strict[strict as usize] += 1;
                t.core[core as usize] += 1;
                let class = m.label.split(" | ").next().unwrap();
                if strict == Verdict::Accepted {
                    gaps.entry(class.to_string()).or_default().accepted += 1;
                } else if strict == Verdict::Panic {
                    let g = gaps.entry(class.to_string()).or_default();
                    g.panics += 1;
                    g.at.insert(at.split("/src/").last().unwrap().to_string());
                }
                if matches!(core, Verdict::Accepted | Verdict::Panic) {
                    core_failures.push(format!("{}: {}: sound core {core:?}", f.meta.name, m.label));
                }
            })
        });
        let n: usize = tallies.values().map(|t| t.mutants).sum();
        report!("{}: {n} mutants in {:.1} s", f.meta.name, start.elapsed().as_secs_f64());
        for (group, t) in &tallies {
            report!(
                "  {group}: {} mutants | upstream: {} | precheck then upstream: {} | sound core: {}",
                t.mutants,
                column(&t.native),
                column(&t.strict),
                column(&t.core)
            );
        }
        for (class, g) in &gaps {
            report!(
                "  GAP {}: {class}: accepted {}, upstream panic {} {:?} | closed by: {}",
                f.meta.name,
                g.accepted,
                g.panics,
                g.at,
                rule(class)
            );
            paste.push(format!("    (\"{}\", \"{class}\", {}, {}, ...),", f.meta.name, g.accepted, g.panics));
        }
        let observed: BTreeMap<String, (usize, usize)> =
            gaps.iter().map(|(c, g)| (c.clone(), (g.accepted, g.panics))).collect();
        let expected = expected_gaps(&f.meta.name, groups);
        let classes: BTreeSet<&String> = observed.keys().chain(expected.keys()).collect();
        for class in classes {
            let (o, e) = (observed.get(class).copied().unwrap_or_default(), expected.get(class).copied().unwrap_or_default());
            if o != e {
                drift.push(format!("{}: {class}: (accepted, panics) {o:?}, expected {e:?}", f.meta.name));
            }
        }
    }
    for d in &drift {
        report!("  GAP COUNT DRIFT: {d}");
    }
    if !drift.is_empty() {
        report!("Observed gap rows, for GAPS:");
        for p in &paste {
            report!("{p}");
        }
    }
    for c in &core_failures {
        report!("  SOUND CORE FAILURE: {c}");
    }
    assert!(drift.is_empty(), "{} gap counts differ from GAPS", drift.len());
    assert!(core_failures.is_empty(), "{} sound-core verdicts are not an ordinary rejection", core_failures.len());
}

/// Shape, targeted value and coordinated configuration mutants on every fixture.
#[test]
fn coverage_gap_list() {
    run(&load_fixtures(), &["shape", "value", "config"], |f, visit| {
        for_each_coverage_mutant(&f.meta.statement, &f.meta.fri_params, &f.proof, visit)
    });
}

/// Every bit of every byte of one small fixture. One test per fixture, so libtest runs them in parallel.
fn exhaustive_bit_flips(name: &str) {
    let fixture: Vec<Fixture> = load_fixtures().into_iter().filter(|f| f.meta.name == name).collect();
    assert_eq!(fixture.len(), 1, "no fixture {name}");
    run(&fixture, &["flip"], |f, visit| for_each_bit_flip(&f.meta.statement, &f.meta.fri_params, &f.proof, visit));
}

#[test]
fn exhaustive_bit_flips_small_log5() {
    exhaustive_bit_flips("wf-keccak-small-log5");
}

#[test]
fn exhaustive_bit_flips_small_log8() {
    exhaustive_bit_flips("wf-keccak-small-log8");
}

/// The fuzz targets save a reproducer for each new upstream panic location in `fixtures/crashes/`.
/// Each must be rejected under every fixture's statement and parameters, by upstream alone and with
/// precheck in front. Prints whether each rejection is an error or a panic.
#[test]
fn saved_panic_reproducers_are_rejected() {
    let dir = fixtures_dir().join("crashes");
    let mut paths: Vec<_> = match std::fs::read_dir(&dir) {
        Ok(entries) => entries.map(|e| e.unwrap().path()).filter(|p| p.is_file()).collect(),
        Err(_) => Vec::new(),
    };
    paths.sort();
    report!("CRASH REPRODUCERS: {} in {}", paths.len(), dir.display());
    let fixtures = load_fixtures();
    let mut accepted = Vec::new();
    quietly(|| {
        for path in &paths {
            let bytes = std::fs::read(path).unwrap();
            let name = path.file_name().unwrap().to_string_lossy();
            for f in &fixtures {
                let (s, fp) = (&f.meta.statement, &f.meta.fri_params);
                let native = verdict(Some(verify_native(s, fp, &bytes)));
                let strict = if precheck(s, fp, &bytes).is_err() { Verdict::Error } else { native };
                report!("  {name} under {}: upstream {native:?}, precheck then upstream {strict:?}", f.meta.name);
                if native == Verdict::Accepted || strict == Verdict::Accepted {
                    accepted.push(format!("{name} under {}", f.meta.name));
                }
            }
        }
    });
    assert!(accepted.is_empty(), "reproducers accepted: {accepted:?}");
}

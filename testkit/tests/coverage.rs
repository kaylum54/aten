//! The step 0.2 gate on the sound core's coverage mutants (docs/plan/m0/BRIEF-0.2b-coverage.md):
//! shape, targeted value and coordinated configuration mutants, single-bit flips, and the fuzzers'
//! saved panic reproducers. Every one gets two verdicts, raw upstream and the sound core; the sound
//! core must reject each with an ordinary error. See `aten_testkit::gate`.
//! Run: `cargo test --release --test coverage -- --nocapture` in testkit/; tables go to stderr.

use aten_testkit::gate::{report, run};
use aten_testkit::mutate::{for_each_bit_flip, for_each_coverage_mutant};
use aten_testkit::*;

/// Shape, targeted value and coordinated configuration mutants on every base fixture.
#[test]
fn coverage_classes() {
    run("coverage", &base_fixtures(), |f, visit| for_each_coverage_mutant(&f.statement, &f.fri_params, &f.proof, visit));
}

/// Every bit of every byte of the small fixture (D5: every byte of an accepted proof is covered).
#[test]
fn exhaustive_bit_flips_small() {
    run("flips-small", &[fixture("wide_fib_small")], |f, visit| {
        for_each_bit_flip(&f.statement, &f.fri_params, &f.proof, true, visit)
    });
}

/// One bit per byte, in rotation, of the Cairo-default log5 fixture. Exhaustive flips would be
/// 190,304 mutants with two full verifications each, well past the brief's five minutes.
#[test]
fn bit_flips_cairo_log5_one_per_byte() {
    run("flips-cairo-log5", &[fixture("wide_fib_cairo_log5")], |f, visit| {
        for_each_bit_flip(&f.statement, &f.fri_params, &f.proof, false, visit)
    });
}

/// The fuzz targets save a reproducer for each new panic location in `fixtures/crashes/`. Each must
/// be rejected under every base fixture's statement, by the sound core with an ordinary error. The
/// folder's contents depend on the machine's fuzz runs, so this has no expected table.
#[test]
fn saved_panic_reproducers_are_rejected() {
    let mut paths: Vec<_> = match std::fs::read_dir(crashes_dir()) {
        Ok(entries) => entries.map(|e| e.unwrap().path()).filter(|p| p.is_file()).collect(),
        Err(_) => Vec::new(),
    };
    paths.sort();
    report(&format!("CRASH REPRODUCERS: {} in {}\n", paths.len(), crashes_dir().display()));
    let fixtures = base_fixtures();
    let mut failures = Vec::new();
    quietly(|| {
        for path in &paths {
            let bytes = std::fs::read(path).unwrap();
            let name = path.file_name().unwrap().to_string_lossy();
            for f in &fixtures {
                let raw = verify_native(&f.statement, &f.fri_params, &bytes);
                let core = verify_sound_core(&f.statement, &f.fri_params, &bytes).expect("base fixtures use a sound-core configuration");
                report(&format!("  {name} under {}: raw upstream {raw:?}, sound core {core:?}\n", f.name));
                if core.as_ref().is_ok_and(|_| bytes != f.proof) || core.is_err_and(|e| e.starts_with(PANIC_PREFIX)) {
                    failures.push(format!("GATE FAILURE: reproducer {name} under {}", f.name));
                }
            }
        }
    });
    assert!(failures.is_empty(), "{failures:?}");
}

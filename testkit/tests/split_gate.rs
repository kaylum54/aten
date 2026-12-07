//! Step 0.4c differential gate (D9 condition 4): runs the D8 rejection corpus (named wrong
//! fixtures, byte/structure/statement mutants, coverage mutants, and all single-bit flips of
//! `wide_fib_small` and `wide_fib_cairo_log5`) through both `verify` (`verify_sound_core`) and
//! `split::step` (`verify_split_core`).
//!
//! Requirements:
//! - Every base fixture and over-budget fixture (`wide_fib_cairo_log14`) is accepted by `split`.
//! - Zero mutants accepted and zero panics in `split`.
//! - Every mutant gets the same accept/reject outcome from `split` as from `verify`.
//! - Mutants whose numeric error code differs between `verify` and `split` are counted and
//!   reported by `(verify_code, split_code)` pair.

use std::collections::BTreeMap;
use std::time::Instant;

use aten_testkit::gate::report;
use aten_testkit::mutate::{Mutant, for_each_bit_flip, for_each_coverage_mutant, for_each_mutant};
use aten_testkit::*;

fn numeric_code(err: &str) -> &str {
    err.split_whitespace().next().unwrap_or(err)
}

fn run_split_gate(
    suite: &str,
    fixtures: &[Fixture],
    generate: impl Fn(&Fixture, &mut dyn FnMut(Mutant)),
) {
    let start = Instant::now();
    let mut total = 0usize;
    let mut applicable = 0usize;
    let mut not_applicable = 0usize;
    let mut failures: Vec<String> = Vec::new();
    let mut code_diffs: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut detail_diffs: BTreeMap<(String, String), usize> = BTreeMap::new();

    for f in fixtures {
        assert_eq!(
            verify_split_core(&f.statement, &f.fri_params, &f.proof),
            Some(Ok(())),
            "{suite}: base fixture {} rejected by split path",
            f.name
        );

        quietly(|| {
            generate(f, &mut |m: Mutant| {
                total += 1;
                let core = verify_sound_core(&m.statement, &m.fri_params, &m.bytes);
                let split = verify_split_core(&m.statement, &m.fri_params, &m.bytes);
                match (core, split) {
                    (None, None) => {
                        not_applicable += 1;
                    }
                    (Some(c), Some(s)) => {
                        applicable += 1;
                        let c_ok = c.is_ok();
                        let s_ok = s.is_ok();
                        if s_ok {
                            failures.push(format!(
                                "SPLIT ACCEPTED: {}: {} (verify={c:?})",
                                f.name, m.label
                            ));
                        }
                        if let Err(ref e) = s
                            && e.starts_with(PANIC_PREFIX)
                        {
                            let at = PANIC_AT.with(|p| p.borrow().clone());
                            failures.push(format!(
                                "SPLIT PANICKED at {at}: {}: {} ({e})",
                                f.name, m.label
                            ));
                        }
                        if c_ok != s_ok {
                            failures.push(format!(
                                "OUTCOME MISMATCH: {}: {} (verify={c:?}, split={s:?})",
                                f.name, m.label
                            ));
                        }
                        if let (Err(ce), Err(se)) = (c, s) {
                            let cc = numeric_code(&ce);
                            let sc = numeric_code(&se);
                            if cc != sc {
                                *code_diffs.entry((cc.to_string(), sc.to_string())).or_default() +=
                                    1;
                                *detail_diffs.entry((ce, se)).or_default() += 1;
                            }
                        }
                    }
                    (c, s) => {
                        failures.push(format!(
                            "APPLICABILITY MISMATCH: {}: {} (verify={c:?}, split={s:?})",
                            f.name, m.label
                        ));
                    }
                }
            });
        });
    }

    let diff_total: usize = code_diffs.values().sum();
    let mut msg = format!(
        "SPLIT GATE {suite}: total={total}, applicable={applicable}, n/a={not_applicable}, \
         failures={}, differing_error_codes={diff_total} ({:.1} s)\n",
        failures.len(),
        start.elapsed().as_secs_f64()
    );
    if !code_diffs.is_empty() {
        msg.push_str("  differing numeric error code pairs (verify_code -> split_code: count):\n");
        for ((vc, sc), n) in &code_diffs {
            msg.push_str(&format!("    ({vc}, {sc}): {n}\n"));
        }
        msg.push_str("  differing full error pairs (verify -> split: count):\n");
        for ((ve, se), n) in &detail_diffs {
            msg.push_str(&format!("    ({ve} -> {se}): {n}\n"));
        }
    }
    for fail in failures.iter().take(20) {
        msg.push_str(&format!("  {fail}\n"));
    }
    report(&msg);
    assert!(
        failures.is_empty(),
        "{} SPLIT GATE FAILURES in {suite}",
        failures.len()
    );
}

#[test]
fn split_accepts_base_and_over_budget_fixtures() {
    for f in base_fixtures() {
        assert_eq!(
            verify_sound_core(&f.statement, &f.fri_params, &f.proof),
            Some(Ok(())),
            "{}: verify_sound_core",
            f.name
        );
        assert_eq!(
            verify_split_core(&f.statement, &f.fri_params, &f.proof),
            Some(Ok(())),
            "{}: verify_split_core",
            f.name
        );
    }
    for name in OVER_BUDGET {
        let f = fixture(name);
        verify_native(&f.statement, &f.fri_params, &f.proof)
            .unwrap_or_else(|e| panic!("{name}: raw upstream rejected over-budget fixture: {e}"));
        let one_tx = verify_sound_core(&f.statement, &f.fri_params, &f.proof)
            .expect("over-budget fixture uses default config")
            .expect_err("one-tx verify must refuse over-budget fixture");
        assert!(
            one_tx.starts_with("16 "),
            "{name}: expected code 16, got {one_tx}"
        );
        assert_eq!(
            verify_split_core(&f.statement, &f.fri_params, &f.proof),
            Some(Ok(())),
            "{name}: split path must accept valid over-budget fixture"
        );
        report(&format!(
            "SPLIT ACCEPTED OVER-BUDGET {name} ({} bytes; one-tx returned {one_tx})\n",
            f.proof.len()
        ));
    }
}

#[test]
fn split_gate_named() {
    let named: Vec<Fixture> = load_fixtures()
        .into_iter()
        .filter(|f| NAMED_REJECTS.contains(&f.name.as_str()))
        .collect();
    assert_eq!(named.len(), NAMED_REJECTS.len());
    run_split_gate("named", &[fixture("wide_fib_small")], |base, visit| {
        for f in &named {
            visit(Mutant {
                label: format!("named:{}", f.name),
                statement: base.statement,
                fri_params: base.fri_params,
                bytes: f.proof.clone(),
            });
            if f.fri_params != base.fri_params {
                visit(Mutant {
                    label: format!("named:{} under its own parameters", f.name),
                    statement: f.statement,
                    fri_params: f.fri_params,
                    bytes: f.proof.clone(),
                });
            }
        }
    });
}

#[test]
fn split_gate_corpus() {
    run_split_gate("corpus", &base_fixtures(), |f, visit| {
        for_each_mutant(&f.statement, &f.fri_params, &f.proof, visit)
    });
}

#[test]
fn split_gate_coverage() {
    run_split_gate("coverage", &base_fixtures(), |f, visit| {
        for_each_coverage_mutant(&f.statement, &f.fri_params, &f.proof, visit)
    });
}

#[test]
fn split_gate_flips_small() {
    run_split_gate("flips-small", &[fixture("wide_fib_small")], |f, visit| {
        for_each_bit_flip(&f.statement, &f.fri_params, &f.proof, visit)
    });
}

#[test]
fn split_gate_flips_cairo_log5() {
    run_split_gate(
        "flips-cairo-log5",
        &[fixture("wide_fib_cairo_log5")],
        |f, visit| for_each_bit_flip(&f.statement, &f.fri_params, &f.proof, visit),
    );
}

/// Every false-statement fixture (real transcript binding, real OODS + FRI grinding, one broken
/// AIR constraint in one row) must be rejected at `OodsNotMatching` by raw upstream, by the
/// one-transaction sound core (`verify`), and by step 1 (`OodsCheck`) of the split verifier.
#[test]
fn false_statement_fixtures_are_rejected_at_oods() {
    use aten_verifier::split::{StepKind, plan, step, step_syscall};
    use aten_verifier::{VerifierError, WideFibonacciStatement};
    use stwo::core::verifier::VerificationError;

    for name in FALSE_STATEMENTS {
        let f = fixture(name);

        let raw_err = verify_native(&f.statement, &f.fri_params, &f.proof)
            .expect_err("raw upstream must reject false-statement fixture");
        assert_eq!(raw_err, "OodsNotMatching", "{name}: raw upstream");

        let core_err = verify_sound_core(&f.statement, &f.fri_params, &f.proof)
            .expect("false-statement fixture uses default config")
            .expect_err("sound core verify must reject false-statement fixture");
        assert_eq!(core_err, "4 Verify(OodsNotMatching)", "{name}: sound core");

        let split_err = verify_split_core(&f.statement, &f.fri_params, &f.proof)
            .expect("false-statement fixture uses default config")
            .expect_err("split verifier must reject false-statement fixture");
        assert_eq!(split_err, "4 Verify(OodsNotMatching)", "{name}: split core");

        // Confirm exact step index and kind on both software and syscall hashers.
        let stmt = WideFibonacciStatement::new(f.statement.log_n_rows).unwrap();
        let p = plan(&stmt).unwrap();
        assert_eq!(p.step_kind(0), Some(StepKind::WalkAndTranscript));
        assert_eq!(p.step_kind(1), Some(StepKind::OodsCheck));

        let mut payload_soft = vec![0u8; p.payload_len()];
        assert_eq!(step(&p, 0, &f.proof, &mut payload_soft).unwrap(), None);
        assert!(matches!(
            step(&p, 1, &f.proof, &mut payload_soft),
            Err(VerifierError::Verify(VerificationError::OodsNotMatching))
        ));

        let mut payload_sys = vec![0u8; p.payload_len()];
        assert_eq!(step_syscall(&p, 0, &f.proof, &mut payload_sys).unwrap(), None);
        assert!(matches!(
            step_syscall(&p, 1, &f.proof, &mut payload_sys),
            Err(VerifierError::Verify(VerificationError::OodsNotMatching))
        ));

        report(&format!(
            "FALSE STATEMENT {name} ({} bytes): raw={raw_err}, verify={core_err}, split=step 1 OodsCheck ({split_err})\n",
            f.proof.len()
        ));
    }
}

/// Every bad-last-layer fixture (real transcript binding, real OODS + FRI grinding, all Merkle
/// and fold checks valid, only `last_layer_poly` altered) must pass every step before the final
/// step and be rejected at `Fri(LastLayerEvaluationsInvalid)` by raw upstream, `verify`, and
/// the final `FriTailAndLast` step of `split`.
#[test]
fn bad_last_layer_fixtures_are_rejected_at_final_comparison() {
    use aten_verifier::split::{StepKind, plan, step, step_syscall};
    use aten_verifier::{VerifierError, WideFibonacciStatement};
    use stwo::core::fri::FriVerificationError;
    use stwo::core::verifier::VerificationError;

    for name in BAD_LAST_LAYER {
        let f = fixture(name);

        let raw_err = verify_native(&f.statement, &f.fri_params, &f.proof)
            .expect_err("raw upstream must reject bad-last-layer fixture");
        assert_eq!(
            raw_err, "Fri(LastLayerEvaluationsInvalid)",
            "{name}: raw upstream"
        );

        let core_err = verify_sound_core(&f.statement, &f.fri_params, &f.proof)
            .expect("bad-last-layer fixture uses default config")
            .expect_err("sound core verify must reject bad-last-layer fixture");
        assert_eq!(
            core_err, "4 Verify(Fri(LastLayerEvaluationsInvalid))",
            "{name}: sound core"
        );

        let split_err = verify_split_core(&f.statement, &f.fri_params, &f.proof)
            .expect("bad-last-layer fixture uses default config")
            .expect_err("split verifier must reject bad-last-layer fixture");
        assert_eq!(
            split_err, "4 Verify(Fri(LastLayerEvaluationsInvalid))",
            "{name}: split core"
        );

        let stmt = WideFibonacciStatement::new(f.statement.log_n_rows).unwrap();
        let p = plan(&stmt).unwrap();
        let last_idx = p.n_steps() - 1;
        assert!(matches!(
            p.step_kind(last_idx),
            Some(StepKind::FriTailAndLast { .. })
        ));

        let mut payload_soft = vec![0u8; p.payload_len()];
        let mut payload_sys = vec![0u8; p.payload_len()];
        for idx in 0..last_idx {
            assert_eq!(step(&p, idx, &f.proof, &mut payload_soft).unwrap(), None);
            assert_eq!(step_syscall(&p, idx, &f.proof, &mut payload_sys).unwrap(), None);
        }
        assert!(matches!(
            step(&p, last_idx, &f.proof, &mut payload_soft),
            Err(VerifierError::Verify(VerificationError::Fri(
                FriVerificationError::LastLayerEvaluationsInvalid
            )))
        ));
        assert!(matches!(
            step_syscall(&p, last_idx, &f.proof, &mut payload_sys),
            Err(VerifierError::Verify(VerificationError::Fri(
                FriVerificationError::LastLayerEvaluationsInvalid
            )))
        ));

        report(&format!(
            "BAD LAST LAYER {name} ({} bytes): raw={raw_err}, verify={core_err}, split=step {last_idx} FriTailAndLast ({split_err})\n",
            f.proof.len()
        ));
    }
}

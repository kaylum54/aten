//! Arbitrary bytes as a proof, checked under every fixture's statement and parameters.
//! Seed with `fixtures/*.proof`. Any upstream panic is a crash: libfuzzer-sys aborts on panic
//! even though `verify_native` catches it.
#![no_main]

use std::sync::OnceLock;

use aten_testkit::mutate::regions;
use aten_testkit::{Statement, decode, load_fixtures, verify_native};
use libfuzzer_sys::fuzz_target;
use stwo::core::fri::FriParams;

/// (statement, parameters, fixture bytes, end of the fixture's ignored `config` field).
static TARGETS: OnceLock<Vec<(Statement, FriParams, Vec<u8>, usize)>> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    let targets = TARGETS.get_or_init(|| {
        load_fixtures()
            .into_iter()
            .map(|f| {
                let config_end = regions(&decode(&f.proof).unwrap())[0].1.end;
                (f.meta.statement, f.meta.fri_params, f.proof, config_end)
            })
            .collect()
    });
    for (statement, fri_params, valid, config_end) in targets {
        if verify_native(statement, fri_params, data).is_ok() {
            // Only the fixture may verify, give or take its ignored config field (a known finding).
            let same_proof = data.len() == valid.len() && data[*config_end..] == valid[*config_end..];
            assert!(same_proof, "accepted bytes that differ from the fixture outside its config field");
        }
    }
});

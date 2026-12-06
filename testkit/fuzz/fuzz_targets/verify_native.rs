//! Arbitrary bytes as a proof, checked by the bare oracle under every fixture's statement and
//! parameters. Upstream panics are caught and count as rejections. The only crash is acceptance
//! of bytes that differ from a fixture outside its ignored `config` field.
#![no_main]

mod common;

use aten_testkit::verify_native;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for t in common::targets() {
        if verify_native(&t.statement, &t.fri_params, data).is_ok() {
            let same_proof = data.len() == t.proof.len() && data[t.config_end..] == t.proof[t.config_end..];
            if !same_proof {
                common::finding("verify_native accepted bytes that differ from the fixture outside its config field");
            }
        }
    }
});

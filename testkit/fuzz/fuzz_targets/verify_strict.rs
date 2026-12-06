//! Arbitrary bytes as a proof, checked by `precheck` (the D1 byte-level rules) and then the oracle,
//! under every fixture's statement and parameters. With those rules a proof has one encoding, so
//! the only bytes that may be accepted are the fixture itself.
#![no_main]

mod common;

use aten_testkit::{precheck, verify_native};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for t in common::targets() {
        let accepted = precheck(&t.statement, &t.fri_params, data).is_ok()
            && verify_native(&t.statement, &t.fri_params, data).is_ok();
        if accepted && data != t.proof.as_slice() {
            common::finding("precheck + verify_native accepted bytes that differ from the fixture");
        }
    }
});

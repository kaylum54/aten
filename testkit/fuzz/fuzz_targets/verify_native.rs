//! Arbitrary bytes as a proof, checked by raw upstream (transcript bound, no other check) under every
//! base fixture's statement and parameters. Upstream panics are caught and count as rejections. The
//! only crash is acceptance of bytes that differ from a fixture outside its ignored `config` field.
#![no_main]

mod common;

use aten_testkit::verify_native;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for t in common::targets(data) {
        if verify_native(&t.statement, &t.fri_params, data).is_ok() {
            // Any accepted non-fixture bytes count as a finding. Another valid proof of the same
            // statement (a different witness, such as other FibInput seeds) would be a false alarm,
            // but mutation cannot produce one in practice: changing any committed or sampled value
            // changes the Fiat-Shamir transcript, so the proof-of-work nonces and every later
            // opening would have to be recomputed to match. This changes once the statement has
            // public inputs; then the check must compare the claimed statement, not the bytes.
            let same_proof = data.len() == t.proof.len() && data[t.config_end..] == t.proof[t.config_end..];
            if !same_proof {
                common::finding("verify_native accepted bytes that differ from the fixture outside its config field");
            }
        }
    }
});

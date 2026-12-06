//! Arbitrary bytes as a proof, checked by the sound core (`aten_verifier::verify`, or its small test
//! configuration) under every base fixture's statement. A proof has one encoding, so the only bytes
//! that may be accepted are the fixture itself, and the sound core must never panic.
#![no_main]

mod common;

use aten_testkit::{PANIC_PREFIX, verify_sound_core};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for t in common::targets(data) {
        let verdict = verify_sound_core(&t.statement, &t.fri_params, data).expect("base fixtures use a sound-core configuration");
        match verdict {
            // Any accepted non-fixture bytes count as a finding. Another valid proof of the same
            // statement (a different witness, such as other FibInput seeds) would be a false alarm,
            // but mutation cannot produce one in practice: changing any committed or sampled value
            // changes the Fiat-Shamir transcript, so the proof-of-work nonces and every later opening
            // would have to be recomputed to match. This changes once the statement has public
            // inputs; then the check must compare the claimed statement, not the bytes.
            Ok(()) if data != t.proof.as_slice() => common::finding("the sound core accepted bytes that differ from the fixture"),
            Err(e) if e.starts_with(PANIC_PREFIX) => common::finding(&format!("the sound core panicked: {e}")),
            _ => {}
        }
    }
});

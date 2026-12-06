//! Proves wide_fibonacci over the Keccak channel and writes `fixtures/<name>.proof` and `.json`.
//! Usage: `cargo run --release --bin gen-fixtures [name ...]` (no names: all of them).
//! Prints whether each proof matches the file already on disk, which is the determinism check.

use std::time::Instant;

use aten_testkit::*;
use stwo::core::fri::FriParams;

fn main() {
    // `FriParams::test_params()` upstream: 10 PoW bits, last layer degree 1, blowup 2, 3 queries, fold step 1.
    let small = FriParams::new(10, 0, 1, 3, 1);
    // The Cairo prover's defaults (crates/prover/src/prover.rs): 26 PoW bits, blowup 2, 70 queries.
    let cairo_default = FriParams::new(26, 0, 1, 70, 1);
    let all = [
        ("wf-keccak-small-log5", 5, small),
        ("wf-keccak-small-log8", 8, small),
        ("wf-keccak-default-log5", 5, cairo_default),
        ("wf-keccak-default-log8", 8, cairo_default),
    ];
    let wanted: Vec<String> = std::env::args().skip(1).collect();
    std::fs::create_dir_all(fixtures_dir()).unwrap();

    for (name, log_n_rows, fri_params) in all {
        if !wanted.is_empty() && !wanted.iter().any(|w| w == name) {
            continue;
        }
        let statement = Statement { log_n_rows };
        let started = Instant::now();
        let proof = encode(&prove_wide_fib(&statement, &fri_params));
        let prove_ms = started.elapsed().as_millis();
        verify_native(&statement, &fri_params, &proof).unwrap_or_else(|e| panic!("{name}: fresh proof rejected: {e}"));

        let proof_path = fixtures_dir().join(format!("{name}.proof"));
        let previous = std::fs::read(&proof_path).ok();
        let meta = FixtureMeta {
            name: name.into(),
            statement,
            fib_sequence_length: FIB_SEQUENCE_LENGTH,
            fri_params,
            pcs_config: pcs_config(&statement, &fri_params),
            channel: "Keccak256MerkleChannel".into(),
            format: "bincode 1.x (fixint, little endian, no trailing bytes) of StarkProof<Keccak256MerkleHasher>".into(),
            size_bytes: proof.len(),
            sha256: sha256_hex(&proof),
        };
        std::fs::write(&proof_path, &proof).unwrap();
        std::fs::write(proof_path.with_extension("json"), serde_json::to_string_pretty(&meta).unwrap() + "\n").unwrap();
        let on_disk = match previous {
            None => "new",
            Some(p) if p == proof => "identical to previous file",
            Some(_) => "DIFFERENT from previous file",
        };
        println!("{name}: {} bytes, sha256 {}, proved in {prove_ms} ms, {on_disk}", proof.len(), meta.sha256);
    }
}

#!/usr/bin/env bash
# Proof buffer library (step 0.3a): host tests in release with overflow checks on.
set -euo pipefail
cd "$(dirname "$0")/../crates/aten-buffer"
rustc --version
cargo --version
# The crate profile also sets overflow-checks; the test overflow_checks_are_on proves it took.
export RUSTFLAGS="-C overflow-checks=on"
cargo test --release -- --nocapture

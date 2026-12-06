#!/usr/bin/env bash
# Verification state library (step 0.4b): host tests in release with overflow checks on.
set -euo pipefail
cd "$(dirname "$0")/../crates/aten-vstate"
rustc --version
cargo --version
# The crate profile also sets overflow-checks; the test overflow_checks_are_on proves it took.
export RUSTFLAGS="-C overflow-checks=on"
cargo test --release -- --nocapture

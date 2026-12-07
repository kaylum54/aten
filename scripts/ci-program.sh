#!/usr/bin/env bash
set -euo pipefail

# Ensure host stable rustc meets litesvm 0.18.3 MSRV (1.97.1) on clean runners.
rustc_ver="$(rustc --version | awk '{print $2}')"
echo "Host rustc: $rustc_ver"
if [ "$(printf '%s\n' "1.97.1" "$rustc_ver" | sort -V | head -n1)" != "1.97.1" ]; then
  echo "Updating stable toolchain to satisfy litesvm MSRV (>= 1.97.1)..."
  rustup update stable --no-self-update
  rustc --version
fi

echo "=== 0. Verify vendored stwo visibility-only patch (D6) ==="
bash scripts/check-upstream-patch.sh

echo "=== 1. Build Solana SBF programs (aten and aten-profile) ==="
cargo-build-sbf --arch v3 --tools-version v1.56 \
  --manifest-path programs/aten/Cargo.toml \
  --sbf-out-dir target/deploy
cargo-build-sbf --arch v3 --tools-version v1.56 \
  --manifest-path programs/aten-profile/Cargo.toml \
  --sbf-out-dir target/deploy

ls -la target/deploy/aten.so target/deploy/aten_profile.so
sha256sum target/deploy/aten.so target/deploy/aten_profile.so
readelf -S -W target/deploy/aten.so
readelf -S -W target/deploy/aten_profile.so

echo "=== 1b. No stack access outside a function's own frame (D12) ==="
bash scripts/check-stack-frames.sh target/deploy/aten.so
bash scripts/check-stack-frames.sh target/deploy/aten_profile.so
# The check must bite: one load from above the frame pointer has to fail it.
printf 'a:\tstxdw [r10 - 0x10], r1\nb:\tldxdw r1, [r10 + 0x8]\n' > "${RUNNER_TEMP:-/tmp}/frames-bite.dis"
if bash scripts/check-stack-frames.sh --dis "${RUNNER_TEMP:-/tmp}/frames-bite.dis"; then echo "check-stack-frames did not bite"; exit 1; fi

echo "=== 2. Run host verifier and LiteSVM VM tests ==="
cargo test --release -p aten-verifier
(cd tests/vm-tests && cargo test --release -- --nocapture --test-threads=1)

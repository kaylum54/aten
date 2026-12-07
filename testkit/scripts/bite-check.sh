#!/usr/bin/env bash
# For CI or a machine with more than 8 GB of memory only. It builds upstream three times and has no
# memory cap, so AGENTS.md forbids running it on the shared WSL host.
#
# Bite check for the step 0.2 gate (tests/corpus.rs and tests/coverage.rs). Clones upstream at the
# pinned commit, makes one copy per disabled check, and runs both test files against each copy
# through cargo's `--config` patch override, which reaches the sound core's upstream too. Exits 0 only
# if the tests pass on the unbroken copy and fail in each broken configuration, for the expected reason:
# - no-pow (FRI proof-of-work check off upstream): COUNT DRIFT. The sound core replays both
#   proof-of-work checks itself before upstream runs, so its verdicts should not change; raw upstream's
#   rejections of the changed nonces move from Fri(ProofOfWork) to later checks.
# - no-merkle (trace-tree Merkle check off upstream): GATE FAILURE, the sound core accepts mutants.
# - raw-as-core (feature `raw-as-core`, unbroken upstream): raw upstream stands in for the sound core,
#   so the gate assertions must fail with GATE FAILURE.
# Nothing in the repository is modified: the tracked files are copied into a temp folder, because the
# patch rewrites Cargo.lock.
# Usage (clean Ubuntu runner with rustup and git): testkit/scripts/bite-check.sh
set -euo pipefail

REV=303c0167b2cfaab57d1e4eb9e22bb76b605a6e28
UPSTREAM=https://github.com/starkware-libs/proving
REPO=$(cd "$(dirname "$0")/../.." && pwd)
WORK=$(mktemp -d)
export CARGO_TARGET_DIR="$WORK/target"
echo "work dir: $WORK"

# The test kit needs the sound core (crates/aten-verifier and the root manifest it inherits from) and tests/fixtures.
mkdir -p "$WORK/repo"
(cd "$REPO" && git ls-files -z | tar --null -T - -cf -) | tar -xf - -C "$WORK/repo"

git clone -q "$UPSTREAM" "$WORK/clean"
git -C "$WORK/clean" -c advice.detachedHead=false checkout -q "$REV"
# The split verifier needs the visibility-only patch (docs/UPSTREAM-PATCHES.md), so every copy takes the
# vendored source, which scripts/check-upstream-patch.sh proves equal to this commit plus that patch.
rm -rf "$WORK/clean/crates/stwo/src"
cp -r "$WORK/repo/vendor/stwo/src" "$WORK/clean/crates/stwo/src"

# make_copy NAME FILE OLD NEW: a copy of upstream with OLD replaced by NEW in FILE; OLD must occur exactly once.
make_copy() {
    local name=$1 file=$2 old=$3 new=$4
    cp -r "$WORK/clean" "$WORK/$name"
    local path="$WORK/$name/crates/stwo/src/core/$file"
    local n
    n=$(grep -cF -- "$old" "$path" || true)
    if [ "$n" != 1 ]; then echo "patch $name: expected 1 match of '$old' in $file, found $n"; exit 1; fi
    OLD="$old" NEW="$new" perl -0pi -e 's/\Q$ENV{OLD}\E/$ENV{NEW}/' "$path"
    grep -qF -- "$new" "$path" || { echo "patch $name: edit did not apply"; exit 1; }
    echo "patch $name: $file: '$old' -> '$new'"
}

# Proof-of-work check before the FRI queries (core/fri.rs, FriVerifier::verify_proof_of_work).
make_copy no-pow fri.rs \
    'if !channel.verify_pow_nonce(self.params.pow_bits, self.proof_of_work) {' \
    'if false && !channel.verify_pow_nonce(self.params.pow_bits, self.proof_of_work) {'
# Merkle verification of the trace trees' decommitments (core/pcs/verifier.rs, verify_values).
make_copy no-merkle pcs/verifier.rs \
    '.collect::<Result<(), _>>()?;' \
    '.collect::<Result<(), _>>().unwrap_or(());'

# run_gate LOG COPY [CARGO ARGS]: both gate test files against upstream copy COPY; output in $WORK/LOG.log.
run_gate() {
    local log=$1 copy=$2 key="patch.\"$UPSTREAM\""
    shift 2
    (cd "$WORK/repo/testkit" && cargo test -j 2 --release --test corpus --test coverage "$@" \
        --config "$key.stwo.path=\"$WORK/$copy/crates/stwo\"" \
        --config "$key.stwo-constraint-framework.path=\"$WORK/$copy/crates/constraint-framework\"" \
        -- --nocapture) >"$WORK/$log.log" 2>&1
}

status=0
if run_gate clean clean; then
    echo "clean: gate tests pass (expected)"
else
    echo "clean: gate tests FAILED on unbroken upstream; see $WORK/clean.log"
    grep -E "GATE FAILURE|COUNT DRIFT|panicked at|error(\[|:)" "$WORK/clean.log" | head -40 || true
    status=1
fi

# expect_failure LOG MARKER STATUS: the run (exit STATUS) must have failed, and its log must contain MARKER.
expect_failure() {
    local log=$1 marker=$2 ran=$3
    if [ "$ran" = 0 ]; then
        echo "$log: gate tests PASSED with the check disabled: the corpus does not bite"
        status=1
    elif grep -q "$marker" "$WORK/$log.log"; then
        echo "$log: gate tests fail with $marker (expected). By class:"
        # The detail after ' | ' (byte offsets, indices) is folded so each class shows once.
        grep -oE "($marker): .*" "$WORK/$log.log" | sed -E 's/ \| [^:]*:/:/' | sort | uniq -c | head -60 | sed 's/^/    /' || true
    else
        echo "$log: gate tests failed without $marker (build or other error); see $WORK/$log.log"
        tail -40 "$WORK/$log.log"
        status=1
    fi
}

ran=0; run_gate no-pow no-pow || ran=$?
expect_failure no-pow "COUNT DRIFT" "$ran"
ran=0; run_gate no-merkle no-merkle || ran=$?
expect_failure no-merkle "GATE FAILURE" "$ran"
ran=0; run_gate raw-as-core clean --features raw-as-core || ran=$?
expect_failure raw-as-core "GATE FAILURE" "$ran"

exit $status

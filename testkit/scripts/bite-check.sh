#!/usr/bin/env bash
# For CI or a machine with more than 8 GB of memory only. It builds upstream three times and has no
# memory cap, so AGENTS.md forbids running it on the shared WSL host.
#
# Bite check for the rejection corpus. Clones upstream at the pinned commit, makes one copy per
# disabled check, and runs the corpus test against each copy through cargo's `--config` patch
# override. Exits 0 only if the corpus test passes on the unpatched copy and fails, by accepting
# mutants, on every patched copy. Nothing in the repository is modified: testkit and fixtures are
# copied into a temp folder, because the patch rewrites Cargo.lock.
# Usage (clean Ubuntu runner with rustup and git): testkit/scripts/bite-check.sh
set -euo pipefail

REV=303c0167b2cfaab57d1e4eb9e22bb76b605a6e28
UPSTREAM=https://github.com/starkware-libs/proving
REPO=$(cd "$(dirname "$0")/../.." && pwd)
WORK=$(mktemp -d)
export CARGO_TARGET_DIR="$WORK/target"
echo "work dir: $WORK"

mkdir -p "$WORK/repo"
cp -r "$REPO/fixtures" "$WORK/repo/fixtures"
(cd "$REPO/testkit" && tar --exclude=./target --exclude=./fuzz -cf - .) | (mkdir -p "$WORK/repo/testkit" && tar -xf - -C "$WORK/repo/testkit")

git clone -q "$UPSTREAM" "$WORK/clean"
git -C "$WORK/clean" -c advice.detachedHead=false checkout -q "$REV"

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

# run_corpus COPY: corpus test against upstream copy COPY; output in $WORK/COPY.log; returns cargo's status.
run_corpus() {
    local copy=$1 key="patch.\"$UPSTREAM\""
    (cd "$WORK/repo/testkit" && cargo test -j 2 --release --test corpus \
        --config "$key.stwo.path=\"$WORK/$copy/crates/stwo\"" \
        --config "$key.stwo-constraint-framework.path=\"$WORK/$copy/crates/constraint-framework\"" \
        -- --test-threads 1) >"$WORK/$copy.log" 2>&1
}

status=0
if run_corpus clean; then
    echo "clean: corpus test passes (expected)"
else
    echo "clean: corpus test FAILED on unpatched upstream; see $WORK/clean.log"
    tail -40 "$WORK/clean.log"
    status=1
fi

for copy in no-pow no-merkle; do
    if run_corpus "$copy"; then
        echo "$copy: corpus test PASSED with the check disabled: the corpus does not bite"
        status=1
    elif grep -q "ACCEPTED: wf-" "$WORK/$copy.log"; then
        echo "$copy: corpus test fails (expected). Mutant classes that caught it:"
        # Accepted labels, with fixture names and byte offsets folded so each class shows once.
        grep -oE "(UNEXPLAINED|STRICT) ACCEPTED: wf-[^:]+: .*" "$WORK/$copy.log" \
            | sed -E 's/: wf-[^:]+: /: /; s/[0-9]+\.[0-9]/N.b/; s/(zero|truncate to) [0-9.]+/\1 N/' \
            | sort | uniq -c | sed 's/^/    /'
    else
        echo "$copy: corpus test failed without accepting a mutant (build or other error); see $WORK/$copy.log"
        tail -40 "$WORK/$copy.log"
        status=1
    fi
done

exit $status

#!/usr/bin/env bash
# Fails if a built SBPF v3 program can touch stack outside its own 4,096-byte frame.
#
# On v3 every call gets a fixed 4,096-byte frame, frames have no gap between them and r10 points at
# the top of the current one. A function that needs more than 4,096 bytes is still compiled (the
# build only warns), and its extra bytes are the next frame, which belongs to whatever it calls.
# Nothing faults. See docs/plan/m0/DECISIONS.md D12.
#
# usage: check-stack-frames.sh <program.so> [<build log> <unstripped program.so>]
#        check-stack-frames.sh --dis <disassembly.txt>     (the binary check alone, for tests)
set -euo pipefail

TOOLS="${SBF_TOOLS:-$HOME/.cache/solana}"
find_tool() { find "$TOOLS" -name "$1" -type f 2>/dev/null | sort | tail -n 1; }

if [ "${1:-}" = "--dis" ]; then
  DIS="$2"; LOG=""; UNSTRIPPED=""
else
  SO="$1"; LOG="${2:-}"; UNSTRIPPED="${3:-}"
  OBJDUMP="$(find_tool llvm-objdump)"
  [ -n "$OBJDUMP" ] || { echo "check-stack-frames: no llvm-objdump under $TOOLS"; exit 2; }
  DIS="$(mktemp)"; trap 'rm -f "$DIS"' EXIT
  "$OBJDUMP" -d "$SO" > "$DIS"
fi

# 1. The binary. A function's own frame is [r10 - 4096, r10). The only access allowed outside it
#    is the calling convention's: arguments past the fifth are stored at [r10 + 0], [r10 + 8], ...
#    for the callee, which reads them at the bottom of its own frame. So: no access below
#    r10 - 4096, no load from above r10, no store above r10 past ARG_BYTES, and no address taken
#    as `mov rX, r10` then `add rX, imm` outside the frame.
#    shortcut: ARG_BYTES is a bound on stack arguments (32 of them), not derived from the code;
#    raise it only after reading the call site that needs more.
awk -v ARG_BYTES=256 '
  function num(s) { return (s ~ /^-/) ? -strtonum(substr(s, 2)) : strtonum(s) }
  /r10/ { uses++ }
  match($0, /\[r10 \+ 0x[0-9a-f]+\]/) {
    k = strtonum(substr($0, RSTART + 7, RLENGTH - 8)); if (k > maxup) maxup = k
    if ($0 ~ /ldx[a-z]+ / || k >= ARG_BYTES) { bad++; if (shown++ < 10) print "  above the frame: " $0 }
  }
  match($0, /\[r10 - 0x[0-9a-f]+\]/) {
    n = strtonum(substr($0, RSTART + 7, RLENGTH - 8)); if (n > max) max = n
    if (n > 4096) { bad++; if (shown++ < 10) print "  below the frame: " $0 }
  }
  {
    if (reg != "" && match($0, /add64 r[0-9]+, -?(0x)?[0-9a-f]+$/)) {
      split(substr($0, RSTART), p, /[ ,]+/)
      # A loop over an array from its top end keeps its base one element below the array, so an
      # address up to 8 bytes under the frame is allowed; it is never read at that bias (run 47772054851).
      if (p[2] == reg) { v = num(p[3]); if (v >= 0 || v < -4104) { bad++; if (shown++ < 10) print "  address outside the frame: " $0 } }
    }
    reg = ""
    if (match($0, /mov64 r[0-9]+, r10$/)) { split(substr($0, RSTART), q, /[ ,]+/); reg = q[2] }
  }
  END {
    printf "stack accesses through r10: %d, deepest offset: %d, highest argument store: %d, outside the frame: %d\n", uses, max, maxup, bad
    if (uses == 0) { print "check-stack-frames: no stack access found, the disassembly is not what this script expects"; exit 2 }
    exit bad ? 1 : 0
  }
' "$DIS" || { echo "check-stack-frames: FAILED (binary)"; exit 1; }

# 2. The build log, when this build compiled the code and so printed the warnings: no function the
#    compiler flagged may be in the linked program.
if [ -n "$LOG" ]; then
  NM="$(find_tool llvm-nm)"
  [ -n "$NM" ] || { echo "check-stack-frames: no llvm-nm under $TOOLS"; exit 2; }
  SYMS="$(mktemp)"; "$NM" "$UNSTRIPPED" | awk '{print $NF}' | sort -u > "$SYMS"
  grep -qx entrypoint "$SYMS" || { echo "check-stack-frames: symbol table of $UNSTRIPPED has no entrypoint"; exit 2; }
  FLAGGED="$(mktemp)"
  grep -oE "Function [^ ]+ overflows the maximum allowed frame space" "$LOG" | awk '{print $2}' | sort -u > "$FLAGGED" || true
  PRESENT="$(comm -12 "$FLAGGED" "$SYMS")"
  echo "functions the build flagged: $(wc -l < "$FLAGGED"), of them in the linked program: $(printf '%s' "$PRESENT" | grep -c . || true) (symbols: $(wc -l < "$SYMS"))"
  [ -s "$FLAGGED" ] || echo "note: the build printed no frame warnings (nothing was recompiled); only the binary check ran"
  rm -f "$SYMS" "$FLAGGED"
  if [ -n "$PRESENT" ]; then printf '%s\n' "$PRESENT" | sed 's/^/  in the program: /'; echo "check-stack-frames: FAILED (flagged function linked)"; exit 1; fi
fi
echo "check-stack-frames: ok"

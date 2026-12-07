#!/usr/bin/env bash
# Verify that vendor/stwo matches pinned upstream stwo + patches/stwo-visibility.patch
# byte for byte, and that every .rs change in the patch is strictly visibility-only
# (DECISIONS.md D6).
set -euo pipefail

PINNED_COMMIT="303c0167b2cfaab57d1e4eb9e22bb76b605a6e28"
EXPECTED_PATCH_SHA256="c89c4c1e35739f451b2bf3de6ce1a4f235ef2258d49119e5f544659721c5c05d"
UPSTREAM_REPO="${UPSTREAM_PROVING_REPO:-https://github.com/starkware-libs/proving}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
VENDOR_DIR="${ATEN_VENDOR_DIR:-$REPO_ROOT/vendor/stwo}"
PATCH_FILE="${ATEN_PATCH_FILE:-$REPO_ROOT/patches/stwo-visibility.patch}"
PATCHES_DOC="${ATEN_PATCHES_DOC:-$REPO_ROOT/docs/UPSTREAM-PATCHES.md}"

if [ ! -d "$VENDOR_DIR" ]; then
  echo "ERROR: vendored stwo directory not found: $VENDOR_DIR" >&2
  exit 1
fi
if [ ! -f "$PATCH_FILE" ]; then
  echo "ERROR: patch file not found: $PATCH_FILE" >&2
  exit 1
fi
if [ ! -f "$PATCHES_DOC" ]; then
  echo "ERROR: upstream patches doc not found: $PATCHES_DOC" >&2
  exit 1
fi

ACTUAL_PATCH_SHA256="$(sha256sum "$PATCH_FILE" | awk '{print $1}')"
if [ "$ACTUAL_PATCH_SHA256" != "$EXPECTED_PATCH_SHA256" ]; then
  echo "ERROR: patch SHA-256 mismatch for $PATCH_FILE" >&2
  echo "  expected: $EXPECTED_PATCH_SHA256" >&2
  echo "  actual:   $ACTUAL_PATCH_SHA256" >&2
  exit 1
fi

DOC_PATCH_SHA256="$(python3 - "$PATCHES_DOC" <<'PYDOC'
import re, sys
from pathlib import Path
text = Path(sys.argv[1]).read_text(encoding="utf-8")
matches = re.findall(r"Patch SHA-256 \(`patches/stwo-visibility\.patch`\): `([0-9a-f]{64})`", text)
if len(matches) != 1:
    raise SystemExit(f"ERROR: expected exactly one Patch SHA-256 entry in {sys.argv[1]}, found {len(matches)}")
print(matches[0])
PYDOC
)"
if [ "$DOC_PATCH_SHA256" != "$EXPECTED_PATCH_SHA256" ]; then
  echo "ERROR: docs/UPSTREAM-PATCHES.md Patch SHA-256 disagrees with scripts/check-upstream-patch.sh" >&2
  echo "  script: $EXPECTED_PATCH_SHA256" >&2
  echo "  doc:    $DOC_PATCH_SHA256" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

UPSTREAM_DIR="$TMP_DIR/proving"
echo "Fetching pinned upstream stwo ($PINNED_COMMIT) from $UPSTREAM_REPO..."
if [ -d "$UPSTREAM_REPO" ]; then
  git clone -q --no-checkout "$UPSTREAM_REPO" "$UPSTREAM_DIR"
  git -C "$UPSTREAM_DIR" checkout -q --detach "$PINNED_COMMIT"
else
  git init -q "$UPSTREAM_DIR"
  git -C "$UPSTREAM_DIR" remote add origin "$UPSTREAM_REPO"
  git -C "$UPSTREAM_DIR" fetch --depth=1 -q origin "$PINNED_COMMIT"
  git -C "$UPSTREAM_DIR" checkout -q --detach FETCH_HEAD
fi

ACTUAL_COMMIT="$(git -C "$UPSTREAM_DIR" rev-parse HEAD)"
if [ "$ACTUAL_COMMIT" != "$PINNED_COMMIT" ]; then
  echo "ERROR: expected commit $PINNED_COMMIT, got $ACTUAL_COMMIT" >&2
  exit 1
fi

ORIG_CRATE="$TMP_DIR/orig"
PATCHED_CRATE="$TMP_DIR/patched"
cp -r "$UPSTREAM_DIR/crates/stwo" "$ORIG_CRATE"
cp -r "$UPSTREAM_DIR/crates/stwo" "$PATCHED_CRATE"

echo "Applying patch: $PATCH_FILE"
git -C "$PATCHED_CRATE" apply --check "$PATCH_FILE"
git -C "$PATCHED_CRATE" apply "$PATCH_FILE"

echo "Checking byte-for-byte equality with $VENDOR_DIR..."
python3 - "$ORIG_CRATE" "$PATCHED_CRATE" "$VENDOR_DIR" "$PATCH_FILE" <<'PYEOF'
import os
import re
import sys
from pathlib import Path

orig_root = Path(sys.argv[1])
patched_root = Path(sys.argv[2])
vendor_root = Path(sys.argv[3])
patch_path = Path(sys.argv[4])


def list_files(root: Path) -> set[str]:
    if root.is_symlink():
        raise SystemExit(f"ERROR: unexpected root symlink: {root}")
    out = set()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        for dn in dirnames:
            dp = Path(dirpath) / dn
            if dp.is_symlink():
                raise SystemExit(f"ERROR: unexpected directory symlink in {root}: {dp}")
        for fn in filenames:
            p = Path(dirpath) / fn
            if p.is_symlink():
                raise SystemExit(f"ERROR: unexpected symlink in {root}: {p}")
            out.add(p.relative_to(root).as_posix())
    return out


# 1. Byte-for-byte equality between patched upstream and vendor/stwo.
patched_files = list_files(patched_root)
vendor_files = list_files(vendor_root)
if patched_files != vendor_files:
    only_patched = sorted(patched_files - vendor_files)
    only_vendor = sorted(vendor_files - patched_files)
    raise SystemExit(
        f"ERROR: file tree mismatch between patched upstream and vendor/stwo.\n"
        f"  only in patched upstream: {only_patched}\n"
        f"  only in vendor/stwo: {only_vendor}"
    )

for rel in sorted(patched_files):
    b_patched = (patched_root / rel).read_bytes()
    b_vendor = (vendor_root / rel).read_bytes()
    if b_patched != b_vendor:
        raise SystemExit(
            f"ERROR: byte mismatch between patched upstream and vendor/stwo in {rel}"
        )

# 2. Verify no files added or deleted relative to pinned upstream.
orig_files = list_files(orig_root)
if orig_files != vendor_files:
    added = sorted(vendor_files - orig_files)
    removed = sorted(orig_files - vendor_files)
    raise SystemExit(
        f"ERROR: vendor/stwo adds or removes files relative to upstream.\n"
        f"  added: {added}\n"
        f"  removed: {removed}"
    )

# 3. Validate patch structure and every changed file.
ITEM_RE = re.compile(
    r"^(?:(?:const|async|unsafe)\s+)*"
    r"(?:fn|struct|enum|trait|type|const|static|mod|use)\b"
)
FIELD_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\s*:")


def is_visibility_only_change(old_line: str, new_line: str) -> bool:
    """Return True iff new_line equals old_line with only `pub ` inserted
    immediately after leading whitespace before an item or struct field, or
    `pub(crate) ` replaced by `pub ` at that exact position."""
    # Preserve exact line endings.
    if old_line.endswith("\r\n") != new_line.endswith("\r\n"):
        return False
    old_body = old_line.rstrip("\r\n")
    new_body = new_line.rstrip("\r\n")

    indent_len = len(old_body) - len(old_body.lstrip(" \t"))
    if new_body[:indent_len] != old_body[:indent_len]:
        return False

    old_rest = old_body[indent_len:]
    new_rest = new_body[indent_len:]

    # Case A: `pub ` inserted in front of a private item or struct field.
    if new_rest == "pub " + old_rest:
        target = old_rest
    # Case B: `pub(crate) ` widened to `pub `.
    elif old_rest.startswith("pub(crate) ") and new_rest == "pub " + old_rest[len("pub(crate) "):]:
        target = old_rest[len("pub(crate) "):]
    else:
        return False

    # Reject attributes, comments, string/char literals, macros, and arbitrary statements.
    if target.startswith(("#", "//", "/*", '"', "'", "let ", "return ", "if ", "for ", "while ", "loop ", "match ")):
        return False
    return bool(ITEM_RE.match(target) or FIELD_RE.match(target))


def compute_line_contexts(lines: list[str]) -> list[str]:
    """Classify each 0-based line in a Rust source file as one of:
    'top' (top-level / mod / impl / struct declaration context) or
    'body' (inside a function body, attribute, comment, or string literal).

    This prevents visibility tokens from being injected inside function bodies,
    multiline strings, block comments, or attributes.
    """
    contexts: list[str] = []
    # Track nested brace scopes: each entry is 'fn_body', 'struct', 'impl', 'mod', 'other'.
    scope_stack: list[str] = []
    in_block_comment = 0
    in_string = False
    in_raw_string_hashes: int | None = None
    in_attr_brackets = 0

    # Pending keyword seen at current scope before the next '{'.
    pending_kind: str | None = None
    in_fn_signature = False
    paren_depth = 0

    for line in lines:
        # Determine context at the start of this line (before scanning tokens on the line).
        if in_block_comment > 0 or in_string or in_raw_string_hashes is not None or in_attr_brackets > 0:
            contexts.append("body")
        elif "fn_body" in scope_stack:
            contexts.append("body")
        else:
            contexts.append("top")

        i = 0
        n = len(line)
        while i < n:
            ch = line[i]
            nxt = line[i + 1] if i + 1 < n else ""

            if in_block_comment > 0:
                if ch == "/" and nxt == "*":
                    in_block_comment += 1
                    i += 2
                elif ch == "*" and nxt == "/":
                    in_block_comment -= 1
                    i += 2
                else:
                    i += 1
                continue

            if in_raw_string_hashes is not None:
                if ch == '"':
                    h = 0
                    while i + 1 + h < n and line[i + 1 + h] == "#":
                        h += 1
                    if h >= in_raw_string_hashes:
                        i += 1 + in_raw_string_hashes
                        in_raw_string_hashes = None
                        continue
                i += 1
                continue

            if in_string:
                if ch == "\\":
                    i += 2
                    continue
                if ch == '"':
                    in_string = False
                i += 1
                continue

            # Line comment.
            if ch == "/" and nxt == "/":
                break
            # Block comment.
            if ch == "/" and nxt == "*":
                in_block_comment += 1
                i += 2
                continue
            # Raw string literal: r"...", r#"..."#, br#"..."#
            if ch == "r" and (i == 0 or not (line[i - 1].isalnum() or line[i - 1] == "_")):
                j = i + 1
                while j < n and line[j] == "#":
                    j += 1
                if j < n and line[j] == '"':
                    in_raw_string_hashes = j - (i + 1)
                    i = j + 1
                    continue
            if ch == '"':
                in_string = True
                i += 1
                continue
            # Character literal (skip simple 'x' or '\x' so '\'' doesn't confuse parser; ignore lifetimes 'a).
            if ch == "'":
                if i + 2 < n and line[i + 1] == "\\" and i + 3 < n:
                    # Escaped char literal like '\n' or '\''
                    end_q = line.find("'", i + 2)
                    if end_q != -1 and end_q - i <= 8:
                        i = end_q + 1
                        continue
                elif i + 2 < n and line[i + 2] == "'":
                    i += 3
                    continue
                i += 1
                continue

            # Attributes #[...] or #![...]
            if ch == "#" and (nxt == "[" or (nxt == "!" and i + 2 < n and line[i + 2] == "[")):
                in_attr_brackets += 1
                i += 2 if nxt == "[" else 3
                continue
            if in_attr_brackets > 0:
                if ch == "[":
                    in_attr_brackets += 1
                elif ch == "]":
                    in_attr_brackets -= 1
                i += 1
                continue

            if "fn_body" not in scope_stack:
                if ch == "(":
                    paren_depth += 1
                elif ch == ")":
                    paren_depth = max(0, paren_depth - 1)
                elif ch == ";" and paren_depth == 0:
                    in_fn_signature = False
                    pending_kind = None
                elif ch.isalpha() or ch == "_":
                    j = i + 1
                    while j < n and (line[j].isalnum() or line[j] == "_"):
                        j += 1
                    word = line[i:j]
                    if paren_depth == 0:
                        if word == "fn":
                            in_fn_signature = True
                            pending_kind = "fn_body"
                        elif word in ("struct", "impl", "mod", "trait") and not in_fn_signature:
                            pending_kind = word
                    i = j
                    continue

            if ch == "{":
                if "fn_body" in scope_stack:
                    scope_stack.append("fn_body")
                elif in_fn_signature or pending_kind == "fn_body":
                    scope_stack.append("fn_body")
                    in_fn_signature = False
                    pending_kind = None
                else:
                    scope_stack.append(pending_kind or "other")
                    pending_kind = None
            elif ch == "}":
                if scope_stack:
                    scope_stack.pop()
                if "fn_body" not in scope_stack:
                    in_fn_signature = False
                    pending_kind = None
            i += 1

    return contexts


# Parse patch file to ensure no pure additions/deletions or forbidden paths appear in the patch itself.
patch_text = patch_path.read_text(encoding="utf-8")
current_file: str | None = None
minus_count = 0
plus_count = 0


def flush_block(fname: str | None, m: int, p: int) -> None:
    if fname and fname.endswith(".rs") and m != p:
        raise SystemExit(
            f"ERROR: patch adds or deletes lines in {fname} (-{m}/+{p}); only 1-to-1 visibility edits allowed"
        )


for raw in patch_text.splitlines():
    if raw.startswith("diff --git "):
        flush_block(current_file, minus_count, plus_count)
        minus_count = 0
        plus_count = 0
        parts = raw.split()
        if len(parts) != 4 or not parts[2].startswith("a/") or not parts[3].startswith("b/"):
            raise SystemExit(f"ERROR: unexpected diff header: {raw}")
        a_path = parts[2][2:]
        b_path = parts[3][2:]
        if a_path != b_path:
            raise SystemExit(f"ERROR: file rename not allowed in patch: {a_path} -> {b_path}")
        current_file = b_path
        if current_file != "Cargo.toml" and not current_file.endswith(".rs"):
            raise SystemExit(f"ERROR: forbidden file in patch: {current_file}")
    elif raw.startswith(("--- ", "+++ ", "@@ ", "index ", "old mode", "new mode", "new file", "deleted file")):
        flush_block(current_file, minus_count, plus_count)
        minus_count = 0
        plus_count = 0
        if raw.startswith(("new file", "deleted file")):
            raise SystemExit(f"ERROR: patch must not add or delete files: {raw}")
    elif raw.startswith("-"):
        if plus_count > 0:
            flush_block(current_file, minus_count, plus_count)
            minus_count = 0
            plus_count = 0
        minus_count += 1
    elif raw.startswith("+"):
        plus_count += 1
    else:
        flush_block(current_file, minus_count, plus_count)
        minus_count = 0
        plus_count = 0

flush_block(current_file, minus_count, plus_count)

# Validate every modified file directly from orig vs vendor.
rs_changed_lines = 0
manifest_changed_lines = 0
changed_files = []

for rel in sorted(orig_files):
    b_orig = (orig_root / rel).read_bytes()
    b_vend = (vendor_root / rel).read_bytes()
    if b_orig == b_vend:
        continue
    changed_files.append(rel)

    if rel == "Cargo.toml":
        orig_lines = b_orig.decode("utf-8").splitlines(keepends=True)
        vend_lines = b_vend.decode("utf-8").splitlines(keepends=True)
        if len(orig_lines) != len(vend_lines):
            manifest_changed_lines += max(len(orig_lines), len(vend_lines))
        else:
            manifest_changed_lines += sum(1 for a, b in zip(orig_lines, vend_lines) if a != b)
        continue

    if not rel.endswith(".rs"):
        raise SystemExit(f"ERROR: non-Cargo.toml, non-.rs file modified: {rel}")

    orig_lines = b_orig.decode("utf-8").splitlines(keepends=True)
    vend_lines = b_vend.decode("utf-8").splitlines(keepends=True)
    if len(orig_lines) != len(vend_lines):
        raise SystemExit(
            f"ERROR: line count changed in {rel} ({len(orig_lines)} -> {len(vend_lines)}); "
            f"lines may not be added or deleted"
        )

    contexts = compute_line_contexts(orig_lines)
    for idx, (o_line, v_line) in enumerate(zip(orig_lines, vend_lines)):
        if o_line == v_line:
            continue
        lineno = idx + 1
        if contexts[idx] != "top":
            raise SystemExit(
                f"ERROR: forbidden change inside function body, attribute, comment, or string at {rel}:{lineno}\n"
                f"  - {o_line.rstrip()}\n"
                f"  + {v_line.rstrip()}"
            )
        if not is_visibility_only_change(o_line, v_line):
            raise SystemExit(
                f"ERROR: non-visibility change at {rel}:{lineno}\n"
                f"  - {o_line.rstrip()}\n"
                f"  + {v_line.rstrip()}"
            )
        rs_changed_lines += 1

print(
    f"OK: vendor/stwo matches pinned upstream ({len(changed_files)} files changed: "
    f"{', '.join(changed_files)}; {rs_changed_lines} visibility lines in .rs, "
    f"{manifest_changed_lines} lines in Cargo.toml)."
)
PYEOF

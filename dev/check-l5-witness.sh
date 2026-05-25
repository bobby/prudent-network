#!/usr/bin/env bash
#
# L5 external-witness check for PUBKEY_THUMBPRINT_ALL_ZERO_STAND_INS.
#
# ROADMAP §4.3 OPEN row "L5 external-witness format for the locked
# `pubkey_thumbprint` vector" is closed by this script: re-derive
# SHA-256 over 2560 zero bytes via an independent toolchain (Python's
# hashlib), extract the 32-byte constant baked into
# `crates/prudent-core/src/identity/thumbprint.rs`, and assert
# byte-for-byte equality. CI runs this on every push so any drift in
# the constant — manual edit, refactor, or merge mishap — fails the
# lane before the Rust unit test (which only catches Rust-side
# derivation drift, not the constant itself per the self-circularity
# caveat in `crates/prudent-core/tests/witness_check.md`).
#
# Exit codes:
#   0 — witness matches the constant.
#   1 — mismatch (drift detected; investigate before merging).
#   2 — environment problem (Python missing, source file moved, or
#       the const block is malformed / has wrong byte count).
#
# Run locally:
#   ./dev/check-l5-witness.sh

set -euo pipefail

SOURCE="crates/prudent-core/src/identity/thumbprint.rs"

if [[ ! -f "$SOURCE" ]]; then
    echo "L5 witness: $SOURCE not found (cwd must be repo root)" >&2
    exit 2
fi

if ! command -v python3 >/dev/null 2>&1; then
    echo "L5 witness: python3 is required for the independent SHA-256 derivation" >&2
    exit 2
fi

# All extraction + comparison in a single Python invocation. Python is
# already required for the independent SHA-256 derivation, so doing the
# array parsing here too eliminates the awk extractor's two failure
# modes:
#   * a future comment inside the array literal containing a `0xNN`
#     literal (line- and block-comments are stripped before extraction);
#   * hex literals on the closing `];` line being dropped because the
#     extractor's branch ordering reset state before scanning bytes.
# The regex insists on `[u8; 32]` + exactly 32 `0xNN` bytes inside the
# matched block, so any reformat that smuggles the wrong count fails
# loudly rather than silently passing.
python3 - "$SOURCE" <<'PY'
import hashlib
import re
import sys

source_path = sys.argv[1]
with open(source_path, "r", encoding="utf-8") as fh:
    src = fh.read()

block = re.search(
    r"pub\s+const\s+PUBKEY_THUMBPRINT_ALL_ZERO_STAND_INS\s*:\s*"
    r"\[\s*u8\s*;\s*32\s*\]\s*=\s*\[(?P<body>.*?)\]\s*;",
    src,
    re.DOTALL,
)
if block is None:
    print(
        f"L5 witness: could not find `pub const PUBKEY_THUMBPRINT_ALL_ZERO_STAND_INS: [u8; 32] = [ ... ];` "
        f"in {source_path}",
        file=sys.stderr,
    )
    sys.exit(2)

body = block.group("body")
# Strip line + block comments so a future explanatory comment inside
# the array literal cannot smuggle a `0xNN` literal into the byte count.
body_no_line_comments = re.sub(r"//[^\n]*", "", body)
body_clean = re.sub(r"/\*.*?\*/", "", body_no_line_comments, flags=re.DOTALL)

bytes_found = re.findall(r"0x([0-9a-fA-F]{2})", body_clean)
if len(bytes_found) != 32:
    print(
        f"L5 witness: extracted {len(bytes_found)} `0xNN` literals from "
        f"PUBKEY_THUMBPRINT_ALL_ZERO_STAND_INS, expected exactly 32 — "
        f"has the constant been reformatted?",
        file=sys.stderr,
    )
    if bytes_found:
        print("  bytes found: " + ", ".join("0x" + b for b in bytes_found), file=sys.stderr)
    sys.exit(2)

actual_hex = "".join(b.lower() for b in bytes_found)
expected_hex = hashlib.sha256(b"\x00" * 2560).hexdigest()

if actual_hex != expected_hex:
    print("L5 witness MISMATCH:", file=sys.stderr)
    print(f"  Python SHA-256(0 * 2560):       {expected_hex}", file=sys.stderr)
    print(f"  PUBKEY_THUMBPRINT_ALL_ZERO...:  {actual_hex}", file=sys.stderr)
    print(f"  source: {source_path}", file=sys.stderr)
    sys.exit(1)

print(
    f"L5 witness OK: {expected_hex} "
    f"(SHA-256 of 2560 zero bytes matches PUBKEY_THUMBPRINT_ALL_ZERO_STAND_INS)"
)
PY

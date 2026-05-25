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
#   2 — environment problem (Python missing, source file moved).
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

# Independent derivation: SHA-256 over 2560 zero bytes (Ed25519 32 +
# ML-DSA-44 1312 + X25519 32 + ML-KEM-768 1184 = 2560).
expected_hex=$(python3 -c "import hashlib; print(hashlib.sha256(b'\\x00' * 2560).hexdigest())")

# Extract the baked-in constant. The declaration spans two lines
# (16 bytes per line) inside a fixed `[u8; 32]` literal. Pull every
# `0xNN` between the opening `[` of the declaration and the matching
# `];`, concatenate, lowercase.
actual_hex=$(awk '
    /pub const PUBKEY_THUMBPRINT_ALL_ZERO_STAND_INS: \[u8; 32\] = \[/ { in_const = 1; next }
    in_const && /\];/ { in_const = 0 }
    in_const {
        while (match($0, /0x[0-9A-Fa-f]{2}/)) {
            byte = substr($0, RSTART + 2, 2)
            printf("%s", tolower(byte))
            $0 = substr($0, RSTART + RLENGTH)
        }
    }
' "$SOURCE")

if [[ -z "$actual_hex" ]]; then
    echo "L5 witness: could not extract bytes from $SOURCE — has the constant moved or been reformatted?" >&2
    exit 2
fi

if [[ ${#actual_hex} -ne 64 ]]; then
    echo "L5 witness: extracted ${#actual_hex} hex chars from $SOURCE, expected 64 (32 bytes)" >&2
    echo "  actual: $actual_hex" >&2
    exit 2
fi

if [[ "$expected_hex" != "$actual_hex" ]]; then
    echo "L5 witness MISMATCH:" >&2
    echo "  Python SHA-256(0 * 2560):       $expected_hex" >&2
    echo "  PUBKEY_THUMBPRINT_ALL_ZERO...:  $actual_hex" >&2
    echo "  source: $SOURCE" >&2
    exit 1
fi

echo "L5 witness OK: $expected_hex (SHA-256 of 2560 zero bytes matches PUBKEY_THUMBPRINT_ALL_ZERO_STAND_INS)"

#!/usr/bin/env bash
# capture-madsim-regression.sh — Phase 0.C plumbing.
#
# Invoked from the test-madsim lane of .github/workflows/rust.yml on
# failure. Reads test output piped on stdin (or passed as the first
# argument as a file path), greps for `FAIL seed=0x<hex>` lines, and
# writes:
#
#   spec/vectors/sim-regressions/output.log
#     — the full test-output blob, captured verbatim ONCE.
#   spec/vectors/sim-regressions/seeds.txt
#     — newline-separated lowercase-hex list of every distinct pinned
#       seed found in the output.
#
# Phase 0.C scope: this is plumbing. The payload is the raw test-output
# blob (plain text — file extension is `.log`, not `.bincode`, so no
# downstream tool tries to deserialize it as a `RegressionVector`).
# Once a real failing seed is captured, a follow-up will replace this
# with a tool that re-derives a structured `RegressionVector` per
# pinned seed and writes one `SEED-<hex>.bincode` per seed.
#
# Usage:
#   1. Pipe test output:
#        cargo test ... 2>&1 | dev/capture-madsim-regression.sh
#   2. Pass a file:
#        dev/capture-madsim-regression.sh /tmp/test-output.log
#   3. CI:
#        - name: capture regressions on failure
#          if: failure()
#          run: dev/capture-madsim-regression.sh < /tmp/test-output.log
#
# Exit status:
#   0 — script ran cleanly (either captured >=1 seed or found nothing
#       to capture; the no-capture case is logged but not a failure, so
#       the CI step that owns this script does not chain-fail when the
#       underlying test failed for unrelated reasons like a compile
#       error).
#   non-0 — unrecoverable script error (filesystem permission, etc.).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
OUT_DIR="$REPO_ROOT/spec/vectors/sim-regressions"

mkdir -p "$OUT_DIR"

# Read input — either a file argument or stdin.
INPUT_BLOB="$(cat "${1:-/dev/stdin}")"

# Grep for the FAIL-seed marker. Capture every distinct hex seed (a
# single test run can produce multiple failures with distinct seeds).
# Written for bash 3.2 compatibility (macOS default) — no `mapfile`.
SEEDS_RAW="$(
  printf '%s\n' "$INPUT_BLOB" \
    | (grep -oE 'FAIL seed=0x[0-9a-fA-F]{64}' || true) \
    | sed -E 's/^FAIL seed=0x//' \
    | tr 'A-F' 'a-f' \
    | sort -u
)"

if [ -z "$SEEDS_RAW" ]; then
  echo "capture-madsim-regression: no 'FAIL seed=0x<hex>' lines in input — nothing to capture" >&2
  exit 0
fi

# Write the full output ONCE — don't duplicate the blob per seed.
OUTPUT_FILE="$OUT_DIR/output.log"
printf '%s' "$INPUT_BLOB" > "$OUTPUT_FILE"

# Write the seed list as a tiny side-channel artefact.
SEEDS_FILE="$OUT_DIR/seeds.txt"
printf '%s\n' "$SEEDS_RAW" > "$SEEDS_FILE"

COUNT="$(printf '%s\n' "$SEEDS_RAW" | wc -l | tr -d ' ')"
echo "capture-madsim-regression: captured $COUNT distinct seed(s) into $SEEDS_FILE" >&2
echo "capture-madsim-regression: full test output ($(wc -c < "$OUTPUT_FILE") bytes) at $OUTPUT_FILE" >&2
exit 0

#!/usr/bin/env bash
# Phase 1C.5 7-day full gate — the manual close-out per
# ROADMAP §5.1. Delegates to run-smoke.sh with the long duration.
#
# This is per-release manual runtime, not CI. Operator records the
# pass to `last-pass.txt` per the attestation discipline in
# README.md.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SECONDS_IN_DAY=$((24 * 3600))

SMOKE_DURATION_SECS="$((7 * SECONDS_IN_DAY))" \
  CHAOS_RATE="${CHAOS_RATE:-1}" \
  P95_TARGET_MS="${P95_TARGET_MS:-60000}" \
  "$ROOT_DIR/scripts/run-smoke.sh"

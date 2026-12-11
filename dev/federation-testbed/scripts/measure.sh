#!/usr/bin/env bash
# Synthetic poller-observation measurement only (ADR-0104).
# One-shot exits 0 only for complete passing observations, 1 for an incomplete
# or failed sample, 2 for configuration/output errors. Watch mode keeps trying.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

measure_once() {
  python3 "$ROOT_DIR/scripts/measure.py" \
    --chaos-log "${CHAOS_LOG:-$ROOT_DIR/.shared/chaos.log}" \
    --site-logs "${SITE_LOGS_DIR:-$ROOT_DIR/.shared/site-logs}" \
    --records "${OUT_RECORDS:-$ROOT_DIR/.shared/measurements.jsonl}" \
    --summary "${OUT_P95:-$ROOT_DIR/.shared/p95.json}" \
    --target-ms "${P95_TARGET_MS:-60000}"
}

case "${1:-}" in
  --watch)
    while true; do
      measure_once || echo "observation collection incomplete or rejected; see report" >&2
      sleep 60
    done
    ;;
  "") measure_once ;;
  *) echo "usage: $0 [--watch]" >&2; exit 2 ;;
esac

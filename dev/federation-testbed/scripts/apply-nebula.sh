#!/usr/bin/env bash
# Phase 1C.5 Nebula apply trampoline (ADR-0029 §1 "Apply-script stubs").
#
# Watches the Nebula agent's emit directory (`<output_dir>/`) for new
# / changed `<thumb>.yaml` manifests + `<thumb>.revoked.yaml` removal
# markers and logs one JSON ingestion event per file change. This
# historical measurement fixture records agent emission latency. Use the
# signed publication and receiver commands in the testbed README for the
# actual Nebula issuance and withdrawal workflow.
#
# Usage: apply-nebula.sh <emit_dir>

set -euo pipefail
EMIT_DIR="${1:?usage: apply-nebula.sh <emit_dir>}"
mkdir -p "$EMIT_DIR"

declare -A seen
while true; do
  shopt -s nullglob
  for f in "$EMIT_DIR"/*.yaml; do
    sig="$(stat -c '%n:%Y:%s' "$f" 2>/dev/null || stat -f '%N:%m:%z' "$f")"
    if [[ "${seen[$f]:-}" != "$sig" ]]; then
      printf '{"applied_at_ms":%s,"agent":"nebula","file":"%s"}\n' \
        "$(($(date +%s%N) / 1000000))" "$f"
      seen[$f]="$sig"
    fi
  done
  shopt -u nullglob
  sleep 1
done

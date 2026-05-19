#!/usr/bin/env bash
# Phase 1C.5 yggdrasil apply trampoline.
#
# Watches the agent's emit directory (`<output_dir>/nebula/`) for
# new / changed *.yaml manifests + *.revoked.yaml removal markers,
# logs ingestion events. Real `nebula-cert sign` invocation is a
# Phase 1D follow-up (ADR-0029 §"Apply-script stubs"); 1C.5 measures
# the agent's emission latency.
#
# Usage: apply-yggdrasil.sh <emit_dir>

set -euo pipefail
EMIT_DIR="${1:?usage: apply-yggdrasil.sh <emit_dir>}"
mkdir -p "$EMIT_DIR"

declare -A seen
while true; do
  for f in "$EMIT_DIR"/*.yaml; do
    [[ -f "$f" ]] || continue
    sig="$(stat -c '%n:%Y:%s' "$f" 2>/dev/null || stat -f '%N:%m:%z' "$f")"
    if [[ "${seen[$f]:-}" != "$sig" ]]; then
      printf '{"applied_at_ms":%s,"agent":"yggdrasil","file":"%s"}\n' \
        "$(($(date +%s%N) / 1000000))" "$f"
      seen[$f]="$sig"
    fi
  done
  sleep 1
done

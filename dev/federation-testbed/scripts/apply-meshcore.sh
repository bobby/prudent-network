#!/usr/bin/env bash
# Phase 1C.5 MeshCore apply trampoline (ADR-0029 §1 "Apply-script stubs").
#
# Watches the MeshCore agent's emit directory
# (`<output_dir>/psk/<thumb>.envelope.cbor`) for new / changed
# per-recipient PSK distribution envelopes, logs one JSON ingestion
# event per file change. Real MeshCore-CLI / Reticulum injection is a
# Phase 1D follow-up (no official Debian package today; see
# Dockerfile.site §"Upstream binaries"); 1C.5 measures the agent's
# emission latency only.
#
# Usage: apply-meshcore.sh <emit_dir>

set -euo pipefail
EMIT_DIR="${1:?usage: apply-meshcore.sh <emit_dir>}"
# The MeshCore agent writes its envelopes into a `psk/` subdirectory
# under output_dir (`MeshCoreAgent::apply_to_dir` joins "psk").
PSK_DIR="$EMIT_DIR/psk"
mkdir -p "$PSK_DIR"

declare -A seen
while true; do
  shopt -s nullglob
  for f in "$PSK_DIR"/*.envelope.cbor; do
    sig="$(stat -c '%n:%Y:%s' "$f" 2>/dev/null || stat -f '%N:%m:%z' "$f")"
    if [[ "${seen[$f]:-}" != "$sig" ]]; then
      printf '{"applied_at_ms":%s,"agent":"meshcore","file":"%s"}\n' \
        "$(($(date +%s%N) / 1000000))" "$f"
      seen[$f]="$sig"
    fi
  done
  shopt -u nullglob
  sleep 1
done

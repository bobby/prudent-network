#!/usr/bin/env bash
# Phase 1C.5 Yggdrasil apply trampoline (ADR-0029 §1 "Apply-script stubs").
#
# Watches the Yggdrasil agent's emit directory (`<output_dir>/`) for
# the single `allowed-peers.json` allowlist snapshot the agent emits
# each tick, and logs one JSON ingestion event per file change. Real
# `yggdrasil -useconffile` reload is a Phase 1D follow-up; 1C.5
# measures the agent's emission latency only.
#
# Usage: apply-yggdrasil.sh <emit_dir>

set -euo pipefail
EMIT_DIR="${1:?usage: apply-yggdrasil.sh <emit_dir>}"
mkdir -p "$EMIT_DIR"

ALLOWLIST="$EMIT_DIR/allowed-peers.json"
seen_sig=""

while true; do
  if [[ -f "$ALLOWLIST" ]]; then
    sig="$(stat -c '%n:%Y:%s' "$ALLOWLIST" 2>/dev/null \
      || stat -f '%N:%m:%z' "$ALLOWLIST")"
    if [[ "$seen_sig" != "$sig" ]]; then
      printf '{"applied_at_ms":%s,"agent":"yggdrasil","file":"%s"}\n' \
        "$(($(date +%s%N) / 1000000))" "$ALLOWLIST"
      seen_sig="$sig"
    fi
  fi
  sleep 1
done

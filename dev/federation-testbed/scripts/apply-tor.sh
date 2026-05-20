#!/usr/bin/env bash
# Phase 1C.5 Tor apply trampoline (ADR-0029 §1 "Apply-script stubs").
#
# Watches the Tor agent's emit directory
# (`<output_dir>/authorized_clients/<thumb>.auth`) for new / changed
# per-client auth files, logs one JSON ingestion event per file
# change. Real `tor` SIGHUP / `HUP via control-port` reload is a
# Phase 1D follow-up; 1C.5 measures the agent's emission latency
# only.
#
# Usage: apply-tor.sh <emit_dir>

set -euo pipefail
EMIT_DIR="${1:?usage: apply-tor.sh <emit_dir>}"
# The Tor agent writes auth files into an `authorized_clients/`
# subdirectory under output_dir (`TorAgent::apply_to_dir` joins
# "authorized_clients"). Matches Tor's HiddenServiceDir convention.
AUTH_DIR="$EMIT_DIR/authorized_clients"
mkdir -p "$AUTH_DIR"

declare -A seen
while true; do
  shopt -s nullglob
  for f in "$AUTH_DIR"/*.auth; do
    sig="$(stat -c '%n:%Y:%s' "$f" 2>/dev/null || stat -f '%N:%m:%z' "$f")"
    if [[ "${seen[$f]:-}" != "$sig" ]]; then
      printf '{"applied_at_ms":%s,"agent":"tor","file":"%s"}\n' \
        "$(($(date +%s%N) / 1000000))" "$f"
      seen[$f]="$sig"
    fi
  done
  shopt -u nullglob
  sleep 1
done

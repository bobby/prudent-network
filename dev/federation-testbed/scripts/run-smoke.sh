#!/usr/bin/env bash
# Poller-observation smoke only (ADR-0104). Runs the synthetic testbed
# for `SMOKE_DURATION_SECS`
# (default 3600 = 1 hour), injects revocations at 1/min, and
# measures complete per-Site observation and p95 < 60s. Does not measure
# consumer enforcement, real traffic denial or the release/pilot gate.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
COMPOSE_FILE="$ROOT_DIR/docker-compose.yml"
SMOKE_DURATION_SECS="${SMOKE_DURATION_SECS:-3600}"
CHAOS_RATE="${CHAOS_RATE:-1}"
P95_TARGET_MS="${P95_TARGET_MS:-60000}"
CHAOS_PID=""

cleanup() {
  echo "=== shutting down ==="
  docker compose -f "$COMPOSE_FILE" down -v 2>/dev/null || true
  [[ -z "$CHAOS_PID" ]] || kill "$CHAOS_PID" 2>/dev/null || true
}
trap cleanup EXIT

echo "=== bootstrap ==="
"$ROOT_DIR/scripts/bootstrap.sh"

echo "=== build image ==="
# Build from the repo root so the COPY directives find the workspace.
( cd "$ROOT_DIR/../.." && docker build -t prudent/site:1c -f dev/federation-testbed/Dockerfile.site . )

echo "=== bring up stack ==="
docker compose -f "$COMPOSE_FILE" up -d

echo "=== inject chaos at $CHAOS_RATE events/min ==="
P95_TARGET_MS="$P95_TARGET_MS" "$ROOT_DIR/scripts/chaos.sh" rate "$CHAOS_RATE" &
CHAOS_PID=$!

echo "=== running for ${SMOKE_DURATION_SECS}s ==="
sleep "$SMOKE_DURATION_SECS"

echo "=== final measurement ==="
# Stop producing decisions. No background report writer races final collection.
# Permit the
# last decision its full target window before judging missing observations.
kill "$CHAOS_PID" 2>/dev/null || true
wait "$CHAOS_PID" 2>/dev/null || true
CHAOS_PID=""
sleep "$(((P95_TARGET_MS + 999) / 1000))"
"$ROOT_DIR/scripts/measure.sh"

# Observation check only; measure.sh's nonzero exit already fails this run.
P95=$(jq -r '.p95_ms // empty' "$ROOT_DIR/.shared/p95.json")
PASS=$(jq -r '.observation_gate_pass' "$ROOT_DIR/.shared/p95.json")
if [[ "$PASS" != "true" ]]; then
  echo "=== OBSERVATION SMOKE FAILED ==="
  echo "p95: ${P95}ms (target ${P95_TARGET_MS}ms)"
  exit 1
fi
echo "=== OBSERVATION SMOKE PASSED — p95 ${P95}ms < target ${P95_TARGET_MS}ms; enforcement not measured ==="

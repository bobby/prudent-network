#!/usr/bin/env bash
# Phase 1C.5 smoke test — CI-callable subset of the Phase 1C exit
# gate. Runs the full federation testbed for `SMOKE_DURATION_SECS`
# (default 3600 = 1 hour), injects revocations at 1/min, and
# measures p95 propagation latency. Asserts p95 < 60s.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
COMPOSE_FILE="$ROOT_DIR/docker-compose.yml"
SMOKE_DURATION_SECS="${SMOKE_DURATION_SECS:-3600}"
CHAOS_RATE="${CHAOS_RATE:-1}"
P95_TARGET_MS="${P95_TARGET_MS:-60000}"

cleanup() {
  echo "=== shutting down ==="
  docker compose -f "$COMPOSE_FILE" down -v 2>/dev/null || true
  jobs -p | xargs -r kill 2>/dev/null || true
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

echo "=== measurement loop ==="
"$ROOT_DIR/scripts/measure.sh" --watch &

echo "=== running for ${SMOKE_DURATION_SECS}s ==="
sleep "$SMOKE_DURATION_SECS"

echo "=== final measurement ==="
"$ROOT_DIR/scripts/measure.sh"

# Gate check.
P95=$(jq -r '.p95_ms // empty' "$ROOT_DIR/.shared/p95.json")
PASS=$(jq -r '.gate_pass' "$ROOT_DIR/.shared/p95.json")
if [[ "$PASS" != "true" ]]; then
  echo "=== SMOKE FAILED ==="
  echo "p95: ${P95}ms (target ${P95_TARGET_MS}ms)"
  exit 1
fi
echo "=== SMOKE PASSED — p95 ${P95}ms < target ${P95_TARGET_MS}ms ==="

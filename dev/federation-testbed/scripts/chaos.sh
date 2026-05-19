#!/usr/bin/env bash
# Phase 1C.5 federation-testbed chaos injector.
#
# Inserts a revocation event into the shared chaos.json by appending
# a bucket index to the `revoked_indices` array. The Site daemons
# re-read chaos.json each tick and rebuild their bucket bitstring
# accordingly.
#
# The chaos event timestamp is logged to /var/log/prudent/chaos.log
# so the measure script can pair each revocation with the per-Site
# observation time and compute propagation latency.
#
# Usage:
#   chaos.sh revoke <bucket_index>
#   chaos.sh restore                # clears all revocations
#   chaos.sh rate <events_per_min>  # default driver: 1 random revoke / min
#
# Environment:
#   CHAOS_FILE  default: ${SHARED_DIR:-$(dirname $0)/../.shared}/chaos.json
#   CHAOS_LOG   default: ${LOGS_DIR:-/var/log/prudent}/chaos.log
#   MAX_INDEX   default: 99 (matches the 100-member roster from bootstrap.sh)

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHAOS_FILE="${CHAOS_FILE:-$ROOT_DIR/.shared/chaos.json}"
CHAOS_LOG="${CHAOS_LOG:-$ROOT_DIR/.shared/chaos.log}"
MAX_INDEX="${MAX_INDEX:-99}"

log_event() {
  # Atomic append; log line carries epoch-ms timestamp + event kind +
  # bucket index. The measure script greps these.
  local now_ms
  now_ms=$(($(date +%s%N) / 1000000))
  printf '{"chaos_at_ms":%s,"kind":"%s","bucket_index":%s}\n' \
    "$now_ms" "$1" "$2" >> "$CHAOS_LOG"
}

ensure_chaos_file() {
  if [[ ! -f "$CHAOS_FILE" ]]; then
    mkdir -p "$(dirname "$CHAOS_FILE")"
    echo '{"revoked_indices": []}' > "$CHAOS_FILE"
  fi
}

revoke_one() {
  local idx="$1"
  ensure_chaos_file
  # Atomic update: jq → tmpfile → mv.
  local tmp
  tmp=$(mktemp)
  jq --argjson i "$idx" \
    '.revoked_indices = (.revoked_indices + [$i] | unique)' \
    "$CHAOS_FILE" > "$tmp"
  mv "$tmp" "$CHAOS_FILE"
  log_event "revoke" "$idx"
}

restore_all() {
  ensure_chaos_file
  echo '{"revoked_indices": []}' > "$CHAOS_FILE"
  log_event "restore" -1
}

random_rate() {
  local per_min="${1:-1}"
  local interval_secs=$((60 / per_min))
  echo "chaos: ${per_min} revocations/min (interval ${interval_secs}s)"
  while true; do
    local idx=$((RANDOM % (MAX_INDEX + 1)))
    revoke_one "$idx"
    sleep "$interval_secs"
  done
}

case "${1:-}" in
  revoke)
    revoke_one "${2:?usage: chaos.sh revoke <bucket_index>}"
    ;;
  restore)
    restore_all
    ;;
  rate)
    random_rate "${2:-1}"
    ;;
  *)
    echo "usage: $0 {revoke <idx> | restore | rate <events_per_min>}" >&2
    exit 2
    ;;
esac

#!/usr/bin/env bash
# Phase 1C.5 federation-testbed measurement.
#
# Pairs each revocation event in chaos.log with the first observation
# of that bucket_index in each Site daemon's stdout. Emits per-Site
# propagation latencies + p95 across all Sites.
#
# Usage:
#   measure.sh                       # one-shot summary against current logs
#   measure.sh --watch               # tail mode; updates every 60s
#
# Output:
#   .shared/measurements.jsonl              — per-event records
#   .shared/p95.json                        — rolling p95 across all Sites
#
# The Phase 1C exit gate is p95 < 60s.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHAOS_LOG="${CHAOS_LOG:-$ROOT_DIR/.shared/chaos.log}"
# Site daemon stdout logs live under `<shared>/site-logs/` per
# site-entrypoint.sh. The host bind-mounts `.shared` to `/shared`, so
# the same files are reachable from both sides.
SITE_LOGS_DIR="${SITE_LOGS_DIR:-$ROOT_DIR/.shared/site-logs}"
OUT_RECORDS="${OUT_RECORDS:-$ROOT_DIR/.shared/measurements.jsonl}"
OUT_P95="${OUT_P95:-$ROOT_DIR/.shared/p95.json}"
P95_TARGET_MS="${P95_TARGET_MS:-60000}"

# Filename pattern the site entrypoint produces from sanitized SITE_DID.
# Default SITE_DIDs are `did:web:siteN.testbed` → after `[:\/]/_`
# substitution `did_web_siteN.testbed.log`.
SITE_LOG_GLOB="${SITE_LOG_GLOB:-did_web_site*.log}"

measure_once() {
  mkdir -p "$(dirname "$OUT_RECORDS")"
  : > "$OUT_RECORDS.tmp"

  # For each chaos event, find the first per-Site observation.
  if [[ ! -f "$CHAOS_LOG" ]]; then
    echo "no chaos log at $CHAOS_LOG yet" >&2
    return 0
  fi
  if [[ ! -d "$SITE_LOGS_DIR" ]]; then
    echo "no site-logs dir at $SITE_LOGS_DIR yet" >&2
    return 0
  fi

  while IFS= read -r chaos_line; do
    [[ -z "$chaos_line" ]] && continue
    local chaos_at_ms idx
    chaos_at_ms=$(jq -r '.chaos_at_ms' <<<"$chaos_line")
    idx=$(jq -r '.bucket_index' <<<"$chaos_line")
    [[ "$idx" == "-1" ]] && continue # restore event; skip

    # Each Site log line is a JSON event from prudent-site-daemon's
    # stdout. Find the FIRST tick after `chaos_at_ms` where this
    # member's thumbprint shows up in `revoked_this_tick`.
    # The thumbprint hex is the bucket index byte repeated 32 times
    # (matches the bootstrap.sh mock-key scheme).
    local thumb_hex
    thumb_hex=$(printf "%02x" "$idx")
    local i
    local thumb=""
    for ((i=0; i<32; i++)); do thumb+="$thumb_hex"; done

    # shellcheck disable=SC2231
    for site_log in "$SITE_LOGS_DIR"/$SITE_LOG_GLOB; do
      [[ -f "$site_log" ]] || continue
      local site_did first_observed_ms latency_ms
      site_did=$(basename "$site_log" .log)
      # `|| true` so an empty grep doesn't kill the loop under
      # `set -e`. We then check for "null" / empty explicitly before
      # the arithmetic compare (a "null" from jq under arithmetic
      # context would abort the script).
      first_observed_ms=$(grep -F "\"$thumb\"" "$site_log" 2>/dev/null \
        | head -1 \
        | jq -r '.now_ms // empty' 2>/dev/null || true)
      if [[ -z "$first_observed_ms" || "$first_observed_ms" == "null" ]]; then
        continue
      fi
      # Numeric compare — guarded by the null/empty check above.
      if (( first_observed_ms >= chaos_at_ms )); then
        latency_ms=$((first_observed_ms - chaos_at_ms))
        jq -nc \
          --argjson chaos "$chaos_at_ms" \
          --argjson observed "$first_observed_ms" \
          --argjson latency "$latency_ms" \
          --arg site "$site_did" \
          --argjson idx "$idx" \
          '{chaos_at_ms: $chaos, observed_at_ms: $observed, latency_ms: $latency,
            site: $site, bucket_index: $idx}' \
          >> "$OUT_RECORDS.tmp"
      fi
    done
  done < "$CHAOS_LOG"

  mv "$OUT_RECORDS.tmp" "$OUT_RECORDS"

  # Compute p95 across all records.
  local count
  count=$(wc -l < "$OUT_RECORDS" | tr -d ' ')
  if [[ "$count" -gt 0 ]]; then
    local p95
    p95=$(jq -s 'map(.latency_ms) | sort | .[((length * 95) / 100 | floor)]' \
      "$OUT_RECORDS")
    local pass=false
    [[ "$p95" -lt "$P95_TARGET_MS" ]] && pass=true
    jq -nc \
      --argjson p95 "$p95" \
      --argjson target "$P95_TARGET_MS" \
      --argjson count "$count" \
      --argjson pass "$pass" \
      '{p95_ms: $p95, target_ms: $target, sample_count: $count, gate_pass: $pass}' \
      > "$OUT_P95"
    cat "$OUT_P95"
  else
    echo '{"sample_count":0,"p95_ms":null,"gate_pass":false,"reason":"no samples yet"}' \
      | tee "$OUT_P95"
  fi
}

case "${1:-}" in
  --watch)
    while true; do
      measure_once
      sleep 60
    done
    ;;
  *)
    measure_once
    ;;
esac

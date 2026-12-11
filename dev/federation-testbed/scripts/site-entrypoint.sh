#!/usr/bin/env bash
# Site-container entrypoint — runs prudent-site-daemon, redirects its
# stdout to `/shared/site-logs/<sanitized>.log` so `measure.sh` on the
# host (where `./.shared/` is bind-mounted to `/shared/`) can parse it
# from the shared volume without `docker exec`.
#
# Naming: SITE_DID is sanitized (`:` and `/` → `_`). For the default
# `did:web:siteN.testbed` that produces `did_web_siteN.testbed.log` —
# `measure.sh` requires the explicit expected Site roster (ADR-0104).

set -euo pipefail

SITE_DID="${SITE_DID:-did:web:siteX.testbed}"
TICK_INTERVAL_SECS="${TICK_INTERVAL_SECS:-30}"

LOG_DIR="/shared/site-logs"
mkdir -p "$LOG_DIR"
LOG_FILE="$LOG_DIR/${SITE_DID//[:\/]/_}.log"

# Apply-script trampolines (logging stubs in 1C.5; real upstream
# invocation is Phase 1D). They tail the agent's emit directories
# and log per-file ingestion events to /var/log/prudent/<agent>.log.
# These logs stay container-internal; measure.sh keys on the daemon's
# stdout instead.
mkdir -p /var/log/prudent
apply-nebula.sh    /var/lib/prudent/nebula    >> /var/log/prudent/nebula.log    2>&1 &
apply-yggdrasil.sh /var/lib/prudent/yggdrasil >> /var/log/prudent/yggdrasil.log 2>&1 &
apply-meshcore.sh  /var/lib/prudent/meshcore  >> /var/log/prudent/meshcore.log  2>&1 &
apply-tor.sh       /var/lib/prudent/tor       >> /var/log/prudent/tor.log       2>&1 &

exec /usr/local/bin/prudent-site-daemon \
  --config /etc/prudent/config.json \
  --chaos /shared/chaos.json \
  --output-dir /var/lib/prudent \
  --tick-interval-secs "$TICK_INTERVAL_SECS" \
  | tee -a "$LOG_FILE"

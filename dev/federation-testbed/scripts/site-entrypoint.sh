#!/usr/bin/env bash
# Site-container entrypoint — runs prudent-site-daemon, redirects
# its stdout to /var/log/prudent/<site_did>.log so measure.sh can
# parse it from the shared logs volume.

set -euo pipefail

SITE_DID="${SITE_DID:-did:web:siteX.testbed}"
TICK_INTERVAL_SECS="${TICK_INTERVAL_SECS:-30}"
LOG_FILE="/var/log/prudent/${SITE_DID//[:\/]/_}.log"
mkdir -p "$(dirname "$LOG_FILE")"

# Apply-script trampolines (logging stubs in 1C.5; real upstream
# invocation is Phase 1D). They tail the agent's emit directories
# and log per-file ingestion events to /var/log/prudent/<agent>.log.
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

# ADR-0119 — Preserve the observation time of unchanged checkpoints

**Status:** Accepted

**Date:** 2026-12-11

**Deciders:** Prudent maintainers

**Related:** ADR-0103, ADR-0118, #14, #63, #80

## Decision

A checkpoint's tree size and root identify the observation for a pinned log.
Re-ingesting that same checkpoint keeps the original observation time and
deadline, regardless of download time or changes to its signed note wrapper.
The process-local cache still rejects a lower tree size or a different root
at the same size. A forward advance with a regressed observation time is also
rejected. The pinned client reports the cache's currently usable checkpoint
and surfaces a stale result if the re-observed checkpoint has expired.
HTTP refresh stays at the configured HTTPS origin and records observation
time after the bounded response read.

Process-local retention does not prove cold-start freshness or continuity
across restart. The operator-provisioned file remains a distinct source
with its existing provenance requirements. Durable checkpoint floors,
authoritative online provisioning and trusted time remain open.

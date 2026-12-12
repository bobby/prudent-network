# ADR-0118 — Configure a shared authoritative HTTPS status source

**Status:** Accepted

**Date:** 2026-12-11

**Deciders:** Prudent maintainers

**Related:** ADR-0080, ADR-0101, ADR-0102, ADR-0116, ADR-0117, #14, #57, #63, #80

## Decision

The daemon supports an explicit `status_source = "https"` mode. The
operator-provisioned snapshot supplies the exact bucket URLs and pinned log ID.
The Site key and existing durable history remain required. The daemon builds
and shares one provider instance between startup verification and native
session polling. The default `"snapshot"` mode continues to read the configured
local file, and a daemon with no admission snapshot keeps its existing posture.

HTTPS mode accepts only exact canonical HTTPS URLs listed in the snapshot.
Requests follow no redirects, use no environment proxies, and have bounded
concurrency, duration and body size. Live responses require the same signed
issuer, resource and bucket binding as local responses. Sample the decision
clock again after receiving each response before committing the observation.
A failed HTTPS read never falls back to seed bytes. Initial status validation
requires a reachable authoritative source in this mode.

This change supplies authoritative status reads to the built-in single-Site
daemon. The checkpoint still comes from the configured file. Online pinned
checkpoint ingestion, trusted time and production cross-Site configuration
remain separate #14 and #63 requirements.

[ADR-0126](ADR-0126-https-status-catalogue-refresh.md) supersedes the original request-on-admission and network-dependent startup behavior.

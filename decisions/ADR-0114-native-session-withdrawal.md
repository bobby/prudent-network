# ADR-0114 — Apply native status decisions to the checked connection

**Status:** Accepted  
**Date:** 2026-12-11  
**Deciders:** Prudent maintainers  
**Related:** ADR-0024, ADR-0075, ADR-0111, #14, #72, #80

## Context

The daemon commits its native QUIC connections to `QuicPeerLinks`. The former
thumbprint-only sweep used a connection collection owned by the routing runner.
Its counter could advance without closing the native connection. A delayed
status fetch can also outlive the connection and credential that it checked.

## Decision

Snapshot each admitted member view with its physical connection while holding
the admission registry lock, in the same lock order as admission and cleanup.
Poll those views using the existing status provider and decision clock. Apply
successful inactive results only to the matching connection, serialized
against replacement. Stop new dispatch by marking the connection retired and
close it. The inbound task retains responsibility for removing both indexes,
pruning the admission record and publishing PeerDown if it still owns that
connection. Count a native eviction only when the matching live handle is
retired and closed. A replacement installed during source I/O is evaluated on
a subsequent poll using its own admission record.

Remove the native thumbprint-only watch and sweep. Supersede the daemon
integration in ADR-0075. The routing runner retains its standalone eviction
API for its own callers. The poller's existing failure policy remains in
force. This decision covers a successful poll marking a direct member
credential revoked or expired. It makes no change to inter-node encoding.

## Verification

Use actual daemon-to-daemon IPv6 traffic through the TUN boundary and the
file-backed status source. Verify delivery before the status update and
connection teardown and denial afterward. Exercise live replacement while
the status source is evaluating the previous connection. Retained
authority-chain evidence, outage behavior and deployed consumer
acknowledgements remain separate milestone requirements.

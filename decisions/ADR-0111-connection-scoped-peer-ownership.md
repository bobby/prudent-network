# ADR-0111 — Connection-scoped peer ownership and atomic lifecycle publication

**Status:** Accepted
**Cache amendment:** ADR-0112 adds cached role withdrawal when the new verified
role decision is applied. Ownership and lifecycle decisions here remain active.
**Date:** 2026-12-11
**Related:** #72, #14, #63, #80, #81; ADR-0069, ADR-0075, ADR-0077, ADR-0103

## Reproduced problem

The production accept loop supports replacing a connection for the same full
member thumbprint. Its old inbound task nevertheless unregisters by thumbprint,
removes the admitted-member record and publishes PeerDown unconditionally.
A real mutual-QUIC regression at parent `58ea2d8` connects twice, closes the first
connection and observes a control frame through the still-live second inbound
task while the replacement is absent from the registry. The test fails at the
missing replacement assertion. This is evidence of lost connection ownership;
it is not a demonstration against another deployment.

Adding online revocation sources without fixing this would leave the poller's
membership inventory inconsistent with live sessions. Merely comparing remote
socket addresses is insufficient: NAT, migration and repeated connections can
reuse them. Merely checking the connection before an awaited mailbox send still
permits an old PeerDown to overtake a replacement's PeerUp. Separate role events
can likewise become associated with the wrong connection.

## Decision

One current physical QUIC connection owns each full member thumbprint and its
L15 IPv6 entry. Use quinn's stable connection ID for local owner comparisons;
it is an in-process handle, never a credential, persisted ID or wire field.
Keep registry mutations and lifecycle event publication in one bounded local
critical section. Require an admission context when the endpoint requires credential exchange;
missing context rejects with a dedicated metric. Capture the endpoint policy
instance and reject a candidate if it changes while admission/publication waits.
Reserve one mailbox slot before acquiring registry locks;
never await or perform source/database I/O while holding them.

Duplicate arbitration must agree at both endpoints. Local arrival order alone
can make both endpoints close the other's chosen connection during simultaneous
dialing. After normal mutual TLS and any required credential admission, choose
the smaller full 32-byte selection identifier among open eligible connections:

```
material = TLS-Exporter("EXPERIMENTAL-Prudent-Connection-Selection-v1", "", 32)
selection_identifier = SHA-256(material)
```

Use the ordinary completed TLS 1.3 exporter through quinn, never the early
exporter. The private-use ASCII label has no NUL; the explicit context is empty.
RFC 5705 permits unregistered private labels beginning with EXPERIMENTAL; this
profile does not claim an IANA allocation. Zeroize transient exporter material.
The hash is an opaque public selection identifier, not key material or an
identity/authentication proof. Do not log or persist it. Its ordering selects
only between connections that independently passed the normal admission gate;
it cannot confer capabilities, refresh authority or replace an identity check.
The same standard exporter produces equal identifiers at both endpoints and
independent identifiers for different full handshakes. Equal identifiers for
distinct handles reject the candidate with an explicit duplicate outcome.
This adds no message, framing, signature scheme, session protocol or primitive.

The winner atomically replaces both registry indexes and the corresponding
admission view, then publishes one internal PeerReady event. A rejected duplicate
publishes no role or peer event and installs no admission view. Reconciliation
compares full MemberViews, not just thumbprint presence, so a replacement with a
changed credential/status reference updates polling without requiring an empty
registry tick. Unchanged views still avoid repeated issuer rescans. Bound distinct
registered peers by the existing runner MAX_DIRECT_PEERS (1024); replacement
of one existing identity does not consume another slot. Reject exhausted or
closed/retired candidates visibly. Retirement marks the displaced connection
unusable before releasing ownership and closes its QUIC transport. Before
processing each newly received frame, reject retired connections; synchronous
send helpers also reject retirement. Already-dispatched bytes cannot be recalled.

Internal event contract (not CBOR or an inter-node artifact):

| Event | Fields | Meaning |
|---|---|---|
| PeerReady | full thumbprint; optional {gateway bool, federation bool} | One native connection commit, including both verified role decisions; None is explicit TOFU |
| PeerUp | full thumbprint | Existing basic/simulated transport peer notification |
| PeerDown | full thumbprint | Only the current owner's removal |
| Frame | authenticated sender; typed frame | Existing carrier contract |

Purge the two obsolete separate VcGatewayAuthorization and
VcFederationAuthorization variants. The routing actor applies PeerReady roles
and peer-up handling in a single event turn; explicit TOFU clears old role
records. Basic/simulation PeerUp retains its existing meaning. No wire CDDL
changes: none of these lifecycle messages crosses a peer connection.

Cleanup reserves its potential PeerDown slot before locking, then compares its
stable connection ID under the same registry locks. A stale task neither
unregisters nor removes an admission record nor publishes PeerDown. Current
cleanup removes both indexes and its admission record and synchronously publishes
PeerDown before a replacement can commit. Missing mailbox capacity/closed
mailboxes and poisoned state remain visible and fail closed. Use the consistent
lock order: admission registry (when present), thumb index, IPv6 index.
Count actual accepted connections and physical disconnections separately from
replacement, rejected duplicate, stale cleanup, cap rejection and retired-frame
outcomes; no member activity log is added.

## Evidence and limits

Test the production accept/bootstrap paths with real mutual QUIC: replacement,
old cleanup, one current owner in both indexes, frame delivery, repeated closes,
simultaneous bidirectional connections, admission-record retention and roles,
mailbox backpressure, native peer-cap rejection and winner close/reconnect. Verify
selection IDs agree at both ends and differ between handshakes. Exercise the
ownership policy through deterministic library tests where available and run
the full workspace/feature lanes. Removed guards must produce assertion
failures, followed by exact source restoration.

This is a prerequisite for session withdrawal, not completion of #72. Captured
authority expiry, all-path known revocations, unavailable sources, trusted time,
authoritative refresh, outage policy and per-consumer effective traffic denial
remain gates. Cached gateway/federation roles and routes also need withdrawal
at the traffic-enforcement boundary; publishing new role decisions is not
evidence that previously authorized traffic stopped. This does not complete
the independent TLS/security review.
No remote CI completion is inferred while account billing prevents jobs starting.

Sources checked 2026-12-11:

- [RFC 8446 §7.5](https://www.rfc-editor.org/rfc/rfc8446.html#section-7.5): ordinary TLS 1.3 exporters and explicit empty context.
- [RFC 5705 §4](https://www.rfc-editor.org/rfc/rfc5705.html#section-4): private-use EXPERIMENTAL labels and no terminating NUL.
- [quinn 0.11.9 Connection](https://docs.rs/quinn/0.11.9/quinn/struct.Connection.html): stable_id, close and export_keying_material; checked against the pinned local source.

Lessons: L7–L12, L15, L18, L22–L26, L28.

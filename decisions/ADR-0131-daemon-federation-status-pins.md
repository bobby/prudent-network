# ADR-0131 — Configure native federation status publishers

- Status: Accepted
- Date: 2026-12-11
- Applies to: #14, #67, #72, #80 and #81
- Lessons: L7, L8, L9, L11, L12 and L23

Seeded native admission can authenticate status publications from
multiple Sites. The local Site remains the admission trust anchor.
Its configured key is the implicit local publisher pin. Up to 64
additional Site public-key files in the status history configuration
supply publisher pins keyed by the full issuer DID. Duplicate DIDs,
including a repeat of the local issuer, fail startup. The files are
operator-provisioned trust inputs.

The snapshot provider and the HTTPS catalogue use the same pinned
history. Additional pins grant authority over signed status buckets
for their own issuer. They do not add admission anchors. The verifier
still checks the signed cross-Site path, scope ceilings, receipts and
the applicable Federation Group policy. The admission path and session
poller share the same status provider.

History reopens with the configured keys and checks retained observation
provenance. Adding a publisher does not change existing observations.
Changing or removing a pin with retained records may require a history
migration. Pin changes take effect on restart.

The startup regression uses a signed two-entry checkpoint and actual
signed status buckets for two Sites. It verifies that the local
admission gate rejects the remote member without a path, accepts the
member with the authorized logged link in snapshot and HTTPS modes, and
rejects duplicate or removed pins. Provisioning an outbound path safely, including recipient
selection and disclosure policy, remains part of #61 and #67.

# ADR-0168 — Pin the issuing Site's complete Delta set for Nebula projection

**Status** Proposed

**Related** #14, #62, #63, #72, ADR-0105, ADR-0156, ADR-0162. L7, L8, L9, L11, L12, L15, L25.

The member presentation can omit a restriction. For each projection and
renewal, the issuer supplies the complete ordered set of active logged
Capability Deltas for this exact member and deployment through the private
operator channel. The projecting Site requires the current independently
authenticated fingerprint even for zero entries. Keep that reference
independent of the presentation, files and their backups. Treat missing,
ambiguous or superseded approval as unavailable authority.

This is a local provisioning check. Existing logged envelopes and their
COSE contexts are unchanged. Compute SHA-256 starting with the literal
bytes `prudent-nebula-delta-set-v1\0` (one terminal NUL), then append
each field prefixed by its four-byte big-endian byte length, in order.

1. The 32-byte deployment.
2. The complete logged member bundle.
3. The lower and exclusive upper Unix millisecond bounds, each a separate
   eight-byte big-endian field.
4. Each complete logged Delta bundle in issuer order. The final field ends
   the input. Preserve this order for ties in Delta validity order.

Limit the interval to the normal one-day status ceiling. Both bounds must
contain the entire current decision interval. Restrict certificate authority
to the earliest of this upper bound, the approval start plus the configured
status age limit, and all ordinary admission deadlines. Apply the same
age limit independently to each required bucket. The pilot requires that
limit even when the issuer approves an empty set.
Enforce the normal evidence limits, verify every Delta and its own status
and receipt, and retain those status references for reconciliation.
A current signed status response alone cannot authenticate completeness.

The issuer must stop using an earlier approval when the set changes.
A new restriction on an already issued certificate requires explicit
withdrawal through the inventory and receiver workflow. Revocation of a
consumed Delta also triggers the ordinary withdrawal path. A fingerprint
does not discover later updates or prove freshness after whole-store
rollback. The Sites must control distribution and recovery of the current
approval. Automated issuer discovery and ongoing set-change notification
remain open. This decision does not change native Mesh presentations.

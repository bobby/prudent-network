# ADR-0149 — Record overlapping Nebula certificates before release

**Status:** Accepted for implementation
**Related:** #71, #72, ADR-0025, ADR-0104, ADR-0085. L7, L9, L11, L12, L15, L23.

A revocation needs every consumer certificate a member can still present. The
receiver probe shows that the original and renewed certificate can authenticate
independently, even when both contain the same key. Use one protected inventory
per Nebula deployment. Commit a certificate record before releasing it to a
client. Existing certificates need inventory coverage before the deployment
can claim complete withdrawal. An empty inventory cannot establish that coverage.

The operator provides a local Prudent manifest, the certificate, the deployed
Nebula CA bundle, and the intended endpoint networks. Use the pinned
`nebula-cert` CLI to verify and inspect the same bounded certificate bytes.
Require the projected full subject name, X25519 key, exact group set, and both
the duration and absolute deadline. Reject unsafe network grants for the
endpoint profile. Store the upstream fingerprint, issuing CA fingerprint,
subject and VC reference in a private SQLite database. This indexing state is
independent of traffic and must remain available across restarts.

Apply local withdrawal markers monotonically. A withdrawal arriving before
registration prevents later recording and release for that subject. Keep all
recorded fingerprints in the blocklist, including expired ones, so a regressed
clock cannot make an omitted predecessor usable. Bound the store and reject
further writes when it is full. Emit a single consistent generation and
fingerprint list. The snapshot carries no member, issuer, key or VC identifiers.

The local workflow relies on protected manifest and marker inputs from the
operator's authenticated Prudent deployment. It also relies on the operator to
withhold certificates until inventory commit succeeds. Signed distribution,
verified receiver application, independent rollback protection and effective
denial measurement at all receivers remain separate #71 gates.

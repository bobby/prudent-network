# ADR-0157 — Retain verified status references for Nebula withdrawal

**Status:** Accepted for implementation

**Related:** #57, #63, #71, ADR-0155, ADR-0156, L7, L9, L11, L12

The enrollment operator retains the exact status references consumed by the
successful admission decision. Store one private local record per issuable
manifest. Bind the record to the full device identity, explicit deployment
and configured protected status-history identity. Keep records for all
overlapping issuances until their certificates can no longer be used.

Sync the record and its directory before exposing the issuance manifest. A byte-identical
retry can reuse the record. A conflict refuses issuance. The issuer's
operator owns both paths and keeps them private. The local record carries
no positive authorization. It only identifies which already authenticated
status references can withdraw the device's existing access.

Reconciliation reads one record, checks the configured binding, and checks
the corresponding status references against the configured source. An
authenticated revoked bit from any recorded dependency permits a withdrawal
marker for that device. Accept retained authenticated denials through an
unavailable or expired source. Missing evidence contributes to aggregate
failure counts and never creates a withdrawal on its own. A clear result
never issues or renews a certificate. The operator's signed inventory
publication and receivers still enact the withdrawal.

The protected operator store and deployment configuration are the local
trust boundary. Restore and custody of enrollment records are part of the
operator's inventory recovery procedure.

For the selected witnessed enrollment commands the certificate name and
removal marker use the same deployment-scoped inventory subject. Its
encoding is the lowercase hex of SHA-256 over the literal bytes
`prudent-nebula-certificate-name-v1\0` followed by the 32-byte deployment ID
and the full 32-byte admitted device thumbprint. A renewal in the same
deployment retains that subject. An issuer keeps the raw thumbprint in the
private withdrawal record. Authority decisions still use the full
verified device key and status references.

This removes the raw Prudent thumbprint from the Nebula certificate name.
A peer can still correlate deployments if a device reuses its X25519 key
or if the peer already knows the thumbprint and deployment IDs. Use fresh
device keys in distinct deployments as described by ADR-0142. The new
private records use version 2. A test site with pre-release unscoped
certificates must retire that CA trust and reprovision enrollment and
withdrawal records before using this profile.

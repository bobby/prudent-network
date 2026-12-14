# ADR-0163 — Require current status in the Site enrollment service

**Status:** Accepted for implementation

**Related:** #63, #80, #263, ADR-0101, ADR-0141, ADR-0160. L11, L12, L26.

The Site enrollment operator selects a witnessed device and a status-list
slot. The stock issuer checks the slot against the Site's signed entry in
its configured admission snapshot and existing protected status history.
The expected issuer comes from the configured Site identity and the status
signing pin comes from that Site's current key set. Look up the full
configured canonical URL, bucket and selected index. Reject an unavailable,
expired, unauthenticated or rolled-back publication, and reject a revoked
slot before reserving it. A frozen publication prevents allocating a new
slot. A slot reserved earlier still requires a current clear bit at
redemption.

Recheck current status after validating the offer and PIN and before
consuming a code. After proof validation, check status before preparing or
submitting the credential and again after logging, before consuming the
token. Cap the decision at the earlier signed status deadline observed
during that request. Keep a pending logged credential and its original
proof context when a status check prevents release. The wallet and access
verifier still verify their own current status independently.

The stock service requires the signed snapshot path, the existing history
path and its expected identifier at startup. The file is read on decisions
and may be replaced atomically by the Site's publisher. Trusted time and
verification of continuity after restoring the entire status store still
follow the separately approved deployment policy in ADR-0141.

## HTTPS catalogue option

One issuer instance may refresh its configured bucket from the authoritative
HTTPS URL. An explicitly provisioned TLS root selects this mode. The
operator-configured URL and bucket number select the only refreshable
reference. The existing protected status history authenticates that
reference using the configured Site signing key. The service samples its
clock at the normal decision boundaries, and an unchanged or failed refresh
cannot advance the original signed deadline.

The first sweep starts with the server and repeats after a fixed delay.
Enrollment requests read the authenticated local history. An unavailable
publisher can leave the server running while it denies issuance without
current evidence. The file snapshot remains selectable as an explicit source
for supervised deployments. The two sources are mutually exclusive.

The real service test covers a 503 at startup, background recovery from a
correctly signed bucket, refusal of a revoked slot, and use of still-current
observations after restarting during publication failure. Approved time
sources and a deployed recovery exercise remain separate acceptance gates.

Lessons L7, L9, L11, L12, L18 and L26.

# ADR-0155 — Apply verified Nebula withdrawals during partial status failure

**Status:** Accepted

**Related:** ADR-0117, ADR-0141, ADR-0149, ADR-0151, ADR-0153, #57, #63, #71, L7, L11, L12

## Decision

Publish a new Nebula issuance view only after a complete successful
admission poll. When a status lookup fails, use the poller's
withdrawal-only result for the Nebula inventory. Each authenticated
revocation continues through the existing marker, inventory, signed
publication and receiver application path, even if a different reference
for the same member or another member is unavailable. Retained,
authenticated revocation evidence can still supply a negative decision
under ADR-0117 and the status history rules.

An unavailable or invalid bucket contributes to aggregate failure
counts. It creates no removal marker by itself. Keep existing issuance
artifacts for unaffected members under their original absolute deadlines.
Treat the withdrawal result as a separate operation so the adapter
cannot mint or extend issuance artifacts from a partial check. An
observed clock regression aborts the poll before applying any result.

The Site operator must run inventory publication and verify receiver
acknowledgement and effective denial. Established connectivity during
an outage remains bounded by the issued certificate, authenticated
withdrawals as received, and the deployment's time policy.

## Verification

The signed Nebula drill removes one authority's status source after
establishing a complete issuance view. A confirmed revocation from the
other source must still replace the affected manifest with a withdrawal
marker. The retained manifest must remain byte-identical. The live
publisher and both consumers then exercise inventory application, new
and established traffic denial, and retained traffic, including a
delayed receiver.

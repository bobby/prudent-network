# ADR-0158 — Reconcile enrollment records before signing Nebula withdrawals

**Status:** Accepted for implementation

**Related:** #57, #63, #71, #78, ADR-0153, ADR-0155, ADR-0157. L7, L11, L12.

The publisher can scan its private enrollment record directory before consuming
the withdrawal spool. Bounded batch reconciliation uses one configured status
refresh and one lookup per referenced bucket identity per scan. It follows all
recorded references for each enrollment. Multiple records for the same device
may confirm one withdrawal marker.

A malformed record or unavailable source produces a redacted failure count.
Other authenticated withdrawals still reach the spool. If the reconciliation
process fails entirely, publish existing confirmed markers and report failure.
The normal signed publication and monotonic inventory rules still apply.
An incomplete result exits unsuccessfully even if it publishes a stronger
inventory. A scheduled publisher must surface that result to the operator.

The directory holds private enrollment records, with JSON filenames selected
for processing. Atomically written temporary files are ignored. Keep it
separate from the served publications. The managed Linux publisher uses the
same deployment identifier for reconciliation and publication.

If the configured HTTPS catalogue is missing, malformed or cannot establish
a live provider, reconcile the previously verified enrollment records against
the protected status history. Read only authenticated denials bound to each
record's issuer, URL, bucket and index. A clear or unavailable history entry
emits no marker. Signal catalogue failure separately from per-bucket
refresh failures, and publish any confirmed withdrawal before returning the
degraded result. New enrollment still requires the configured live sources.
The Site authority, history identity and stored signing pins must still open
and validate before reconciliation can produce a withdrawal.

A readable HTTPS catalogue can contain a damaged entry. For withdrawal
reconciliation, authenticate entries independently and report the number
excluded. A URL that occurs more than once excludes every occurrence of
that URL. Refresh only the authenticated, unambiguous entries. For a
previously verified enrollment record, retained denial is still available
through the exact protected history even when its reference is absent
from the refresh catalogue. Admission continues to require a complete
valid catalogue.

A damaged individual marker in the private spool is reported and skipped
while valid markers are committed together. The inventory command reports
valid and invalid marker counts and returns a degraded status when it skipped
a marker. The publisher preserves and signs the valid withdrawals and also
reports failure in that case. An unreadable, unsafe or oversized directory
fails the scan before any markers are committed. Operators retain the
damaged input in restricted custody for investigation or reconstruction
from authenticated status history.

# ADR-0153 — Publish and schedule Nebula withdrawal updates

**Status:** Accepted for implementation
**Related:** #61, #71, #72, #78, ADR-0149–0152. L7, L11, L12 and L23.

A publisher consumes the local Prudent agent's withdrawal marker directory,
then snapshots the authenticated issuance inventory. Read marker files with
canonical subject names, check that the filename and content name the same
subject, and retain new withdrawals in one transaction. Leave the source
markers in place so publisher restarts and repeated scans are idempotent.

A publisher restart reuses the last signed publication as its local floor.
Verify the current publication before replacing it. Refuse a lower generation,
conflicting same-generation contents, and removal of a retained fingerprint.
Sign a changed snapshot and atomically replace the published artifact. An
unchanged snapshot preserves the file and its generation. Report a nonzero
missing-issuance count as an incomplete outcome after publishing known denies.
Protect the inventory and publisher keys separately from the public-key pin
and the HTTPS artifact directory.

Create a new deployment's first publication explicitly. If the output file
is missing on an existing deployment, ordinary scheduling fails before
consuming withdrawal markers. Recovery uses the independently retained
signed publication and its approved digest as a minimum. It also checks any
surviving publication so a recovery input cannot discard newer known denies.
Recovery checks the restored issuance history, withdrawals, host-key
retirements and signer time floor against the independently retained private
inventory. Verify the exact backup bytes against their separately approved
digest and use a private copy of those bytes for the check. The candidate
inventory is checked in the read transaction that produces the snapshot to
be signed. Operators retain the private inventory outside the
served publication directory and keep the approved recovery references
separate from the restored storage.

The Linux scheduler example invokes the existing one-shot authenticated
receiver pull. Operations retain the receiver generation and use unit results
and local status for reporting failures. A receiver's acknowledged reload is
separate from observed application denial. Do not restore an older signed
publication as an operational rollback. Leave the last applied deny list in
place while repairing publication or scheduling. Whole-store rollback anchors,
field authority provisioning, and mobile receiver operation remain gates.


Receivers can export a labelled operational receipt from protected state.
The operator collects receipts over an authenticated channel. The
collector requires an explicit roster and an authenticated reference
snapshot. It compares the canonical inventory digest, publisher and
deployment binding, target generation, and last acknowledgement. A
pending or missing acknowledgement fails completeness. Receipts exclude
certificate fingerprints, member identifiers, and connection histories.
Measure actual traffic denial in the field separately.

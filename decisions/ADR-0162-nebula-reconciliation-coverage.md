# ADR-0162 — Check Nebula reconciliation coverage against issuance

**Status:** Accepted for implementation

**Date:** 2026-12-13

**Related:** #71, #72, #78, ADR-0157, ADR-0158

A scan of the private enrollment directory can succeed after a record is
lost. Counting parsed files cannot establish that every usable issuance has a
corresponding status reference, and renewals of one device can have different
credentials and status slots.

Write the Member VC identifier into each new private withdrawal record. In
scheduled publication, read the set of scoped certificate name and credential ID
pairs from the issuance inventory. Include each pair with an unexpired
certificate that is neither withdrawn nor retired. Check time against the
inventory's retained signer floor. The publisher supplies the bounded roster
directly to the local reconciler over its standard input. A record counts
toward coverage only after its schema, deployment, history identity and
status references have been validated. Derive the scoped name with the same
function used at issuance. A different credential from the same
device does not cover the omitted credential.

Report missing pairs as a count. A failure to read the roster, or a new
credential pair entering the roster during publication, also makes the
result incomplete. Previously confirmed withdrawal markers and those from
other valid records still publish. Inventory ages, roster identifiers and
record contents stay within the local operator tools. The signed receiver
artifact has the same format.

Previous private records lack the credential identifier. Re-project them
from the verified enrollment evidence using new record files. Do not attach
an identifier to older files by hand. Retain the receiver's known denies
throughout the change.

Lessons L7, L9, L11, L12, L15.

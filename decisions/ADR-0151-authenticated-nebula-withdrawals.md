# ADR-0151 — Authenticate distributed Nebula withdrawal snapshots

**Status:** Accepted for implementation
**Related:** #71, #72, ADR-0090, ADR-0149, ADR-0150. L1, L2, L3, L4, L7, L9, L11, L12, L23, L25.

Use the existing deterministic Ed25519 and ML-DSA-44 `COSE_Sign` profile
for a snapshot's transit between the issuer and receivers. The verifier
supplies the `nebula-withdrawals` purpose and a configured 32-byte deployment ID
as the context binding. Require a locally installed publisher key pin and
match the same deployment ID in the payload. Provision a separate publisher
keyset from the enrollment authority and Nebula CA keys. Multiple receivers
in one deployment can verify the same signed artifact without a shared secret.

The payload carries the full inventory generation, the number of withdrawals
without a known issuance record and a sorted packed sequence of 32-byte
fingerprints. It carries no member identifier, certificate, issuer identifier,
or per-receiver communication event. The same upper bound of 65,536
fingerprints applies in the inventory, signed form and Linux receiver.

Verify both signature legs, the full deployment binding and canonical payload
before passing the snapshot to the receiver state machine. The authenticated
path uses the same monotonic generation and no-removal rules as the protected
local path. Pin one delivery mode per receiver state and refuse to reopen a
verified deployment as an unsigned local feed. The signed snapshot can only add
withdrawals, so receipt does not refresh ordinary authorization deadlines.
Freshness monitoring, key rotation, transfer scheduling, a rollback anchor
outside the receiver filesystem and mobile application remain separate gates.

The checked-in Go witness corpus provides independent byte equality for empty
and populated snapshots. Rust and Go both reject the malformed, noncanonical,
wrong-context and corrupted-signature witnesses. The independent Ruby CDDL
check covers the envelope and nested payload shapes.
[Witness corpus](../spec/vectors/nebula-withdrawals/README.md)

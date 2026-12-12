# ADR-0130 — Complete Go claim conformance for the credential corpus

- Status: Accepted
- Date: 2026-12-11
- Applies to: #69, #74 and #81
- Lessons: L1, L2, L5, L6, L7, L12, L22 and L23

The Go reference implementation now encodes and authenticates the
Capability Delta, Re-Affirmation Credential and Offline Credential
Offer claims. It uses the deterministic codec from ADR-0128 and the
current COSE purposes. Delta verification binds the expected member ID.
RAC verification checks the signed interval and its 24-hour lifetime
limit. The RAC binding check compares the full member ID and the digest
of the exact authenticated inner member envelope. Offline offers keep
the Rust receiver's inclusive expiry and the per-field credential cap.

The offline-offer specification and CDDL record the RFC 9052 signing structure with
authenticated external AAD per ADR-0090. Its field limits now match
the Rust decoder. Rust rejects additional fields in the closed offer
map. A regression signs an offer with an undeclared field, verifies
the signature, and confirms that typed decoding rejects it.

Go independently reproduces every signed positive in the primary
credential corpus. The tests cover all locked negatives there,
including signed capability overreach against an authenticated parent.
The Go RAC claim verifier also rejects all four signed malformed RAC
fixtures in the reaffirmation corpus and checks ID and digest binding
against the actual authenticated flow member.

These APIs verify claims. Status, transparency, full federation
authorization, offline redemption and complete protocol parity remain
requirements of #74. Credential claims alone grant no admission.

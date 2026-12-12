# Admission carrier shapes (ADR-0097)

Regenerate with `cargo run -p prudent-mesh --all-features --example gen-admission-carrier-vectors`.
The checked corpus has four positive and 23 negative CBOR files. `vc-presentation-*`,
`vc-result-*`, and `signed-bootstrap-*` select the corresponding CDDL schema.

Positive member, three-link path and Group bundles are generated from public,
synthetic seeds using production credential issuance, COSE and the test content-log
model. All private keys/openings used here are public fixture data. Never enroll
a real member with these seeds or publish real membership bundles as test data.
The decision fixtures contain only a version and a boolean. The previous result shape with diagnostic text is rejected.

`admission_carrier_vectors` checks production codec acceptance/rejection and byte
round trips. The Go `TestLockedAdmissionCarriers` checks the same corpus in CI.
`dev/check-admission-carrier-cddl.py` independently checks all 27
shapes using the locked Ruby CDDL validator. The schema does not authenticate
nested bundles or impose the aggregate serialized-body budget; production tests
check those separately. `federation_carriers` exercises real QUIC negotiation and
bootstrap producer/decoder/verifier with signed status buckets, content receipts,
revocation, missing evidence and altered content. Full Go credential authorization
and every-vector byte equality remain #74's gate.

This changes the pre-release carrier profile. Old unversioned presentations,
ignored RAC fields, and signed-bootstrap artifacts missing Group arrays are
rejection fixtures, not migration formats. A Group's Site/path data is visible
to its recipient, including every reader of a publicly distributed bootstrap.

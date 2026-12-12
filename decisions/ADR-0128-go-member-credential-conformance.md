# ADR-0128 — Verify member credential claims independently in Go

- Status: Accepted
- Date: 2026-12-11
- Applies to: #74 and #81
- Lessons: L1, L2, L4, L5, L6, L7, L9, L12, L15, L22 and L23

The Go reference implementation now encodes and decodes the member
credential map from [member-vc.cddl](../spec/cddl/credentials/member-vc.cddl).
It accepts exactly the declared map fields in their canonical encoded
order. It bounds the envelope, UTF-8 text, key sizes and scope array
before allocation, and requires normalized text. These checks follow
[RFC 8949 §4.2.1](https://www.rfc-editor.org/rfc/rfc8949.html#section-4.2.1)
and [the dCBOR profile](https://datatracker.ietf.org/doc/draft-mcnally-deterministic-cbor/).
The consumer supplies the expected issuer and its two public keys.
Verification binds both signatures to the member purpose, recomputes
the subject's four-key thumbprint and checks the signed half-open validity
interval.

The Go tests derive all three synthetic issuers and ten synthetic
subjects independently. They check the subject key bytes, verify both
signatures and reproduce each Rust member envelope byte for byte using
Go signing and encoding. Four locked negatives cover a removed
signature, an expired signed interval, a wrong thumbprint and a missing
bucket number. Additional tests exercise the expected issuer, signing
purpose, both issuer keys, freshness boundaries and strict CBOR limits.
Dependencies are pinned to the versions already used by the Rekor oracle.
The Go CI job uses the pinned toolchain and runs the suite with the
race detector.

The output is an authenticated claim. Admission still requires status,
subject possession, transparency and federation where applicable. The
full credential authorization peer, remaining credential kinds, other
protocols and complete vector parity remain part of #74.

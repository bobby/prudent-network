# ADR-0129 — Verify federation claims independently in Go

- Status: Accepted
- Date: 2026-12-11
- Applies to: #67, #74 and #81
- Lessons: L1, L2, L4, L5, L6, L7, L8, L12, L22 and L23

The Go reference implementation encodes and decodes
[Cross-Site Trust Credentials](../spec/cddl/credentials/x-site-tc.cddl)
and [Federation Group Credentials](../spec/cddl/credentials/federation-group.cddl).
It uses the bounded deterministic reader from ADR-0128 and shares the
key-set, status-reference and scope codecs with member credentials.
Trust links require distinct issuer and subject DIDs. Groups require
one to 64 unique member DIDs and a positive signed validity interval.
Both formats require a complete signed status reference.

The verifier takes the expected issuer and both public keys from the
caller. It verifies both COSE signatures with the operation's purpose
and applies the half-open signed interval used by the final Rust
admission authority deadline. For links whose issuer received delegated
authority, the separate scope check requires every recognized capability
to appear in that authenticated parent scope.

Go derives the synthetic trust-link subject keys and issuer keys,
verifies all 15 positive credentials, and reproduces each signed Rust
envelope byte for byte. The six locked negatives cover a removed
signature, a signed capability overreach, group expiry, missing bucket
numbers and a missing status reference. The overreach test verifies the
link's signatures before checking its scope. Additional tests cover
self-issuance, group size, duplicate Sites and expiry boundaries.

These operations verify individual claims and the capability subset.
Admission still requires per-link continuity to a trusted anchor,
current status, transparency and the Federation Group transitivity
policy. Complete authorization and all-protocol parity remain in #74.

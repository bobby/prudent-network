# ADR-0090 — Strict standard COSE and typed purpose/context

**Status:** Accepted
**Date:** 2026-12-10
**Related:** #69, #74, #79, #81, ADR-0087; L1, L2, L4, L5, L7, L15, L25

## Decision

Implement the maintainer-approved ADR-0087 choice as the single pre-release
profile in PROTOCOLS §3.1 and `spec/cddl/core/cose.cddl`. Use fully specified
Ed25519 `-19` (RFC 9864), assigned ML-DSA `-48`/`-49` (RFC 9964), and the
RFC 9052 signing structure for every signature. The two hybrid signature inputs
are different; signing one shared payload digest cannot implement this profile.

Use exactly the protected maps declared in CDDL: a fixed binary content type
at the body, an algorithm per signature, and empty unprotected maps. Drop the
old outer hybrid `alg` marker; the operation's mandatory ordered pair defines
its hybrid scheme. The fixed content type supports both CBOR artifacts and the
canonical-JSON DID companion; its generic nature is not the purpose binding.

Purpose comes from a closed codec enum chosen by the typed operation. External
AAD contains a versioned Prudent tag and two u64-length-prefixed fields: purpose
and verifier-expected binding (maximum 1024 bytes). Current callers
use empty external binding and must still check signed scope fields wherever
the artifact defines them. This authenticates purpose, not universal network
isolation: root announcements and some L2 controls omit an explicit network
field. Their cross-network replay/identity scoping remains a #62/#79 deployment
gate. Do not claim this wire repair completes that separate property. Test a nonempty binding and
wrong purpose/binding as well. No sender-controlled field supplies the expected
verification context. Non-COSE raw signing rules remain in force.

Decode resource-bounded canonical CBOR and enforce exact header bytes before
any permissive COSE interpretation. Reject all extensions, critical headers,
header movement/duplication, extra/missing/reordered signatures, detached
payloads, and noncanonical outer/embedded encodings. Exact header enforcement
makes reconstruction lossless; a decoder must never drop a parameter and then
verify reconstructed bytes different from those received.

Keep ordinary decoding at its 1 MiB default; expose an explicit typed-receiver
budget for larger artifacts, with a 4 MiB payload + 4096-byte framing hard cap.
This accommodates the existing bounded disaster-batch contract without widening
ordinary receive paths or silently shrinking the batch to fit the default.

Expose purpose-aware envelope signing/verification APIs that construct each
RFC signing input. Both hybrid legs are mandatory and independently verified.
Remove superseded COSE payload-digest helpers and verification paths. Replace
schemas, callers, generators, locked artifacts, and tests together. Do not add
legacy acceptance or compatibility code. Preserve the L15 key derivation and
pubkey/address binding. This supersedes the older COSE profile/signing clauses
of ADR-0005/ADR-0011/ADR-0033/ADR-0040, not their unrelated raw-signing rules.

## Verification gate

Independent standard-verifier positives and negatives must prove the RFC
structure, protected-header coverage, expected purpose/binding, both signature
legs, and canonical profile enforcement. Same-implementation roundtrips are
insufficient. The implementation does not complete #69 until every caller and
artifact has moved and these checks pass. The full Go credential peer (#74)
and independent security review remain separate milestone gates.

Sources: [RFC 9052 §4.4](https://www.rfc-editor.org/rfc/rfc9052.html#section-4.4),
[RFC 9864](https://www.rfc-editor.org/rfc/rfc9864.html),
[RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html).

# ADR-0087 — Standard COSE signing and application-purpose binding

**Status:** Accepted
**Date:** 2026-12-10
**Deciders:** Project maintainer (explicit approval, 2026-12-10)
**Related:** #69, #62, #74, #79, ADR-0033, ADR-0040; L1, L4, L5, L15, L25

## Context

The current envelopes use the COSE wire structure but insert signatures computed
over Prudent's purpose-specific digests. RFC 9052 §4.4 instead requires signatures
over the encoded `Sig_structure`, including protected headers, external AAD, and
the payload. The assessment confirmed an independent standard verifier rejects
the current signature convention.

The contributor L25 rule requires a literal `prudent-<purpose>-v<n>\0` prefix and
length-prefixed fields at the beginning of shared-key signing inputs. A standard
COSE signing input begins with the CBOR `Sig_structure`; prepending another byte
string produces a different, nonstandard signature computation. Implementing
both requirements with the existing shared keys needs an explicit policy choice.
This is not resolved by silently treating an internal type field as sufficient.

## Decision — Standard COSE plus authenticated application context

Use option A, explicitly approved by the maintainer. For standard COSE only,
authenticated purpose/context in the RFC-defined signing structure replaces
L25's literal leading-tag requirement. Non-COSE signing retains that requirement.
This is one pre-release profile: update schemas, callers, and vectors together;
reissue affected test/provisioning artifacts. Do not add legacy acceptance,
dual verification, or compatibility migration machinery.

Keep the current cryptographic key binding, and sign the RFC-defined structure:

```cddl
; Illustrative RFC structure, not a new wire contract.
Sig_structure = [
  context: "Signature" / "Signature1",
  body_protected: bstr,
  ? sign_protected: bstr,
  external_aad: bstr,
  payload: bstr
]
```

Compute external AAD from the expected artifact purpose, a versioned Prudent tag,
and length-prefixed context fields. The verifier supplies the expected purpose
from its typed operation, not from an unauthenticated caller-selected field.
Define and validate the allowed protected headers and required content type;
retain exactly two independently verified signatures for hybrid envelopes.

This changes L25 for standard COSE: purpose/context binding inside the standard
authenticated structure replaces the literal leading-tag requirement for those
operations. Raw non-COSE signing flows retain their existing tag/length discipline.

Advantages: standard signature computation and independent verification, fewer
delegation/state mechanisms, and compatibility with existing identity binding.
Costs: an explicit contributor-rule amendment, purpose-aware codec APIs, and an
atomic pre-release replacement of callers and locked vectors. Tests must reject
wrong purpose/context, altered protected headers, stripping, and noncanonical
encodings. A bare type discriminator remains insufficient.

## Alternative considered — Purpose-specific COSE signing keys

Keep the literal-prefix rule for shared root keys. Delegate independent hybrid
signing keys to each COSE purpose using a domain-separated, length-prefixed root
assertion. Each delegated key signs only standard COSE for its approved purpose;
the verifier enforces that delegation and its validity/revocation policy.

Advantages: standard COSE while isolating root keys from other signing formats.
Costs: additional keys, delegation wire contracts, discovery/cache/offline
semantics, revocation/rotation, and conformance obligations. This must integrate
with #62 rather than introduce an unreviewed parallel identity system. Delegating
to a classical-only live proof is not a solution to #65's active PQ gap.

This alternative is not selected for the current profile.

## Implementation gate

The existing implementation is not declared standard COSE by accepting this ADR.
Before implementation, update the normative profile/CDDL,
specify purpose-aware signing/verification APIs and regenerate affected artifacts,
and obtain independent standard-verifier positive and negative vectors. Preserve
all L15 bindings and the mandatory hybrid verification discipline.

Reference: [RFC 9052 §4.4](https://www.rfc-editor.org/rfc/rfc9052.html#section-4.4).

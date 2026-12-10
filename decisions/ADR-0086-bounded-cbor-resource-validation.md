# ADR-0086 — Bound CBOR parser resources before dependency decoding

**Status:** Accepted
**Date:** 2026-12-10
**Deciders:** Project implementation under Milestone 1
**Related:** #68, #69, ADR-0005, ADR-0008; L2, L7, L11, L12, L18, L22

## Context

The byte cap in `codec::cbor::decode_with_limit` does not bound recursion or the
number of allocated CBOR objects. The assessment observed a stack overflow below
the byte cap. COSE dependency parsing also interprets CBOR inside protected-header
byte strings, so guarding the outer array alone is insufficient.

## Decision

Before invoking a materializing dependency decoder, scan the complete input with
an allocation-free iterative validator and a fixed-size stack. Apply the caller's
byte limit, at most 32 nested containers/tags, 65,536 total items, and 16,384
entries per array or map. Map keys and values each count as an item; map entry
limits count pairs. Root containers/tags count as one nesting level. Definite
lengths and exactly one complete item are required. Length arithmetic is checked
before advancing or allocating.

COSE decoders first use the bounded dCBOR decoder on the outer object and validate
each embedded protected-header encoding before calling `coset`. Each protected
header is limited to 1,024 bytes and the same structural budgets. Empty protected
headers remain subject to the existing missing-algorithm rejection. Payload and
signature bytes remain opaque; a consumer interpreting an embedded CBOR payload
must use the bounded decoder again. JSON/encrypted payloads are not parsed as CBOR.

All production dCBOR entry points, including mesh revocation framing, use the
shared wrapper. Direct dependency calls remain permitted in test/vector generators
whose inputs are not received from peers. Resource failures have named errors and
propagate through existing error/counter paths.

## Consequences

Inputs within a byte cap can now fail a structural resource budget. Existing
canonical wire layouts are unchanged. This tightens the input profile and must be
implemented by the Go peer. Limits are above current schema field caps and
independent of platform stack size.

The scanner is not a second semantic decoder: dCBOR still validates canonical
numeric/string/map semantics, while COSE validates envelope shape. The prepass
adds linear work; COSE temporarily materializes a bounded outer value before its
existing dependency parse. Standard COSE signing-input and header-policy repairs
remain separately tracked in #69.

## Validation

Boundary tests cover nesting, item/container counts, maps/tags, length
overflow/truncation, opaque bytes, and embedded protected headers. Property tests
exercise arbitrary bounded input through the production decoder. All-feature,
parser-only, no-std/crypto, conformance, and deterministic lanes remain required.

The isolated parser-only check also exposed a pre-existing feature-unification
bug: unconditional AEM wire modules imported the crypto-gated credential module.
AEM is now gated consistently with its credential dependency; its code and wire
behavior with `crypto` enabled are unchanged. The isolated parser-only integration
test is retained to prevent workspace feature unification hiding this defect.

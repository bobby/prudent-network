# ADR-0097 — Carry federation evidence through mesh admission and bootstrap

**Status:** Accepted
**Date:** 2026-12-11
**Related:** #67, #72, #76, #61, #63, #65; ADR-0059, ADR-0064, ADR-0096; L1, L2, L3, L5, L7, L8, L11, L12, L15, L18, L22, L23

## Problem

At `5c475d9`, the admission engine requires a revocable authorizing Group for
multi-hop paths, but both the mesh VC exchange and signed-bootstrap verification
supply empty Group arrays. Valid multi-hop evidence therefore cannot reach the
production verifier through those carriers. The VC presentation's documented
CDDL file does not exist; its unversioned map carries an optional RAC that the
verifier never consumes. That field cannot substantiate the published claim of
RAC-based partition acceptance. The raw chain extractor also copies arrays
without the admission chain's count cap.

## Decision

Write actual CDDL before types. The pre-release VC presentation is an exact
versioned map: key 0 is version 1; keys 1/2/3 are the member bundle, ordered TC
path, and presented Group bundles. Require every field, including empty arrays
for direct trust. Remove the ignored RAC field and decoder helper; keep the
separate admission-layer RAC issuance/verification APIs. There is no fallback
for the old map or an unsupported RAC-based trust extension. Correct the mesh
specification to describe the implemented exchange and outstanding #63 policy.

ADR-0132 supersedes the diagnostic field and result bounds described below.

Keep the existing symmetric QUIC stream exchange and its framing. Give result
maps a mandatory version at key 0 too; exact fields are version, acceptance and
bounded optional diagnostic (`false` for none). Reject unknown/missing fields
and unsupported versions. This is the existing link admission exchange, not an
application session or new cryptographic primitive. Proof of hybrid possession
bound to the live TLS channel remains #65 work; transporting credentials is not
proof that the channel peer holds their complete hybrid private key.

Bound a VC presentation to 512 KiB, each credential bundle to 64 KiB, and each
path/Group array to the admission count cap of 32. Enforce count, field and
aggregate budgets before copying or emitting data; the receiver checks the
framed byte count before allocation. Keep results at 1 KiB with at most 512
UTF-8 bytes of diagnostic text. Empty text normalizes to `false` on encode and
is not a second accepted wire representation.

Bound diagnostic input before Unicode normalization and cap the NFC output too:
NFC can expand a 512-byte input past the field limit. Use the existing resolved
`unicode-normalization` 0.1.25 package directly for this bounded stream operation
(optional under `admission-trust`); no new package version is introduced. Update
the workspace pin, lockfile's dependency edge and dependency snapshot together.

Add mandatory `federation_groups` to signed-bootstrap artifacts and their
builder/codec/consumer pipeline. Keep the eight-link bootstrap path cap and add
a 32-Group cap; each admission bundle is at most 64 KiB. The signed inner list
may use its existing 64-KiB payload allowance plus 4 KiB COSE overhead. Bound
the complete artifact to 512 KiB. Validate version/count/byte budgets at public
encode/sign boundaries as well as decoding. Do not retain an old missing-field
shape. These transport bytes never replace Group/TC authentication: pass them
to `Verifier::verify`, which checks status, scope, keys and private receipts.

Keep per-connection presentation selection at the caller boundary. This slice
supports Group transport in the production library APIs and signed-bootstrap
helper. The stock daemon still provisions one within-Site member presentation;
multi-peer federation proof selection/provisioning needs a separate explicit
configuration design, not a silent first-path choice or unauthenticated network
fetch triggered by a peer's hints. Preserve that daemon limitation in the PR.

## Privacy and verification

Bundles disclose issuer/path/Group Site identifiers to their recipient. QUIC
protects the exchange in transit under the current TLS profile, but does not
establish anonymity or close #65. The symmetric exchange sends evidence before
mutual admission completes: a peer that is subsequently rejected may already
have received it. TLS self-identity alone is not community membership. A
confidential pre-admission disclosure policy remains #61 work; callers must not
interpret this transport as enforcement of that policy. A published bootstrap artifact discloses its
embedded credential and federation topology to every reader; adding signatures
does not make those fields confidential. Operators must use an appropriate
distribution audience and synthetic development credentials. Do not publish
real credentials automatically or add per-member communication logs. Redact
raw credential bodies from carrier Debug output; #61's full telemetry and
metadata/disclosure review remains a pilot gate.

Test the real QUIC negotiation and signed-bootstrap producer/decoder/verifier
with valid multi-hop evidence and denial for missing/revoked/invalid Groups.
Exercise count/byte boundaries, old shapes, unsupported versions, unknown fields
and incorrect byte-string types. Lock wire witnesses and independently validate
their CDDL; preserve all other vector bytes. Run tokio, explicit checked madsim
seeds, no-default features, consumer cells and existing independent oracles.
Status freshness/rollback (#80), publication refresh (#14), session withdrawal
(#67/#72), full Go credential semantics (#74) and independent review (#77) remain
separate gates. This carrier change does not declare federation or pilot ready.

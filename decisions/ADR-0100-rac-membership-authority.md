# ADR-0100 — Bind RAC issuance to authenticated membership authority

**Status:** Accepted; time/publication API superseded by ADR-0103 (other rules retained)
**Extended by ADR-0101:** authority ceilings also include every consumed status bucket expiry.
**Extended by ADR-0106:** full authentication and cached RAC verification also recheck retained local status; cached signature/time checks alone are superseded.

**Date:** 2026-12-11
**Related:** #63, #80, #67, #74; ADR-0018, ADR-0091, ADR-0096, ADR-0099

The Message 3 signing-input computation was superseded by
[ADR-0144](ADR-0144-rac-member-signing-input.md).

## Problem

The RAC issuer trusts a raw member-key registry, permits a missing status source,
checks configured status only at request time, and does not know the underlying
credential's validity. Independent registry and challenge stores cannot provide
an atomic member-replacement check. UUID-only RACs do not bind credential content.
The raw member proof omits its challenge ID and a timestamp length prefix.

## Decision

Remove the raw member-key registry and optional status-source API. Require
complete `MembershipEvidence` at both request and proof: a logged member VC,
TC path, Capability Deltas and Federation Groups. Reuse one production verifier
pipeline for membership authentication and capability authorization. A distinct
`AuthenticatedMembership` result is not a `VerifiedClaim` and cannot authorize an
application scope. Directly trusted issuers must carry no unused TC path. Authentication must work for a valid empty capability set;
there is no arbitrary scope probe, fabricated scope or capability bypass flag.

The issuer's verifier must have exactly the issuing Site as its configured root,
with the supplied signing key matching that root. Foreign home Sites require a
complete TC path anchored at this Site, including every status/receipt and the
multi-hop Group authorization. Both messages re-run the pipeline, including
configured source failures and revocation. No weak key-only registration path
remains. Evidence is untrusted input, bounded by count, individual bytes and
aggregate bytes before cloning or expensive verification.

Define `MemberCredentialDigest` as SHA-256 of
`b"prudent-member-credential-v1\0" || u32_be(len(inner_COSE)) || inner_COSE`.
The exact canonical hybrid member envelope is bound, including its signed
claims and signatures. The detached receipt/opening is excluded so independently
refreshed inclusion paths do not change the credential. Request, signed challenge
and final RAC carry this mandatory digest. Reuse of a UUID for different signed
content cannot reuse a proof or RAC.

The signed challenge also binds VC ID and the authenticated authority deadline.
The latter is the minimum expiry of the member VC, path TCs and presented
Groups/Deltas. Challenge expiry is the minimum of that deadline and five minutes.
RAC expiry is the minimum of one hour, the original challenge's authority ceiling
and the currently authenticated authority ceiling. Reject empty intervals and
overflow. Keep time/entropy injected. This is a credential-authority ceiling,
not a claim to solve signed status freshness or trusted-clock uncertainty (#80).

Simplify Message 3 to challenge ID and member signature: nonce/time/VC echoes
are redundant with immutable cached state. Its raw proof digest prefixes
`b"prudent-rac-proof-v1\0"` and a u32 big-endian length before EACH field, in order:
challenge ID, nonce, Site timestamp, challenge expiry, authority expiry, VC ID,
credential digest, Site DID and the pinned Site Ed25519 public key (32 bytes). All three times are eight-byte big-endian values.
The shared client builder verifies the Site COSE purpose/pin, expected Site,
credential digest/subject key and validity bounds before signing. The server
reconstructs the identical challenge from its snapshot and selects its own Site
key as context. In-flight consent cannot transfer between signing keys for the
same Site DID, including shared challenge stores. No signing exception.

Retain ADR-0099's bounded exact nonce/ID set, non-consuming lookup, full validation
and response preparation before conditional snapshot redemption. Cache the digest
and authority ceiling too. There is no mutable member registry to race or replace;
proof-time evidence must match the cached exact credential. Failed authorization
preserves the challenge. Remote status may change after any observation; stronger
freshness/epoch/withdrawal consistency remains #80/#72, not an invented atomic
transaction with a remote publisher.

RAC verification requires a previously authenticated membership from the same
verifier policy instance (clones share its context), matches digest/VC ID and
authority ceiling (clamping usable liveness expiry to the local path), checks a pinned trusted RAC issuer, half-open time bounds
and the <=24-hour single-algorithm lifetime cap. The result is liveness evidence,
never an application authorization. A cached authentication can be used while
offline; actual admission still needs the deployment's bounded stale-trust and
capability policy. Do not silently disable the normal verifier's status checks.

## Compatibility and remaining gates

Pre-release replacement: exact CDDL/maps, new digest and compact proof are
mandatory; purge old shapes, helper signatures, registry and optional-source APIs.
Replace their fixtures with production membership/log/status flows rather than
adding compatibility defaults. Re-sign affected RAC vectors and add independently
verified request/challenge/proof vectors and negative old-format cases.

This does not close #63/#80: signed status freshness, durable rollback protection,
trusted time, operation-specific partition policy, restart/heal and consumer
session withdrawal still need implementation and evidence. Full Go credential
semantics, independent security review and a physical pilot remain separate gates.

Lessons: L1–L5, L7–L12, L15, L18, L22, L23, L25, L26.

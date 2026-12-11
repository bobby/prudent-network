# ADR-0095 — Enforce each federation link's revocation in the production verifier

**Status:** Accepted
**Date:** 2026-12-11
**Related:** #67, #80, #72, #81; ADR-0016, ADR-0091; L7, L8, L11, L12, L15, L18, L22

## Problem

At `b8868c6`, the signature-only chain walker deliberately leaves status checks
to its engine caller. The engine now verifies each link's content-bound receipt,
but still checks only the member credential's revocation bit. A revoked A→B or
B→C trust credential therefore cannot reliably stop a fresh authorization.
Authenticating the member does not authenticate the continued recognition of
its issuer. The stock signed provider also accepts buckets from any configured
issuer, so the consuming verifier must match the returned issuer to the
credential rather than treating any valid bucket signature as sufficient.

## Decision

Keep the bounded, deterministic chain walker as a cryptographic building block,
not an admission decision. Its public documentation must direct authorizers to
`Verifier::verify`. In that production pipeline, check each authenticated link's
own status URL/index, require its issuer's bucket, decompress with existing
caps, and reject revocation or any fetch/lookup failure. Retain the independent
member status check and apply the same issuer binding there. No network I/O or
internal clock is added. Provider authentication and caller-injected time remain
existing contracts; this change does not upgrade those contracts into a
freshness or rollback proof.

Keep hop-indexed error variants for status fetching/issuer rejection, malformed
bucket/index, and revocation. Do not silently skip an unavailable intermediate
or tail link. Authentication of a chain's signatures still precedes its status
and transparency checks, and every successful fresh verification must complete
all of them. No credential schema, CDDL, signing construction or legacy wire
path changes are needed.

Production-API regression tests use the stock `SignedStatusProvider` with
separately signed member and per-link buckets. Establish a successful
verification before changing a link's signed bucket, then verify that the
unchanged, unexpired member credential is denied. Cover first/intermediate and
tail revocation, missing evidence, provider signature rejection, foreign issuer,
out-of-range bits and malformed compressed data. The test log uses the existing
production content-log model with a locally trusted checkpoint; independent
checkpoint authentication remains covered by ADR-0091/0093's tests.

## Limits and remaining work

This is one independently reviewable slice of #67, not its closure. The existing
two-hop acceptance without an authorizing Federation Group remains a known
blocker. Group credentials currently lack a status reference; their revocable
authorization and discovery alignment need the next normative design change.
Current status buckets also lack the full freshness/generation/persistence
contract required by #80. This PR does not claim signed-but-stale or rolled-back
status is safe. The existing poller tracks member bits rather than the complete
verified authorization dependencies; rechecking new requests does not evict
already-established consumer sessions. #67/#72 must supply that enforcement
and #71 must demonstrate the chosen Nebula behavior.

ADMISSION §5.2 now states the per-link procedure and corrects its erroneous
"union" wording to the existing L8 intersection/subset rule. Do not declare
federation or pilot readiness until the remaining gates have evidence.

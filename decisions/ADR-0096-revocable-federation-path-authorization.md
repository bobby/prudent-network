# ADR-0096 — Require revocable authorization for transitive federation paths

**Status:** Accepted
**Date:** 2026-12-11
**Related:** #67, #80, #72, #74, #81; ADR-0017, ADR-0032, ADR-0034, ADR-0095; L1, L4, L5, L7, L8, L11, L12, L15, L18, L22, L23

## Problem

At `2ebd4a3`, per-link revocation is enforced, but a signature-valid A→B→C
chain still authorizes a member without the Federation Group required by
ADMISSION §5.2. Existing groups are presented scope intersections, with no
status reference; an administrator cannot revoke their recognition through
the existing status mechanism. The advertised non-transitive default therefore
does not match the production decision.

## Decision

Amend the CDDL before changing Rust. Every Federation Group has a mandatory
signed `status_list_ref`. Require 1–64 unique members and cap member/scope strings
before copying them into typed fields. The issuer caller allocates a distinct
status slot and supplies the reference. There is no pre-release compatibility
path, default status, or grandfathered unrevocable credential. Regenerate the
affected locked group corpus and reject missing references.

The production verifier must authenticate every presented group against a
configured trusted administrator, require a valid time window, verify its own
issuer-bound status and content receipt, and reject any failed evidence with
explicit errors. Expired/untrusted/revoked presented groups cannot silently
disappear and leave a wider capability set. No I/O or internal clock is added.
Reuse bounded per-call status checks where references share a URL.

For a chain of two or more TCs, require at least one **single** validated group
issued by the chain's actual trusted-root anchor that explicitly includes all
path Sites, including the anchor and tail. Do not union partial groups or accept
another administrator's declaration for this anchor. Continue requiring all
TCs' signatures, continuity, validity, authority subsets, status and receipts.
The group adds a scope ceiling after deltas and the chain ceiling; it cannot
grant more than the underlying chain/credential authorization. Direct trust and
one-hop recognition retain their non-transitive meaning without a group.

Keep the existing intersection of applicable presented group scopes. This is
not a global mandatory group policy: a presenter can omit extra evidence, and
an independently authorized path remains independently authorized. Mandatory
operator restrictions must come from verifier-controlled policy, rather than
the assumption that an untrusted presenter supplies every restrictive group.

Discovery continues to return **candidate** paths only. Its documentation must
require the production verifier and describe the group requirement; successful
discovery or a structural/signature walk is not an admission decision.

## Verification and limits

Exercise the issuer/signing/logging/provider/verifier APIs. A valid explicitly
authorized path must pass; missing groups, omitted path members, wrong anchors,
partial-group unions, narrow scopes, expired/untrusted groups, rejected status,
and revoked groups must fail. Prove that changing a group's signed status stops
fresh verification of unchanged unexpired members, and retain per-link negatives.
Run parser/crypto/conformance, the feature matrix, tokio and all explicit madsim
seeds. Preserve independent existing COSE/transparency witnesses; full Go
credential semantics and every-vector equality remain #74's freeze requirement.

This does not implement persisted status generation/freshness/rollback (#80),
trusted pull/publication freshness (#14), or consumer-session withdrawal
(#67/#72/#71). Keep #67 open until those related criteria have evidence. Group
authorization does not establish human identity, conversation privacy, or pilot
readiness. It preserves the existing one-way declaration model; each Site's own
signed TCs still controls recognition, with no implicit reciprocal consent.

The stock mesh VC-presentation and signed-bootstrap carriers currently supply
no Federation Groups to the engine. Their multi-hop paths therefore fail closed
until those carriers transport the required evidence; direct trust and one-hop
paths remain supported. Record this integration limit in the PR and implement
the carrier follow-up as a separate stacked change. Programmatic callers can
already supply the required groups through `VerifierInput`.

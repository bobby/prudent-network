# ADR-0105 — Require revocation evidence for Capability Deltas

**Status:** Accepted
**Date:** 2026-12-11
**Related:** #63, #67, #80, #72, #81; ADR-0095, ADR-0096, ADR-0098–0103

## Problem

*Prudent Admission* §11 promises that a Capability Delta has normal validity and
revocation semantics. The current Delta schema and Rust type have no status
reference. The verifier checks signatures, validity and content receipts before
applying a Delta, but cannot reject an individually revoked Delta. A removed
scope or a still-valid addition can therefore be replayed as presented evidence
without consulting its own revocation status. This is a source-audited contract
gap, not a demonstrated third-party attack.

Cached RAC verification also lacks a local-known-revocation query. Implementing
that query requires retaining the status references of every authority used in
the original decision. First make Delta revocation representable and mandatory;
the separate cached-authority guard must include it alongside VC/TC/Group state.

## Decision

Amend CDDL first. Require `status_list_ref` in the signed Capability Delta claim,
using the existing bounded issuer/canonical URL/bucket/index contract. Update
the strict Rust decoder/encoder and regenerate the affected conformance corpus.
Missing or old-shaped claims fail decoding, including correctly signed old
claims; no optional field, compatibility alias or implicit reference is retained.
Do not change the meaning of the COSE purpose or invent another signature flow.

Before applying **each** presented Delta, use the production `StatusChecks`
boundary with that Delta's authenticated issuer and signed reference. Require
signature/reference binding, selected-bit validity, signed freshness and stock
monotonic observation history. A failure rejects the whole presented evidence;
never silently ignore a revoked removal or addition. Preserve Delta identity,
base-VC/issuer, signature, receipt and temporal checks, the final chain ceiling
and the final Group ceiling. Include consumed Delta status expiry in the
membership/RAC authority ceiling through the shared status accumulator.

Return discriminated `DeltaStatusFetch`, `DeltaStatusBucket` and `DeltaRevoked`
errors carrying the signed Delta ID. The existing input count/byte caps apply
before iteration. Use injected live decision time and the current sync/blocking
async boundary; the deterministic lane runs identical policy. No additional
runtime source, key holder, dependency, event log or reset path is introduced.

## Verification and limits

Exercise real issuer signatures, content receipts, signed status providers and
the production verifier/RAC request/proof APIs. Cover a valid addition and
removal; revoked, missing, foreign/mismatched, expired/future, malformed, rolled
back and out-of-range status; revocation between RAC messages; rejection without
challenge consumption; status expiry as the captured authority ceiling; sync and
async entry points; and normal successful retry after an unrelated source fault.
Validate actual signed claim payloads independently against CDDL, including old
shape and old nested reference negatives. Guard removals must cause actual test
assertion failures. Regenerate fixtures reproducibly, preserve unrelated bytes,
and run workspace/feature/checked-simulation, Go, lint/docs and security gates.

Presented Deltas are not an authoritative complete Delta feed. An attacker who
omits an entire restrictive Delta remains a source-completeness/policy problem
(#14/#63/#72); adding a status reference does not establish mandatory discovery.
Existing-session reevaluation, local-known-revocation overrides for cached RACs,
trusted time/uncertainty, outage policy, restore/key migration, independent
review and the physical pilot remain milestone gates. This decision alone does
not close #63/#67/#80 or complete the full two-implementation credential gate.

Lessons: L1–L12, L15, L18, L22–L28.

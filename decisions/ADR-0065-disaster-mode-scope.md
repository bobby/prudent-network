# ADR-0065 — Disaster Mode QUIC admission uses `mesh.peer` (no narrowing)

**Status:** Accepted
**Date:** 2026-05-25
**Author:** Bobby Calderwood

## Context

Phase 3D (ADR-0062) shipped `TrustMode::Disaster { verifier, cached_snapshot }`. The verifier is constructed from a pre-fetched status-list snapshot (≤ 30 days old per `ADMISSION.md §14`) and accepts VCs whose revocation check falls within the snapshot window. The required scope for `vc_negotiate` under disaster mode lives in `quic/transport.rs`:

```rust
static DISASTER_DEFAULT_SCOPE: LazyLock<Scope> = LazyLock::new(|| {
    Scope::admission("mesh.peer").expect(..)
});
```

The `_DEFAULT_` naming and a `TODO(3D.1)` comment in the same file implied a narrower, Disaster-specific scope was deferred. Phase 3D did not define what that narrower scope would be, and the broad `mesh.peer` fallback became the implemented behaviour by inaction.

This ADR closes the question.

## Decision

**Disaster Mode QUIC admission uses `mesh.peer`, the same scope as `AdmissionGated`.** Disaster-issued credentials (per `ADMISSION.md §8`) carry the same capability. The approved outage window, signed status validity, and authenticated checkpoint freshness bound ordinary member admission during the outage. See [ADR-0147](ADR-0147-isolate-disaster-verification.md).

## Alternatives considered

**(a) Dedicated `mesh.disaster-peer` scope on disaster-issued credentials.** Disaster issuance emits credentials with `mesh.disaster-peer`; QUIC under disaster mode requires this scope; normal QUIC rejects it.

Rejected. Doubles credential management: every member would need two credentials (regular `mesh.peer` + a disaster-time `mesh.disaster-peer`), and pre-disaster issuance would need to predict which members will be reachable during which future partition. That is exactly the foresight disaster mode is designed to *not* require.

**(b) Per-snapshot scope picked by the operator entering disaster mode.** The `CachedSnapshot` carries a `required_scope` field; the operator chooses a narrower scope at the start of an incident.

Rejected. Puts a security-relevant choice in the operator's hands at the worst possible time. Wrong scope → either too few members can communicate (operationally fatal during a partition) or too many (no different from `mesh.peer` and the wire-format change was wasted). The narrower-is-safer intuition does not survive contact with what disaster mode is for.

**(c) `mesh.peer` (this ADR).** Preserves communication during the partition, which is the entire reason disaster mode exists. Revocation-window risk is bounded by the 30-day snapshot age (`MAX_AGE_MS`), not by the admission scope — narrowing the scope does not tighten the staleness bound, it only disenfranchises members.

## Consequences

- **`quic/transport.rs`** — `DISASTER_DEFAULT_SCOPE` renamed `DISASTER_REQUIRED_SCOPE` (it is not a fallback, it is the required scope). The `TODO(3D.1)` comment is removed; doc-comments cite this ADR.
- **`ADMISSION.md §8.6`** — single new paragraph documenting that disaster-issued credentials carry `mesh.peer`, matching this decision at the spec layer.
- **`ROADMAP §4.3`** — the "Disaster-Mode scope refinement" OPEN row added in the Phase 3 cleanup sweep is removed; this ADR is its closer.
- **No wire-format change. No new capability scope. No new code path.**

## Lessons applied

- **L11**: the source comment previously implied a deferred decision. Replacing that with a "this is the chosen scope, citation: ADR-0065" comment makes the design intent visible to future readers (and removes a misleading TODO that would otherwise lure someone into implementing the wrong thing).
- **L23**: this ADR exists because the decision was implicit. ADRs document *what was decided*, even when the answer is "the status quo" — implicit decisions rot.

## What this ADR does not do

- Does not preclude a future Site-policy mechanism that *additionally* requires a more specific capability for disaster-time admission. That would be an operator-level policy layered on top of `mesh.peer`, not a protocol-level scope narrowing.
- Does not address how operators tighten disaster-mode acceptance via the snapshot itself (e.g., publishing a snapshot that excludes specific members). That is governance, not protocol.

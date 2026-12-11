# ADR-0017 — Phase 1A deferred items: Capability Delta + Federation Group + signed status provider (Phase 1B.0)

**Group admission semantics: Superseded by [ADR-0096](ADR-0096-revocable-federation-path-authorization.md).** Presented groups require explicit validity, status and transparency validation; multi-hop paths require an anchor-issued group covering every path Site. Historical silent-skip behavior is removed. Presented scope ceilings are not a global mandatory group policy.

**Status:** Accepted

**Partially superseded by ADR-0105:** presented Capability Deltas require their
own status/freshness/history checks before scope composition. Signature and
validity checks alone do not establish that a Delta remains unrevoked.
**Date:** 2026-05-18
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0011 (`prudent_core::credentials::{CapabilityDelta, FederationGroup}` wire types, Phase 1A.1), ADR-0012 (status list + `Ed25519Envelope`-wrapped buckets, Phase 1A.2), ADR-0016 (verifier state machine — this ADR closes the four "follow-up items" the verifier ADR enumerated); ADMISSION.md §5.2 (Federation Group + chain discovery), §11 (Capability scope registry + Delta semantics); lessons **L7** (size caps), **L8** (capability subset discipline), **L11** (discriminated error variants)

## Context

ADR-0016 (verifier state machine, Phase 1A.5) listed five follow-up items the verifier deliberately punted on:

1. `MAX_CHAIN_HOPS` cap in the chain walker (landed in the 1A.5 review-followup commit `4cc60da`)
2. Capability Delta consumption
3. RAC challenge-response verification
4. Federation Group transitive-trust expansion
5. Signed status provider wrapper (the `StatusBucketProvider` trait carries an "implementor MUST verify bucket signature" doc-contract; the in-tree `InMemoryStatusProvider` doesn't, so production deployments would need a wrapper)
6. Async refresh-on-miss

Phase 1B.0 closes items **2, 4, and 5**. Item 3 (RAC) is the next sub-batch (1B.1). Item 6 (async refresh) defers to Phase 1C operations work per the Phase 1B planning round.

## Decision

### 1. Capability Delta semantics

Implement `prudent_core::credentials::capability_delta::apply_deltas(base, deltas) -> ScopeSet` with the formula:

```
effective = (base ∪ added) \ removed
```

applied per Delta in `valid_from` ascending order, ties broken by input order (Rust's stable sort).

The order is **add-then-remove within a single Delta**, so a scope that appears in both `added_capabilities` and `removed_capabilities` of the same Delta resolves to "removed". This is the locked decision from the Phase 1B planning round; ADMISSION.md §11 is silent on the exact semantics.

**Two new ScopeSet primitives** land alongside: `ScopeSet::intersect` (already added in the 1A.5 review followup) and `ScopeSet::difference` (new here). Both bound by the L7 cap by construction (result ≤ smaller operand).

**Verifier integration discipline:**

The verifier engine performs four pre-checks before calling `apply_deltas`:

| Check | On failure | Discriminator |
|-------|-----------|---------------|
| `delta.vc_id_ref == base.vc_id` | error | `DeltaWrongVcId { delta_id }` |
| `delta.issuer == base.issuer` | error | `DeltaIssuerMismatch { delta_id }` |
| `now_ms ∈ [valid_from, valid_until]` | error | `DeltaTemporal { delta_id }` |
| Hybrid sig verifies against issuer pubkeys | error | `DeltaSignature { delta_id }` |

The `DeltaIssuerMismatch` check enforces the Phase 1B.0 discipline: **only the issuing Site may modify scope it granted.** A Delta from any other Site is rejected. This is the simplest defensible interpretation of §11 and avoids the "which Site can revoke a different Site's grant?" question entirely.

### 2. Federation Group transitive expansion

`prudent_admission::verifier::federation::expand_groups(claim_issuer, base_caps, groups, trusted_roots, now_ms) -> ScopeSet`.

Semantics per the locked Phase 1B planning decision: **one-way declaration.** A trusted Site (the group admin) publishes a `FederationGroup` credential listing member Sites + a unified capability scope. The verifier honours the unified scope for any credential whose issuer is listed in the group's `member_sites` — no counter-signed acknowledgement from each member required.

Application is **intersection** (NOT union):

```
effective = base_caps ∩ unified_capabilities
```

Multiple matching groups intersect successively. The intersection ensures the group can't widen any member's scope beyond what the credential itself declared — only restrict it.

**Verifier integration discipline** — three filters before applying:

| Check | On failure | Discriminator |
|-------|-----------|---------------|
| Group admin is a trusted root | silently skipped (verifier can't authenticate) | — |
| `now_ms ∈ [valid_from, valid_until]` | silently skipped | — |
| Hybrid sig verifies against admin's pubkeys | error | `FederationGroupSignature { group_id }` |

Untrusted-admin groups are SILENT skips because the verifier has no basis to authenticate them. A future strict-mode caller can detect this via the `FederationGroup` envelopes it presented vs. the verifier's outcome.

**Risk acknowledgment:** a hostile trusted-admin Site could declare unwilling Sites as members. Mitigated because (a) each member's *own* X-Site TCs still gate their actual issued credentials and (b) the group declaration only affects scope intersection, never widening. Phase 1D may add the counter-signed-ack variant if a deployment surfaces the need.

### 3. Signed status provider wrapper

`prudent_admission::verifier::status::SignedStatusProvider<R: RawStatusBucketProvider>` wraps a raw envelope provider with site-signature verification. The chain:

1. Caller fetches an `Ed25519Envelope` via `RawStatusBucketProvider::fetch_envelope`
2. `SignedStatusProvider` decodes the envelope's payload as a `StatusListBucket` (L7 caps fire)
3. Looks up the pinned root key for `bucket.issuer_did` in a `HashMap<DidUri, ed25519_dalek::VerifyingKey>`
4. Verifies the envelope signature against the pinned key
5. Returns the typed bucket to the verifier engine

Missing pinned key OR signature failure → `StatusError::SignatureRejected` discriminator (new variant per L11).

The existing `InMemoryStatusProvider` is preserved unchanged as a test-only injection point; its trait-level documentation already states "implementor MUST verify bucket signature" — `SignedStatusProvider` is the production-shaped enforcer.

An `InMemoryRawStatusProvider` lands alongside for tests that want to exercise the signed path with hand-built envelopes.

### 4. `VerifierInput` shape changes

```rust
pub struct VerifierInput {
    pub envelope: HybridEnvelope44,
    pub chain: Vec<ChainLink>,
    pub required_capability: Scope,
    pub now_ms: u64,
    // NEW in Phase 1B.0:
    pub active_deltas: Vec<HybridEnvelope44>,
    pub federation_groups: Vec<HybridEnvelope44>,
}

impl VerifierInput {
    /// Pre-1B.0-shaped constructor for the simple case.
    pub fn new(envelope: HybridEnvelope44, required_capability: Scope, now_ms: u64) -> Self;
}
```

The two new fields default to empty vecs. Existing call sites that construct `VerifierInput { ... }` must add `active_deltas: vec![], federation_groups: vec![]` (the e2e test suite was patched to do so).

## Consequences

### Positive

- **Phase 1A deferrals closed.** ADR-0016 follow-up list shrinks from 6 items to 1 (async refresh-on-miss, deferred to Phase 1C).
- **Locked semantics for under-specified spec sections.** ADMISSION.md §11 (Capability Delta) and §5.2 (Federation Group) were both ambiguous; this ADR makes the chosen interpretation normative and testable.
- **L11 discriminators for every silent-drop path.** 7 new error variants on `VerifierError` (`DeltaDecode`, `DeltaWrongVcId`, `DeltaIssuerMismatch`, `DeltaTemporal`, `DeltaSignature`, `FederationGroupDecode`, `FederationGroupSignature`) + 1 new on `StatusError` (`SignatureRejected`).
- **Production-shaped status provider exists.** `SignedStatusProvider` enforces the trait's documented contract at the type system level — no more reliance on implementor discipline alone.
- **Test count grows from 22 → 31 in `verifier_e2e` + 11 new unit tests in `verifier::status`, `verifier::federation`, and `credentials::capability_delta`.** All seven CI lanes green.

### Negative

- **Phase 1B.0 doesn't fetch Deltas / Groups.** The verifier consumes whatever the caller pre-fetched. Discovery (walking did:web service entries to find a Site's published Delta feed and group memberships) is deferred to Phase 1B's later sub-batches or to Phase 1C, depending on the first deployment's needs.
- **Untrusted-admin Federation Groups are silently skipped.** A future strict-mode caller may want this to error. Documented; not a security issue (silent skip is conservative).
- **Delta issuer must equal base VC issuer.** Cross-Site Delta revocation (Site A revokes a Delta on Site B's credential) is not supported; would require a separate authorization model. Phase 1D revisits if surfaced.
- **Federation Group admin must be a trusted root.** No chain-walk to authenticate the group admin. This matches the ADR-0016 chain semantics for direct-trust credentials. Phase 1D may extend.

### Residual risks

- **Cap on `active_deltas.len()` not enforced.** The verifier iterates every presented Delta. A pathological caller passing 10k Deltas wastes CPU. Mitigation: add a `MAX_ACTIVE_DELTAS` cap in a future sub-batch if real-world Delta counts exceed ~32.
- **Cap on `federation_groups.len()` not enforced.** Same shape as above.
- **`SignedStatusProvider` requires pinned keys keyed by DID.** A deployment that rotates a Site's status-list key needs to update its pinned map. Phase 1B's overall key-rotation story will revisit.

## Alternatives considered

### Delta semantics: union-only (no removal)

Considered — matches the literal text of ADMISSION.md §11 ("verifiers union active Deltas with the base"). Rejected because it loses the ability to express partial revocation via a Delta. The locked interpretation `(base ∪ added) \ removed` keeps the spec's intent (Deltas augment) while making the wire type's `removed_capabilities` field semantically meaningful.

### Federation Group: union semantics (group widens scope)

Rejected. A trusted admin Site widening every member's scope is a structural amplification: the group admin would become effectively a superset of all its members. Intersection preserves the principle that no Site can widen another Site's grants.

### Federation Group: require counter-signed ack from each member

Considered — closer to the X-Site TC pattern. Rejected for Phase 1B.0 because (a) ADMISSION.md §5.2 reads as one-way declaration, and (b) the mitigation (member's own X-Site TCs gate actual credentials) keeps the risk bounded. Phase 1D revisits if needed.

### Combine `StatusBucketProvider` with envelope returns

Considered: change the trait to `fn fetch(&self, url) -> Result<(StatusListBucket, Ed25519Envelope), ...>` so every implementor returns the envelope alongside the typed bucket. Rejected because (a) it breaks the existing `InMemoryStatusProvider` API for tests that don't need the envelope, and (b) the verifier engine currently doesn't need the envelope post-fetch. A separate `RawStatusBucketProvider` trait + wrapper composition is cleaner.

## Implementation notes

This sub-batch:

1. **`crates/prudent-core/src/capability.rs`** — adds `ScopeSet::difference` (intersect was added in the 1A.5 review followup).
2. **`crates/prudent-core/src/credentials/capability_delta.rs`** — adds `apply_deltas` helper + 5 unit tests covering empty/pure-add/pure-remove/add-then-remove-within-delta/ordering invariants.
3. **`crates/prudent-admission/src/verifier/federation.rs`** — new module: `expand_groups` helper + 6 unit tests.
4. **`crates/prudent-admission/src/verifier/status.rs`** — adds `RawStatusBucketProvider` trait + `SignedStatusProvider<R>` wrapper + `InMemoryRawStatusProvider` + `StatusError::SignatureRejected` + 5 unit tests.
5. **`crates/prudent-admission/src/verifier/engine.rs`** — `VerifierInput` adds `active_deltas` / `federation_groups` + `VerifierInput::new` convenience constructor; engine threads them through capability resolution (Step 8a + 8b).
6. **`crates/prudent-admission/src/verifier/error.rs`** — 7 new error variants.
7. **`crates/prudent-admission/src/verifier/mod.rs`** — re-exports.
8. **`crates/prudent-admission/tests/verifier_e2e.rs`** — 9 new e2e attack scenarios + the patch to existing tests adding the two new `VerifierInput` fields.

**Tests at this commit:**
- `prudent-core` lib: 101 → 110 (+9 apply_deltas tests).
- `prudent-admission` lib: 71 → 82 (+5 status::SignedStatusProvider + 6 federation = 11).
- `prudent-admission` e2e: 22 → 31 (+9 attack scenarios: Delta-add, Delta-remove, Delta-wrong-vc-id, Delta-issuer-mismatch, Delta-temporal, Delta-tampered-sig, FederationGroup-trusted-admin-restricts, FederationGroup-untrusted-admin-skipped, FederationGroup-tampered-sig).
- All seven CI lanes green: workspace, no-default-features, multi-seed madsim (5 seeds + determinism check), clippy `-D warnings`, fmt, rustdoc `-D warnings`, no_std core check.

## Follow-up items

- **Discovery for Deltas + Federation Groups.** The verifier currently consumes pre-fetched envelopes; a Phase 1B/1C extension may add `did:web`-driven discovery via the issuer's service entries.
- **Cross-Site Delta revocation.** Out of Phase 1B.0 scope. Revisit in Phase 1D if a deployment needs Site A to revoke a Delta on Site B's credential.
- **Strict-mode error on untrusted-admin Federation Groups.** Out of 1B.0 scope; add when a deployment wants to enforce "every presented group must be admin-trusted."
- **Operator-visible counter for silently-skipped Federation Groups.** L11 visibility for the "untrusted admin → skip" path. Add when first Phase 1C metric surface lands.
- **RAC verification (item 3 of ADR-0016 follow-ups).** Phase 1B.1.
- **Async refresh-on-miss (item 6).** Phase 1C operations.

## Post-merge review follow-ups (2026-05-19)

Applied in the immediate review-fix commit, addressing items
surfaced by the post-4700fde/14cf2a2/075f967 review:

- **Delta composition fix.** Reordered the engine's Step 8 so
  Capability Delta apply runs FIRST against the chain-/issuer-
  bounded set, THEN a chain-tail authority re-intersection
  (L8 ceiling for chained issuers), THEN Federation Group
  intersection LAST as the hard ceiling. A Delta can no longer
  re-add scope past a group restriction. New e2e regression test
  `federation_group_ceiling_overrides_delta_added_scope` asserts
  the new ordering.
- **L7 caps on presented Deltas / Groups.** `MAX_PRESENTED_DELTAS`
  and `MAX_PRESENTED_GROUPS` (both 32) enforced in the engine at
  `verify()` entry; `MAX_DELTAS_PER_APPLY` mirrors at the
  prudent-core `apply_deltas` boundary. New `TooManyPresented {
  kind, count }` discriminator + two regression tests.
- **`FederationGroupTemporal` dead variant removed** (matches the
  L15Mismatch removal pattern from `4cc60da` — no engine path
  emits it; strict-mode handling deferred). A NOTE in error.rs
  records the removal so future readers don't reintroduce it.
- **`ScopeSet::difference` direct unit tests** (three: keeps
  common-only, disjoint-is-self, preserves-self-order).

## References

- ADMISSION.md §5.2 — Federation Group + chain discovery
- ADMISSION.md §11 — Capability scope registry + Delta semantics
- ADR-0011 — credentials wire types
- ADR-0012 — status list (the `Ed25519Envelope` wrapper for bucket sigs)
- ADR-0016 — verifier state machine (lists the deferred items this ADR closes)
- Phase 1B planning decision log (in-conversation Q&A locking Delta semantics + Federation Group semantics + walt.id gate + Roughtime deferral)

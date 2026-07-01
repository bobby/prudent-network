# ADR-0081 — `did:web` RekorV2 `LogId` discovery is deferred; seeded snapshot is the source

Status: Accepted (2026-07-01)

Related: ADR-0080 (seeded admission provisioning — the seeded-floor / no-boot-network
decision this upholds), ADR-0016 (verifier state machine — consumes `LogId`),
ADMISSION.md §9 (DID document service entries), `transparency::cache::LogId`; lessons
**L1** (CDDL/spec before wire types — do not invent a contract the second
implementation must match), **L11**, **L22**.

## Context

M4.1 (ADR-0080) made the daemon's admission verifier functional by seeding it from an
on-disk `AdmissionSnapshot`, which carries a real `log_id: [u8; 32]`
(`crates/prudent-mesh/src/trust/admission_snapshot.rs`). So the daemon's functional
boot path **already has a real `LogId`, with no network dependency** — the all-zero
`LogId` remains only in the fail-closed stub (`build_stub_verifier`), which admits
nobody by construction.

M4.4 proposed to *also* resolve the `LogId` online from the issuer Site's `did:web`
`RekorV2` service entry — the "deferred follow-up" `trust_anchors.rs` and
`transparency/cache.rs` both reference. Scoping it surfaced two hard blockers that make
this a **spec-first** change, not a helper.

### Blocker 1 — the log public key is not in the DID document

The `RekorV2` service entry (ADMISSION.md §9) is **URL-only**:

```json
{ "id": "#transparency-log", "type": "RekorV2",
  "serviceEndpoint": "https://rekor.federation.example" }
```

`DidResolver` + `DidDocument::rekor_endpoint()` yield only that URL. `ServiceEntry` has
no field for a public key, and `publicKeyMultibase` appears only on
`VerificationMethod` (the **Site root** keys, not the transparency log's key). So a
`DidDocument → LogId` derivation is impossible without either:

- **(a)** extending the `RekorV2` service entry to carry the log's verification key
  (a **wire-format change**: CDDL-first per L1 + a normative ADMISSION.md §9 edit +
  the two-implementation byte-equality gate), or
- **(b)** fetching the log's key from the Rekor endpoint at resolve time — a
  **boot-time network dependency**, which is exactly what ADR-0080 rejected for the
  partition-tolerant floor.

### Blocker 2 — the `LogId` derivation is byte-underspecified

ADMISSION.md §6 defines `log_id = SHA-256(Rekor log's public key)`, but **which bytes**
are hashed is unspecified: raw SPKI DER? the C2SP `vkey` string
(`RekorClientBuilder::new` already takes `verifier_key: String`)? the 4-byte Sigstore
key-hash? There is no canonical Rekor v2 spec (`research/sigstore-rekor-v2/NOTES.md`;
CLAUDE.md stale-reference caveats). Since `LogId` feeds the Rust/Go byte-equality gate,
picking an encoding now would be **inventing a wire contract by guesswork** — precisely
what L1 forbids.

## Decision

**Defer online `did:web` RekorV2 `LogId` discovery.** The seeded `AdmissionSnapshot`'s
`log_id` is the source of truth for the functional path; provisioning tooling (which
already handles the snapshot) is responsible for populating it with the correct value,
obtained out-of-band from the Site operator — the same trust class as the rest of the
snapshot (ADR-0080). No boot-time network resolution is added.

**When online discovery does land, it MUST first:**

1. **Pin the derivation in an ADR** — the exact byte input to `SHA-256` (recommendation:
   the C2SP `vkey` public-key bytes, since `RekorClient` already holds a `verifier_key`
   vkey string, but this is a decision, not a default). Add positive/negative
   conformance vectors so the Go implementation matches byte-for-byte.
2. **Extend the `RekorV2` service entry** (ADMISSION.md §9 + CDDL) to advertise the log
   verification key, so the `LogId` is derivable from the signed DID document **without**
   a second network hop to the Rekor endpoint. This keeps discovery a single
   `did:web` fetch and preserves the option of an *offline* derivation from a cached DID
   document — consistent with ADR-0080's partition-tolerance thesis (the DID document,
   like the snapshot, can be pre-fetched and cached).
3. Only then add a `resolve_rekor_log_id(did_document) -> LogId` helper (pure, offline
   over a resolved/cached document) plus, optionally, a provisioning-time check that the
   seeded snapshot `log_id` matches the Site's published entry.

Path-based `did:web:host:a:b` resolution is also still unsupported
(`did_resolver::fetch::did_web_to_url`) — an independent prerequisite if Sites are
addressed by path.

## Consequences

- **M4's substantive value is complete without this** (M4.1 admits; M4.2 evicts on live
  revocation; M4.3 binds group membership). M4.4 is a hardening/provenance refinement,
  not a functional gap.
- The all-zero `LogId` in the fail-closed stub is retained and harmless (empty STH →
  admits nobody); the loud boot warn already flags a stubbed build.
- No normative spec or wire-format change is made speculatively; the next session
  inherits a scoped design instead of re-discovering the two blockers.

## Alternatives considered

- **Implement the schema extension + derivation now.** Rejected for this session: it
  mutates the normative ADMISSION.md wire contract + the two-implementation gate to
  serve a feature ADR-0080 already deferred, on an upstream-underspecified derivation.
  L1 + the "don't invent the wire format without CDDL/spec" discipline say pin the
  design first.
- **Boot-time fetch of the log key from the Rekor endpoint.** Rejected: reintroduces the
  boot-time network dependency ADR-0080 exists to avoid.

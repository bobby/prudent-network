# ADR-0035 — Status snapshot daily-signing automation (Phase 1D.4)

**Status:** Accepted
**Date:** 2026-05-20
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0012 (status-list wire types — including `StatusSnapshot`), ADR-0016 (verifier::engine — consumes snapshots via `StatusBucketProvider`), ADR-0020 (OfflineOffer `offer_signing_input` precedent), ADR-0033 (cross-credential L25 — the discipline this ADR applies day-one); `ADMISSION.md §8.1`; lessons **L11**, **L25**, **L26**

## Context

`ROADMAP §5.1` Phase 1D includes "Status snapshot daily-signing automation." Phase 1A.2 (ADR-0012) shipped the `StatusSnapshot` wire type but no production code signs them today — the snapshot is a planned operator artifact, not a verifier-side concern. Phase 1D.4 lands the issuer-side automation.

Per `ADMISSION.md §8.1`: every Site publishes a daily snapshot of every current status-list bucket. Verifiers use the snapshot to deterministically route `(bucket, index)` lookups; under Disaster Mode, edge devices accept a member only if the cached snapshot indicates the VC's bit is clear AND the snapshot is < 30 days old.

## Decision

### 1. L25 domain-separated signing input, day-one

The signing input below records the original decision. ADR-0090 moved
snapshots to standard COSE. The current [Admission §8.1](../ADMISSION.md#81-pre-distributed-status-snapshots)
profile uses an independently configured Site and catalogue in external AAD.

Snapshot signing uses a new
`prudent_core::status_list::status_snapshot_signing_input(&[u8]) -> [u8; 32]`
helper alongside a `STATUS_SNAPSHOT_DOMAIN_TAG = b"prudent-status-snapshot-v1\0"` const. Same shape as the four credential helpers from ADR-0033 (`MEMBER_VC_DOMAIN_TAG`, etc.) and the `OFFLINE_OFFER_DOMAIN_TAG` precedent from ADR-0020:

```rust
pub fn status_snapshot_signing_input(canonical_payload: &[u8]) -> [u8; 32] {
    // SHA-256(STATUS_SNAPSHOT_DOMAIN_TAG ‖ len_be(payload) ‖ payload)
}
```

Snapshots are NEW production signing call sites (no pre-existing bare-payload signing flow to migrate). The L25 discipline applies day-one rather than landing through a "next-sub-batch fix" cycle. This mirrors the ADR-0027 MeshCore day-one pattern, NOT the ADR-0031/0032 deferred pattern that ADR-0033 then had to close out.

### 2. `prudent_admission::operations` module, one-shot signer

`crates/prudent-admission/src/operations/snapshot_signer.rs`:

- `SnapshotSigner` struct holding `(issuer_did, status_catalogue, ed25519_signing_key, interval_ms, last_signed_at_ms: Mutex<Option<u64>>)`
- `SnapshotSigner::new(did, catalogue, sk)` defaults `interval_ms = DEFAULT_SNAPSHOT_INTERVAL_MS = 24h` per §8.1
- `SnapshotSigner::with_interval(did, catalogue, sk, ms)` for tests + Sites with tighter freshness requirements
- `maybe_sign(buckets, roughtime_proof, now_ms) -> Option<Ed25519Envelope>` — production entry point; gates on `now_ms - last_signed >= interval_ms`
- `force_sign(...)  -> Ed25519Envelope` — operator override that bypasses the interval gate (e.g., manual config change). Updates `last_signed_at_ms` baseline too
- `last_signed_at_ms() -> Option<u64>` — L11 observability

This is the new "operations" module; future sub-batches (1D.5 metrics + scrape) extend it.

### 3. Caller supplies `now_ms`, `buckets`, and `roughtime_proof`

L26: no internal `getrandom` / `Clock`. `now_ms` flows from the caller's clock abstraction (typically `prudent_admission::agents::common::clock::Clock`), keeping the signer deterministic under madsim.

The signer doesn't read the Site's bucket inventory — `buckets: Vec<BucketIndexEntry>` is the caller's responsibility. Two reasons:

- Each Site stores its bucket inventory differently (in-memory map, persistent KV, mutation feed replay); the signer shouldn't impose a storage shape.
- The bucket count is operationally bounded by `MAX_BUCKETS_PER_SNAPSHOT = 1024`; the caller can pre-validate before constructing the input.

Similarly, `roughtime_proof: Vec<u8>` is operator-supplied per §8.2 — the signer is opaque about the proof bytes (the Roughtime crate ecosystem isn't pinned at the workspace level, and verifiers MAY validate the proof externally for v1).

### 4. Sync `SigningKey`, not `SecretKeyBundle`

Snapshots are Ed25519-only (wrapped in `Ed25519Envelope`); the signer takes a `SigningKey` directly rather than the full hybrid `SecretKeyBundle`. Operators with hybrid Site root keys hand the `.ed25519` half through. Keeps the signer surface honest about which key it actually uses + avoids passing ML-DSA secrets into a signer that doesn't need them (L10-adjacent: less secret material in the call stack reduces accidental zeroize-on-drop races).

### 5. Mutex-guarded `last_signed_at_ms`

The signer is `Send + Sync` so it can be shared across tokio tasks via `Arc<SnapshotSigner>`. `last_signed_at_ms` is the only mutable state; `Mutex<Option<u64>>` is sufficient at this granularity (max 1 contention per 24h in production). An `AtomicU64` with a sentinel for "never" would be lighter but harder to read.

## Consequences

**Positive:**

- The verifier engine + Disaster Mode edge devices can now consume a signed `StatusSnapshot` artifact end-to-end. The wire-type + caps from Phase 1A.2 are exercised; the signing-input helper is locked in production code from the start.
- L25 is applied day-one for snapshots — no future "L25 cleanup" sub-batch needed for this artifact.
- Eight inline tests lock in the algorithmic + L25 behaviour: first-signing → envelope round-trip + verify, interval gate (before / at / after 24h), custom-interval respected, force_sign override, empty buckets legal, at MAX_BUCKETS_PER_SNAPSHOT boundary, AND a load-bearing negative test that confirms bare-payload signing would NOT verify against the domain-separated digest (catches accidental migrations back).
- The `operations` module is established as the home for Site-operator-side helpers; 1D.5 metrics + `/metrics` HTTP scrape lands as a sibling without restructuring.

**Negative:**

- **`StatusListBucket` retains a pre-existing L25 gap.** The Phase 1A.2 `SignedStatusProvider` (and the verifier::status path it consumes) verifies bucket envelopes via `Ed25519Envelope::verify(pk)` → `verify_ed25519(pk, &payload, &sig)` — bare-payload signing, no domain tag. The Site root Ed25519 key signs buckets too. This is a real L25 gap. Surface area: any existing code that signs buckets is also bare-payload (the wire-type module has tests that sign for round-trip, but no production "bucket signer" exists today).
- **Snapshots aren't yet wired into a periodic scheduler.** This sub-batch lands the signer + interval gate; the actual "daily" scheduling (driving `maybe_sign` from a tokio interval task at the Site daemon level) is a federation-testbed integration task, NOT shipped here.

**Residual risk** — bucket L25 gap (see Open Issues). Risk surface is bounded by HTTPS authenticity for the bucket fetch + the verifier's pinned-issuer-key enforcement in `SignedStatusProvider`, but a cross-protocol signature replay where a Site root key signs *some other* artifact whose canonical-CBOR bytes happen to decode as a bucket is the unmitigated class until the L25 amendment lands.

## Alternatives considered

- **Land bucket L25 fix in this ADR.** Considered carefully against the ADR-0033 meta-rule ("don't defer the discipline"). Decision: bucket signing has no current production call site to migrate (the `SignedStatusProvider::fetch` path is verify-side; signing happens in `mutation.rs` tests only). The L25 amendment for buckets is more like adding day-one discipline to a future call site than fixing existing-and-deployed code. Track as Open Issue #1; if the user pulls it forward, the fix is small (one helper + verifier-side migration of `SignedStatusProvider::fetch` to use the helper).
- **Drive `maybe_sign` from an internal interval task.** Considered. Rejected because (a) the signer would need a `Clock` + spawn a tokio task, violating the "pure helper" shape of every other issuer in this crate, (b) makes madsim-testing the interval logic awkward, (c) the testbed daemon (`prudent-site-daemon`) already drives every other periodic task on its own tokio interval — adding a snapshot job there is the consistent shape.
- **Snapshot bytes signed without the digest hash (sign the prefixed bytes directly).** Rejected for the same reason as ADR-0033 §"Alternatives considered" — Ed25519 + ML-DSA both hash inputs internally; the 32-byte SHA-256 digest is the consistent shape across `offer_signing_input` and the four ADR-0033 credential helpers.
- **Hold `last_signed_at_ms` as `Option<u64>` without a `Mutex`** (e.g., via `Cell`). Rejected: `Cell` isn't `Sync`, which would prevent `Arc<SnapshotSigner>` across tokio tasks. The `Mutex` cost is negligible at 24h cadence.

## Implementation notes

- `prudent_core::status_list::snapshot` adds `STATUS_SNAPSHOT_DOMAIN_TAG` const + `status_snapshot_signing_input(&[u8]) -> [u8; 32]` (12 LoC including doc). Re-exported at `prudent_core::status_list::{STATUS_SNAPSHOT_DOMAIN_TAG, status_snapshot_signing_input}`.
- `crates/prudent-admission/src/operations/{mod,snapshot_signer}.rs` (~310 LoC including 8 inline tests).
- Re-exports at `prudent_admission::operations::{SnapshotSigner, DEFAULT_SNAPSHOT_INTERVAL_MS}`.
- No new workspace dependencies.
- All three CI lanes green: workspace, `--no-default-features` (L22), madsim multi-seed (ADR-0009).

## Open issues

1. **`StatusListBucket` L25 amendment.** Add `STATUS_LIST_BUCKET_DOMAIN_TAG` + `status_list_bucket_signing_input(&[u8]) -> [u8; 32]` to `prudent_core::status_list::bucket`. Migrate `SignedStatusProvider::fetch` and any future bucket-signer to use the helper. Likely a Phase 1D.5 review-followup or a dedicated mini-ADR. Same risk class as the snapshot L25 fix this ADR lands day-one.
2. **`Rac` + `DisasterBatch` L25 amendments** — still queued from ADR-0033 §"Open issues". Not in this batch's scope.
3. **Periodic-scheduler integration.** Wire `maybe_sign` into the `prudent-site-daemon` example binary's tokio interval task next to the existing agent pollers. Likely sub-batch follow-up alongside 1D.5 metrics or as part of 1D.6 close-out.
4. **Snapshot conformance vectors.** ADR-0030's 1D.0 corpus doesn't include `status-snapshot-*.cbor` fixtures. Easy generator addition once a "production signer" exists (which it now does).

## References

- ADR-0012 — `StatusSnapshot` wire type (what this signer produces)
- ADR-0020 — OfflineOffer `offer_signing_input` precedent
- ADR-0027 — MeshCore day-one L25 (the pattern this ADR mirrors)
- ADR-0033 — cross-credential L25 (the discipline applied here)
- `ADMISSION.md §8.1` — daily snapshot publish requirement

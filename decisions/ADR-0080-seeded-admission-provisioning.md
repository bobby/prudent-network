# ADR-0080 — Seeded admission provisioning for the daemon's functional verifier

Status: Accepted (2026-07-01)

The snapshot checkpoint provisions were superseded by [ADR-0121](ADR-0121-daemon-pinned-checkpoint-history.md) and removed by [ADR-0122](ADR-0122-status-only-admission-snapshot.md).

## Context

The in-workspace admission loop is complete and proven end-to-end
(`crates/prudent-mesh/tests/runtime_admission_e2e.rs`): two daemons under
`TrustMode::AdmissionGated` admit each other on valid `mesh.peer`-scoped
Member VCs, reject a wrong-scope VC at the gate, and evict a mid-session
revoked peer (`peer_revocation_evicted`). Every admission primitive
(`Verifier`'s 8-step pipeline, the chain walker, `SignedStatusProvider` /
`InMemoryStatusProvider`, `MemorySTHCache`, the OID4VCI issuer, the DID
resolver) already exists and compiles under the `admission-trust` feature.

**But those e2e tests inject a pre-seeded `Verifier`** into
`PeerEndpoint::bind`. The daemon's *own* provisioning path —
`trust_anchors::build_trust_mode` → `build_admission_verifier` — still
builds the **fail-closed stub**: an empty `InMemoryStatusProvider`, an
empty `MemorySTHCache`, and an all-zero `LogId` (with a boot `warn!`). That
verifier fails every credential at the status-list / Rekor step. **On real
hardware the daemon admits nobody.** Closing that gap — making the daemon's
own `build_trust_mode` produce a *functional* verifier — is milestone M4.1.

The functional verifier needs three inputs the stub lacks: status-list
bucket(s), a Rekor Signed Tree Head (STH), and a real `LogId`. The open
question this ADR settles is **how the daemon obtains them at boot.**

## Decision

**Seeded files as the disaster-tolerant floor; the `RevocationPoller`
(M4.2) as the online freshness layer. HTTP-fetch-at-boot is explicitly
NOT adopted.**

A new node-local operator artifact, `AdmissionSnapshot`
(`crates/prudent-mesh/src/trust/admission_snapshot.rs`;
`spec/cddl/admission/admission-snapshot.cddl`), carries the three inputs:

```
AdmissionSnapshot = {
    "v": 1, "type": "admission_snapshot",
    "captured_at": uint, "log_id": bytes .size 32,
    "buckets": [ { "url": tstr, "envelope": bytes /* COSE_Sign1 Ed25519Envelope */ } ],
    ? "sth": { "tree_size": uint, "root_hash": bytes .size 32, "observed_at": uint },
}
```

The operator installs it out-of-band at `cfg.admission_snapshot_path`.
`build_admission_verifier`:

1. loads + L7-caps the snapshot (fatal-on-boot per ADR-0068 §4);
2. seeds a `SignedStatusProvider<InMemoryRawStatusProvider>` from the bucket
   envelopes, pinned to the Site root's Ed25519 key, and **eagerly `fetch`es
   every bucket at load** — so a tampered / foreign-signed bucket is fatal
   at boot, not deferred to first admission;
3. seeds a `MemorySTHCache` from `sth`, keyed by `log_id`, **NOMINAL** (no
   `set_disaster_mode` flip — the 24h staleness window applies);
4. returns `Verifier::new(trusted_roots, signed_status, sth_cache, LogId(log_id))`.

When `cfg.admission_snapshot_path` is absent, `build_admission_verifier`
retains the fail-closed stub + boot warn (backward-compatible with existing
TOFU-adjacent boots). A production deployment MUST set the path.

### Layering (why this is not either/or)

- **Seeded file = the floor.** Cold-start / partition state. A node behind
  a downed backhaul still boots and admits peers whose VCs+proofs the
  snapshot covers — Prudent's partition-tolerance thesis.
- **`RevocationPoller` (M4.2) = the freshness layer.** When a status source
  is reachable it refreshes the provider + STH and fires the revocation
  signal. "HTTP fetch" is not discarded — it moves from a *boot-time hard
  dependency* to the poller's *optional refresh transport* (M4.2+), its
  correct architectural placement.

## Trust model

- **Status buckets ARE cryptographically verified** at load against the
  trusted Site root, via the *same* L25 domain-separated
  `status_list_bucket_signing_input` path the verifier uses at admit time
  — reused verbatim through `SignedStatusProvider`, **never re-derived**
  (avoiding the domain-separation-drift bug class flagged in
  `feedback_domain_separation.md`). Defense-in-depth over local-disk trust.
- **`log_id` + `sth` are trusted as local seed artifacts** — the same trust
  class as `site-root.cbor` (filesystem permissions + the out-of-band
  install channel). This is *consistent with*, not an exception to, the
  existing seeded-anchor trust model: the site root pubkey itself is trusted
  purely because it is the seeded anchor. Real Rekor checkpoint-**signature**
  verification against a `did:web`-discovered `RekorV2` log — which requires
  a real log that does not yet exist on the bench — is deferred to M4.4. The
  seeded snapshot carries a real `LogId` for the bench in the meantime,
  resolving the stub's all-zero `LogId`.

The `AdmissionSnapshot` is **node-local operator config**, never exchanged
between peers, so it is out of scope for the two-implementation
byte-equality gate (same class as `site-root.cbor` and the bootstrap list):
it gets a CDDL contract (L1) + round-trip / negative unit tests, but no
cross-implementation `spec/vectors/`.

## Alternatives considered

- **HTTP fetch at boot** (`did:web` → `RekorV2` / `StatusList2025` →
  HTTPS). Rejected as the floor: network-at-boot becomes a hard dependency,
  contradicting partition-tolerance and the bench reality; requires the
  production HTTP `RawStatusBucketProvider` + Rekor STH client that
  ADR-0059-era planning already defers; `did:web` path resolution is not yet
  supported (host-only). Retained as the M4.2+ poller refresh transport.
- **Reuse `disaster::CachedSnapshot` verbatim.** Its `build_verifier` flips
  `set_disaster_mode(true)` (30-day window) and seeds an *unverified*
  `InMemoryStatusProvider` (the snapshot was captured from an
  already-verified live provider at disaster-entry). The seeded-file case
  wants the NOMINAL window + load-time signature verification (the file may
  be operator-hand-authored), so a distinct type is correct. The shapes
  stay deliberately parallel.

## Consequences

- The daemon's own `build_trust_mode(Some(path))` now yields a verifier
  that admits a legitimately-issued member — proven by
  `daemon::trust_anchors::tests::build_trust_mode_with_seeded_snapshot_admits_member`.
- A corrupt / tampered / foreign-signed snapshot is fatal at boot
  (path-attributed `DaemonError::AdmissionSnapshotLoad`).
- A seeded STH older than the 24h nominal window fails-closed by design
  until the M4.2 poller refreshes it. Documented; not a silent gap.
- New follow-ups: M4.2 (`RevocationPoller`), M4.4 (`did:web` `RekorV2`
  `LogId` discovery), and operator tooling to *generate* the snapshot
  (mint a status bucket + capture an STH from the issuer / Rekor log).

## Discipline cited

L1 (CDDL first), L3 (explicit `ByteString`), L7 (decode-time caps: file /
bucket-count / URL / envelope), L11 (discriminated errors), L15 (the
verifier this provisions enforces the cross-protocol binding), plus the
domain-separation reuse rule (`feedback_domain_separation.md`).

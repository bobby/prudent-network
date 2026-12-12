# ADR-0022 — Disaster Mode issuance + verifier acceptance + walt.id interop gate (Phase 1B.5 / Phase 1B close-out)

**Status:** Accepted
**Date:** 2026-05-19
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0021 (`prudent_core::disaster` wire types + `verify_officer_quorum` + `verify_log_chain` primitives — Phase 1B.4), ADR-0019 (OID4VCI issuer — Phase 1B.2; walt.id is the interop gate for that flow), ADR-0015 (Rekor v2 client — `STHCache::set_disaster_mode` toggle this batch flips automatically), ADR-0016 (verifier state machine the disaster path extends); ADMISSION.md §8.4, §8.5; lessons **L11** (discriminated errors), **L18** (madsim determinism on randomness)

The verifier-wide checkpoint side effect was superseded by
[ADR-0147](ADR-0147-isolate-disaster-verification.md).

## Context

Phase 1B.4 (ADR-0021) shipped the pure-core disaster wire types and the two verification primitives (`verify_officer_quorum`, `verify_log_chain`). Phase 1B.5 — the Phase 1B close-out — adds the admission-layer runtime around them:

1. `DisasterIssuer` orchestrator that opens a round, records officer-co-signed issuances, and closes the round, signing every log entry under the Site root Ed25519 key.
2. `DisasterLog` trait + `InMemoryDisasterLog` for append-only `(entry, envelope)` storage.
3. `build_batch` helper that assembles a closed log into a hybrid-signed `DisasterBatch` ready for retroactive Rekor submission.
4. `BatchSubmitter` trait + `InMemoryBatchSubmitter` for pluggable submission (the Rekor-backed implementation is deferred to Phase 1C / 2 follow-up — `RekorClient` currently exposes verification but not submission, per ADR-0015's deferred entry-submission surface).
5. `Verifier::verify_disaster_issued` extension method that validates a presented `DisasterAuthorization` against the issuer's trusted roots + the supplied officer set + the temporal window, AND flips `STHCache::set_disaster_mode(true)` on acceptance.
6. New `VerifierError` variants for the disaster path (`DisasterQuorumFailed`, `DisasterLogChainBroken`, `DisasterSubjectMismatch`, `DisasterAuthOutOfWindow`).
7. walt.id interop scaffold at `dev/walt-id-interop/` (Phase 1B exit gate per ROADMAP §5.1).
8. `ROADMAP.md §5.1` Phase 1B row marked LANDED.

## Decision

### 1. Issuer state machine is a strict open → record → close lifecycle

`DisasterIssuer` is deliberately stateless beyond what its backing `DisasterLog` carries — round bookkeeping lives in the log, not in issuer fields. Lifecycle invariants enforced via the log's `is_round_open()` + `current_round_id()` accessors:

- `open_round` rejects when the log already has an open round (`RoundAlreadyOpen`).
- `record_issuance` rejects when the log doesn't have an open round (`RoundNotOpen`).
- `close_round` rejects when the log doesn't have an open round (`RoundNotOpen`).
- `build_batch` rejects when the log's last entry isn't a `RoundClose` (`RoundNotClosed`).

The "round_id" parameter on `open_round` is caller-supplied (typically a UUIDv7 or a sequence number); the issuer doesn't derive or persist it — the log's `current_round_id()` returns it for subsequent issuance/close calls.

Phase 1B.5 supports one open round per issuer instance. Multi-round bookkeeping (overlapping rounds across distinct issuers, partial rounds resumed after process restart) is Phase 1C.

### 2. Officer quorum is validated at issuance time AND verification time

`record_issuance` calls `verify_officer_quorum` against the issuer's configured officer set before appending the issuance log entry. This is belt-and-braces:

- The canonical place for quorum validation is the verifier side (no relying party should trust an issuer's claim that the quorum was met).
- But rejecting at issuance time prevents shipping a log entry whose officer signatures don't satisfy `quorum_N` — operators discover the failure immediately rather than having relying parties discover it weeks later.

Cost: a duplicated O(N) signature verification per issuance. Acceptable — disaster mode issuance is not a hot path.

### 3. `BatchSubmitter` is a trait, not a `RekorClient` method

`RekorClient` (ADR-0015) currently exposes inclusion-proof verification but not entry submission. Rather than expanding `RekorClient` in this batch — which would force decisions about retry semantics, async cancellation, multi-log writes, etc. — Phase 1B.5 defines a narrow `BatchSubmitter` trait and ships an in-memory test impl. A future Phase 1C / 2 ADR will tackle the Rekor-backed implementation; until then, production deployments either:

- Submit batches out-of-band via the maintainer-managed Rekor CLI, OR
- Implement `BatchSubmitter` themselves with whatever HTTP client they prefer.

### 4. `Verifier::verify_disaster_issued` flips `disaster_mode` one-way

When the verifier accepts its first disaster-issued credential, it calls `self.sth_cache().set_disaster_mode(true)`. The toggle is one-way at this layer: there's no `verify_normal_issued` path that flips it back. Rationale:

- During a partition, the verifier may see a mix of disaster-issued and normal credentials (the latter validate against cached STHs that are now in the 24h..30d staleness range). Flipping disaster_mode on for ANY observed disaster credential keeps both kinds of credentials accepting through the partition.
- Flipping back to normal mode requires confidence that the partition has ended AND a fresh Rekor STH has been observed. That's an operator concern Phase 1C will surface — the verifier itself doesn't have enough context to do it safely.

### 5. New `VerifierError` variants instead of a separate `DisasterVerifierError`

Disaster verification surfaces four new discriminators on the existing `VerifierError`:

- `DisasterQuorumFailed(DisasterError)` — wraps the underlying `DisasterError` (e.g., `OfficerSignatureFailed`) at the verifier-engine layer so operator logs distinguish "regular sig failed" from "officer quorum failed."
- `DisasterLogChainBroken(DisasterError)` — for callers that ALSO present log-chain envelopes alongside the auth (Phase 1B.5 doesn't require it; the field is there for Phase 1C's full-log verification path).
- `DisasterSubjectMismatch` — the supplied officer set's `site_did` doesn't match the auth's `site_did`. Defends against a relying party that fetched the wrong site's officer set.
- `DisasterAuthOutOfWindow { now, valid_from, valid_until }` — separate from `Expired` / `NotYetValid` so operators can distinguish "regular VC expired" from "disaster auth expired."

Keeping these on the single `VerifierError` lets callers handle the disaster path with the same error-matching ergonomics as the regular path. The alternative (a separate `DisasterVerifierError`) would duplicate the `IssuerPubkeysUnauthenticated` / wrong-DID / expired discrimination.

### 6. walt.id interop is a manual maintainer-run gate, not CI-callable

`dev/walt-id-interop/` ships a README + docker-compose + per-release checklist. The Phase 1B.5 gate is "a maintainer runs the interop sequence locally and the issuance round-trip succeeds at least once," NOT "CI runs it on every push." Two reasons:

- walt.id Wallet releases weekly with breaking API tweaks; pinning an image hash inside CI invites churn-driven failures unrelated to Prudent changes.
- The credential-format mismatch is real (walt.id expects W3C VC 2.0 / SD-JWT VC; Prudent ships dCBOR-encoded `HybridEnvelope44` CWT credentials). The Phase 1B gate accepts "walt.id drives our OID4VCI protocol correctly" as sufficient evidence of OID4VCI compliance; format-adapter work mapping our CWT credentials into SD-JWT-VC envelopes for walt.id consumption is explicitly tracked as a Phase 1C follow-up.

Per-release attestation lives at `dev/walt-id-interop/last-pass.{txt,log,png}` — when a maintainer runs the gate they commit those three artifacts as proof.

## Consequences

**Positive:**

- The Phase 1B close-out lands a complete, deployable admission-layer issuance + verification surface across OID4VCI / offline / disaster paths.
- The disaster verifier reuses the existing `Verifier` struct + accessor methods (`trusted_roots()`, `sth_cache()`) — no new state, no parallel verifier struct.
- `BatchSubmitter` trait gives callers immediate test ergonomics + a clear surface for the future Rekor-backed implementation.

**Negative / residual:**

- No Rekor-backed `BatchSubmitter` implementation in 1B; production deployments submit out-of-band until Phase 1C / 2 ships it.
- walt.id interop is one-way: walt.id drives the issuer's protocol, but the wallet doesn't (yet) consume Prudent's credential format. Format adapter is Phase 1C.
- The `disaster_mode` STH cache toggle is one-way at the verifier layer. Recovery requires a separate operator action — Phase 1C.
- The `DisasterIssuer` doesn't auto-collect officer signatures; the caller assembles the `Vec<OfficerSig>` and passes them in. Officer signature collection over an out-of-band channel (e.g., HMAC-authenticated WebSocket to each officer's signing device) is Phase 1C operational tooling.

## Alternatives considered

### A. Auto-recognise disaster-issued credentials inside the standard `Verifier::verify` 8-step pipeline

**Rejected** for 1B.5. The standard pipeline expects a `MemberVC` envelope with a Rekor inclusion proof; disaster-issued credentials don't have one until the batch ships. Auto-recognition requires either a sentinel `transparency_proof` shape (more wire-format surface) or a side-channel disaster-log lookup (more verifier dependencies). Phase 1C — when the auto-recognition path matures alongside Rekor-backed batch submission — is the right place. For now, the relying party explicitly calls `verify_disaster_issued` when they know they're handling a disaster credential.

### B. Persistent `DisasterLog` via RocksDB / SQLite shipped in 1B.5

**Rejected** as scope creep. The `InMemoryDisasterLog` exercises the trait's full surface; a durable implementation can land in Phase 1C alongside the operational tooling that will use it. The trait deliberately doesn't expose `async fn`s so the future durable impl can be sync (mmap-based journal) without forcing the runtime to be async.

### C. Two-way `disaster_mode` toggle: `verify_normal_issued` flips it back

**Rejected**. A fresh-Rekor-STH observation is the right signal for partition recovery, not "we just verified a regular credential" (which can succeed against a cached STH that's still under the 30-day window — i.e., not actually fresh). The recovery signal needs operator confirmation; Phase 1C will provide it via a dedicated `STHCache::clear_disaster_mode_if_fresh_sth_observed_in_window` style API.

### D. CI-callable walt.id interop test

**Rejected** for the reasons in Decision §6. The interop check stays manual + per-release.

## Implementation notes

- `crates/prudent-admission/src/disaster/mod.rs` — module surface.
- `crates/prudent-admission/src/disaster/issuer.rs` — `DisasterIssuer` orchestrator.
- `crates/prudent-admission/src/disaster/log.rs` — `DisasterLog` trait + `InMemoryDisasterLog`.
- `crates/prudent-admission/src/disaster/batch.rs` — `build_batch` helper + `BatchSubmitter` trait + `InMemoryBatchSubmitter` + `BatchSubmissionReceipt`.
- `crates/prudent-admission/src/disaster/verify.rs` — `Verifier::verify_disaster_issued` extension method + `VerifiedDisasterClaim`.
- `crates/prudent-admission/src/disaster/error.rs` — `DisasterIssuerError` enum.
- `crates/prudent-admission/src/verifier/error.rs` — four new disaster-path variants on `VerifierError`.
- `crates/prudent-admission/src/verifier/engine.rs` — `trusted_roots()` + `sth_cache()` pub accessors so the disaster path can read the verifier state without exposing internal fields.
- `crates/prudent-admission/tests/disaster_e2e.rs` — 9 tests: happy path round + batch + verify; auth-from-unknown-site rejected; officer-set-site-mismatch rejected; auth out-of-window rejected; below-quorum sigs rejected at issuance; batch captures canonical envelope bytes; build_batch rejects open round; double open rejected; issuance before open rejected.
- `dev/walt-id-interop/{README,interop-checklist}.md` + `docker-compose.yml` — interop scaffold.
- `ROADMAP.md §5.1` Phase 1B row updated to LANDED with the six sub-batch commit hashes.

## References

- `ADMISSION.md §8` — Disaster Mode.
- `ADMISSION.md §8.4` — Local-quorum disaster issuance.
- `ADMISSION.md §8.5` — Explicit non-promises (we accept officer-key compromise during partition; the transparency log is the audit trail).
- `ROADMAP.md §5.1` — Phase 1B gate met by this batch.
- ADR-0015 — Rekor v2 client; `STHCache::set_disaster_mode` toggle.
- ADR-0019 — OID4VCI issuer; walt.id interop drives this flow.
- ADR-0021 — `prudent_core::disaster` wire types + primitives.
- `feedback_security_review_checklist` — walked end-to-end before pushing.

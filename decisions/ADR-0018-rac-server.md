# ADR-0018 — RAC challenge-response server + verifier integration (Phase 1B.1)

**Status:** Accepted

**Further partially superseded by ADR-0100:** full membership verification replaces
the raw key registry/optional status path; credential-bound messages and liveness
verification replace UUID-only binding. The old issuance APIs below are historical.

**Partially superseded by ADR-0099:** validate-before-redeem challenge storage,
bounded retained nonce/ID uniqueness and expiry semantics. The Bloom-filter and
consume-on-lookup descriptions below are historical. Full current cross-Site
RAC authorization remains #63; a signature-only chain walk is insufficient.
**Date:** 2026-05-19
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0010 (prudent-admission crate scaffold), ADR-0011 (`prudent_core::credentials::Rac` wire type, Phase 1A.1), ADR-0016 (verifier state machine — listed RAC verification as a Phase 1B follow-up); ADMISSION.md §7 (Re-Affirmation Credential challenge-response); lessons **L7** (size caps), **L10** (zeroize discipline — site root key held as `Arc<SigningKey>`), **L11** (discriminated error variants)

## Context

ADR-0011 shipped the `Rac` wire type in Phase 1A.1. ADR-0016 listed RAC verification as a Phase 1B follow-up. Phase 1B.1 ships:

1. The three protocol messages (`ReAffirmRequest`, `ReAffirmChallenge`, `ReAffirmProof`) as a new `prudent_core::reaffirmation` module.
2. The `RacServer` state machine in `prudent_admission::issuer::rac` driving the three-message flow per `ADMISSION.md §7`.
3. `Verifier::verify_rac` on the existing verifier surface — relying parties accept RACs as proof-of-liveness alongside the base VC.

## Decision

### 1. Wire types in `prudent_core::reaffirmation`

A sibling module to `prudent_core::credentials` (not a submodule), because RAC protocol messages are protocol-flow artifacts with distinct lifetimes — they live for one round-trip, not the credential's year-long validity. They reuse the `pub(crate)` decode helpers from `credentials::mod` (open_map_with_limit, extract_bytes16, extract_string_capped, etc.) which were already at the right visibility.

Three types:

- **`ReAffirmRequest`** (Message 1, member → site) — NOT signed on the wire. Carries `vc_id`, `subject_pubkey_thumbprint`, `member_timestamp`, `target_site_did`. Authenticity comes from the nonce echo + member signature in Message 3.
- **`ReAffirmChallenge`** (Message 2, site → member) — wrapped in `Ed25519Envelope`. Carries `nonce` (16 random bytes), `site_timestamp`, `site_did`, `valid_until = site_timestamp + 300_000`, `challenge_id` (UUIDv7).
- **`ReAffirmProof`** (Message 3, member → site) — NOT a COSE envelope; just a CBOR map plus a 64-byte member Ed25519 signature. Per `PROTOCOLS §3.1` "size matters at QR scale." Carries `challenge_id`, `nonce_echo`, `site_timestamp_echo`, `vc_id`, `member_sig`. The signature is over `SHA-256(nonce ‖ site_timestamp_be ‖ vc_id ‖ site_did)` — the canonical hash is computed by the shared `proof_signing_input` helper so member-side builder and server-side verifier agree byte-for-byte.

All three messages enforce `MAX_REAFFIRM_MESSAGE_BYTES = 4 KiB` at the L7 boundary via a new `open_message_with_limit` helper. Each message has a `type` discriminator field (`reaffirm_request` / `reaffirm_challenge` / `reaffirm_proof`) checked at decode per L11.

### 2. `RacServer` state machine

`prudent_admission::issuer::rac::RacServer` is the server orchestrator. Three pluggable stores:

- **`MemberKeyStore`** — `lookup(vc_id) -> Option<MemberKeyEntry>`. The entry carries the member's Ed25519 pubkey + status-list ref + L15 thumbprint. The two halves of "is this VC's home Site reachable / trusted?" (caller's concern, resolved via the existing `walk_chain` surface) and "did the holder of this VC actually sign Message 3?" (server's cryptographic concern) are cleanly separated — cross-Site RAC support comes for free because the caller decides which members to register.
- **`ChallengeStore`** — `insert(cached)`, `take(challenge_id) -> Option<CachedChallenge>` (atomic single-use semantics), `evict_expired(now_ms)`, `len()`/`is_empty()`. In-memory impl backed by `Mutex<HashMap>`.
- **Optional `StatusBucketProvider`** — when attached via `with_status_provider`, the server checks VC revocation at Message 1.

The server holds an `Arc<Mutex<Bloom<[u8; 16]>>>` nonce filter sized at 300k entries × 0.1% FPR (per the planning round). `rotate_nonce_filter()` swaps in a fresh filter; production wires this to a 5-min ticker.

#### `handle_request(request_bytes, nonce, now_ms)`

1. Decode + type check.
2. Timestamp tolerance: `|now - member_timestamp| ≤ 60s`.
3. `target_site_did == self.site_did`.
4. `MemberKeyStore::lookup(vc_id)` → entry; missing → `MemberNotKnown`.
5. L15 thumbprint cross-check: stored `subject_pubkey_thumbprint == req.subject_pubkey_thumbprint`. Defends a VC-ID / key swap attack.
6. Optional VC liveness check via `StatusBucketProvider`; revoked → `VcRevoked`.
7. Build `ReAffirmChallenge` with caller-supplied nonce + challenge_id (deterministic for tests; `rand::random()` in production).
8. Sign envelope, cache challenge for 5 min, return envelope.

#### `handle_proof(proof_bytes, now_ms, rac_id)`

1. Decode + type check.
2. `challenge_store.take(challenge_id)` — single-use atomic remove. Missing → `ChallengeNotFound` (covers never-issued, already-redeemed, expired-and-evicted cases).
3. `now ≤ cached.valid_until_ms`.
4. Echo checks: `nonce_echo == cached.nonce`, `site_timestamp_echo == cached.site_timestamp_ms`, `vc_id == cached.vc_id`.
5. Nonce bloom check — replay defence even across single-use cache eviction.
6. `MemberKeyStore::lookup(vc_id)` → entry.
7. `verify_ed25519(member.pub, proof_signing_input(...), proof.member_sig)`.
8. Build `Rac` (1-hour validity by default), sign envelope under site root, return `IssuedRac { rac, envelope }`.

### 3. Verifier integration

`Verifier::verify_rac(rac_envelope, expected_vc_id, expected_issuer_did, now_ms) -> Result<Rac, VerifierError>`:

1. Re-encode/decode the envelope for L7 + canonical-form discipline (mirrors the verify-engine's step-1 round-trip).
2. Decode the typed `Rac` from the envelope payload.
3. Cross-checks: `vc_id_ref == expected_vc_id` (else `RacWrongVcId`); `issuer_did == expected_issuer_did` (else `RacIssuerMismatch`); `now ≤ valid_until` (else `RacExpired`); `now ≥ issued_at` (else `RacNotYetValid`).
4. Look up issuer root key in `trusted_roots`; missing → `IssuerPubkeysUnauthenticated`.
5. `env.verify(&pk)` — Ed25519 sig math.

The verifier consumes RACs as a separate path from full-credential verification (`Verifier::verify`). A relying party flow is typically: full verify on first contact → RAC verify on subsequent contacts within the RAC window, falling back to full verify on RAC expiry. The RAC is NOT a substitute for full verification; it's a proof-of-liveness shortcut.

### 4. Cross-Site RAC (`ADMISSION.md §7.3`) support

Supported by the `MemberKeyStore` abstraction. Per §7.3, any Site holding a non-revoked X-Site TC chain to the member's home Site MAY issue RACs. The cryptographic protocol is identical regardless of which Site is the issuer; the caller pre-walks the X-Site TC chain (via `verifier::chain::walk_chain` from Phase 1A.5) before populating the server's `MemberKeyStore` with a cross-Site member's keys.

This separates orthogonal concerns:
- "Is the member's home Site reachable and currently trusted?" → caller's concern, resolved via the chain walker.
- "Did the holder of this `vc_id` actually sign Message 3?" → server's cryptographic concern.

A future sub-batch may add an `XSiteRacServer` wrapper that walks the chain automatically before registering each cross-Site member.

## Consequences

### Positive

- **RAC flow ships end-to-end.** Server + verifier; relying parties can demand proof-of-liveness via the RP-friendly `Verifier::verify_rac` API.
- **L11 discriminators throughout.** 12 `RacError` variants on the server side, 4 new `VerifierError` variants on the verifier side, plus the existing `CoseSign1Error` family for envelope failures.
- **Replay defence at four layers.** Timestamp tolerance ±60s, challenge validity 5 min, single-use challenge_id cache, nonce bloom across cache rotation. Each layer has its own discriminator.
- **L15 enforcement at Message 1.** The thumbprint cross-check rejects a VC-ID / key swap at the door.
- **Cross-Site RAC supported.** The `MemberKeyStore` abstraction means cross-Site issuance shares the cryptographic protocol with home-Site issuance.
- **All seven CI lanes green.** prudent-core 110→118 (8 reaffirmation wire-type tests), prudent-admission lib 82→85 (3 server unit tests), e2e 31 + 15 (rac_e2e). Multi-seed madsim with determinism check passes — the server is sync + side-effect-free given pre-seeded nonces, so determinism is straightforward.

### Negative

- **Nonce + challenge_id are caller-supplied.** The server doesn't generate them itself; the caller passes `NonceMaterial { nonce, challenge_id }` to `handle_request`. Production callers fill from `rand::random()`; tests pass deterministic bytes. The trade-off: cleaner test ergonomics + no internal RNG state, at the cost of one more parameter the production caller must wire. Documented in `NonceMaterial`'s docstring.
- **No automatic chain walk for cross-Site members.** The caller populates the `MemberKeyStore` after walking the chain themselves. A future `XSiteRacServer` wrapper could automate this.
- **Nonce bloom filter rotation is caller-driven.** `rotate_nonce_filter()` must be called periodically. If a deployment forgets, the FPR degrades over time but doesn't break correctness. Documented in the server module docs.
- **Bloom filter uses `getrandom`-seeded keys.** Pinning `bloomfilter = "3.0"` with the `random` feature pulls in `getrandom`. Acceptable per the workspace's existing TLS/PQ surface; an embedded build that wants determinism would need to swap to the `_with_seed` constructors.

### Residual risks

- **VC liveness check requires `StatusBucketProvider`.** If the server is built without one, `handle_request` skips the revocation check — appropriate for tests but NOT for production. Production deployments MUST wire a `SignedStatusProvider` (Phase 1B.0) at server construction.
- **Server doesn't validate the X-Site TC chain.** A cross-Site deployment that wants strict chain enforcement at Message 1 must wrap the server (or perform the validation at member-key-store population time).
- **Timestamp tolerance defaults to wall-clock.** Roughtime defers to Phase 1C per the locked planning decision. Until then, the server's `now_ms` is its own wall clock; a misconfigured server clock outside ±60s of the member's clock rejects legitimate requests.

## Alternatives considered

### Sign Message 1 too

Considered. Rejected because the spec (`ADMISSION.md §7.1`) explicitly does not require it — Message 3's nonce-echo + member signature gives end-to-end authenticity over the round trip. Signing Message 1 would add 64 bytes per request for no security gain.

### Wrap Message 3 in `Ed25519Envelope`

Considered. Rejected per the spec: "at QR scale every byte matters." The plain 64-byte member sig over a known canonical hash is the smallest possible message; COSE_Sign1 framing would add ~30 bytes for no security benefit.

### Internal RNG state in the server

Rejected. An internal RNG complicates determinism testing (each test would need to seed the server's RNG) and adds a hidden side effect to `handle_request`. The current design — caller supplies `NonceMaterial` — keeps the server pure modulo the challenge cache.

### Combine `MemberKeyStore` + `StatusBucketProvider` into one trait

Considered. Rejected because the status-bucket fetch is an optional cross-cutting concern (the server has a `with_status_provider` builder); the member-key lookup is the load-bearing trait every deployment must implement. Keeping them separate keeps the simple case simple.

## Implementation notes

This sub-batch:

1. **`crates/prudent-core/src/reaffirmation/{mod,request,challenge,proof}.rs`** — new sibling module (~430 LoC) with the three wire types + `MAX_REAFFIRM_MESSAGE_BYTES` cap + `proof_signing_input` helper.
2. **`crates/prudent-core/src/lib.rs`** — `pub mod reaffirmation` gated by `crypto`.
3. **`crates/prudent-admission/src/issuer/{mod,rac/{mod,server,store,error}}.rs`** — new module (~580 LoC).
4. **`crates/prudent-admission/src/lib.rs`** — replace the `issuer` placeholder with the real module.
5. **`crates/prudent-admission/src/verifier/engine.rs`** — add `Verifier::verify_rac` method.
6. **`crates/prudent-admission/src/verifier/error.rs`** — add `CoseSign1`, `RacWrongVcId`, `RacIssuerMismatch`, `RacExpired`, `RacNotYetValid` variants.
7. **`crates/prudent-admission/tests/rac_e2e.rs`** — 15 e2e tests covering full round-trip + verifier acceptance + 11 attack scenarios.
8. **Workspace `Cargo.toml`** — pin `bloomfilter = "3.0"` with `random` feature.
9. **`crates/prudent-admission/Cargo.toml`** — depend on `bloomfilter` (workspace).
10. **`decisions/ADR-0018-rac-server.md`** — this file.
11. **`decisions/README.md`** — index ADR-0018.

**Tests at this commit:**
- `prudent-core` lib: 110 → 118 (+8 reaffirmation wire-type tests).
- `prudent-admission` lib: 82 → 85 (+3 RacServer unit tests).
- `prudent-admission` e2e: 31 (unchanged from 1B.0) + 15 new `rac_e2e` tests.
- All seven CI lanes green: workspace, no-default-features, multi-seed madsim (5 seeds + determinism check), clippy `-D warnings`, fmt, rustdoc `-D warnings`, no_std core check.

## Phase 1B.1 follow-up items

- **`XSiteRacServer` wrapper** that walks an X-Site TC chain before registering a cross-Site member in the underlying `MemberKeyStore`.
- **Persistent `ChallengeStore`** impl backed by Redis / RocksDB for daemon-style deployments.
- **Roughtime-based timestamp tolerance** — Phase 1C, when the Roughtime client lands.
- **Member-key rotation flow.** Today the server uses whatever key is in the `MemberKeyStore`; a rotated member who hasn't updated the store sees their RAC requests fail. Phase 1C operations work.

## Post-merge review follow-ups (2026-05-19)

Applied in the immediate review-fix commit:

- **Message 3 signing input is now domain-separated and length-
  prefixed.** `proof_signing_input` prefixes a constant
  `RAC_PROOF_DOMAIN_TAG = b"prudent-rac-proof-v1\0"` inside the
  SHA-256 input, and each variable-length field (`nonce`, `vc_id`,
  `site_did`) is 4-byte-big-endian length-prefixed. The member's
  Ed25519 signature can no longer collide with any other Prudent
  protocol that signs a 32-byte digest under the same member key
  (the Ed25519 key is shared across Member VC, peer handshake,
  AEM advertisement via the L15 binding).
- **Nonce-replay bloom filter removed.** The single-use
  `challenge_id` `take` on the cache already provides the replay
  defence; the bloom added nothing the cache didn't already catch
  (its only role was guarding against the caller-bug of reusing a
  `nonce` across two `handle_request` calls). It also broke the
  L18 madsim-determinism lane via `getrandom`-seeded internal
  state. `RacError::NonceReplay` removed accordingly; the
  `bloomfilter` workspace pin dropped.
- **`RacNotYetValid` e2e test** added for symmetry with the
  existing `RacExpired` coverage.

Tests: prudent-admission `rac_e2e` 15 → 16 tests. All seven CI
lanes green.

## References

- ADMISSION.md §7 — Re-Affirmation Credential challenge-response
- ADMISSION.md §7.2 — Replay protection invariants
- ADMISSION.md §7.3 — Cross-Site Re-Affirmation
- ADR-0011 — `Rac` wire type
- ADR-0016 — verifier state machine (listed RAC as Phase 1B follow-up)
- ADR-0017 — Phase 1A deferred items closed
- PROTOCOLS §3.1 — Ed25519-only for short-validity credentials
- Phase 1B planning decision log (in-conversation Q&A locking the cross-Site path through `MemberKeyStore`)

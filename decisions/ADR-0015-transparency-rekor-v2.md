# ADR-0015 — `prudent_admission::transparency` Rekor v2 client (Phase 1A.4)

**Transparency receipt/leaf convention: Superseded by [ADR-0091](ADR-0091-content-bound-private-transparency.md).** Historical embedded-proof/UUID claims below are not the current protocol.

**Status:** Accepted
**Date:** 2026-05-18
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0010 (prudent-admission crate scaffold), ADR-0011 (`prudent_core::credentials::InclusionProof` is the on-the-wire shape), ADR-0013 (did:web resolver — supplies the `RekorV2` endpoint), ADR-0014 (review-followup discipline applied here); ADMISSION.md §3.4 (Rekor inclusion-proof embedding), §10 (Disaster Mode + extended cache window); REKOR_V2.md §1–§5 (the composition this ADR realises); lessons **L7** (size caps at decode boundary), **L11** (discriminated error variants), **L18** (madsim determinism — verify path is sync + side-effect-free)

## Context

The Phase 1A verifier (1A.5) must cross-check every credential's
embedded `InclusionProof` against the Rekor v2 log that issued it.
`REKOR_V2.md` decomposes the work into:

- inclusion-proof reconstruction via RFC 6962 math
- signed-checkpoint authentication via the C2SP "note" framing
- a Signed Tree Head (STH) cache with 24h nominal / 30d disaster TTL
- monotonic-advance enforcement at cache-insert time
- (deferred) tile-based on-demand verification
- (deferred) consistency-proof check between cached + new STH
- (deferred) N-of-M witness cosignature quorum

The user-confirmed scope for Phase 1A is the **gate-passing minimum**:
single Rekor instance, no federation, no consistency proofs, no
witness cosignatures. Those defer to Phase 1D. Phase 1A.4 lands the
primitives that make the verifier (1A.5) able to validate a
credential end-to-end.

## Decision

Three-file module `prudent_admission::transparency` plus a
re-exporting `mod.rs`.

### 1. `transparency::proof`

Thin wrappers over `sigstore-merkle` (RFC 6962 math) and
`signed_note` (C2SP checkpoint framing) with:

- **L7 size caps at the verify boundary.** `MAX_INCLUSION_PROOF_HASHES
  = 32` (matches `prudent_core::credentials::MAX_MERKLE_PATH_LEN`),
  `MAX_CHECKPOINT_BYTES = 16 KiB`. Enforced before allocation/parse.
- **L11 discriminated error variants.** `ProofError::ProofTooLong`,
  `CheckpointTooLarge`, `CheckpointMalformed`, `CheckpointSignature`,
  `CheckpointSizeMismatch`, `CheckpointRootMismatch`,
  `IndexOutOfRange`, `VerificationFailed` — one variant per silent-
  drop path that previously could vanish.
- **Adapter from credentials wire shape → sigstore-merkle.** The
  embedded `prudent_core::credentials::InclusionProof` flows into
  `verify_inclusion_proof(leaf_hash, &proof, &expected_root)`
  unchanged; this module wraps `Sha256Hash` construction + path
  marshalling so the verifier consumes a single typed surface.
- **`verify_signed_checkpoint(note_bytes, vkey, now_secs)`** —
  decodes the `signed_note` envelope, runs `Note::verify` against a
  `StandardVerifier::new(vkey)`, parses the verified body as a
  `tlog_tiles::checkpoint::Checkpoint`, returns a typed
  `SignedCheckpoint` with `(origin, tree_size, root_hash, note_bytes,
  observed_at)` for the cache.
- **`leaf_hash(data)` convenience** — RFC 6962 leaf prefix
  (`SHA-256(0x00 ‖ data)`) via `sigstore_merkle::tree::hash_leaf`.
- **`parse_base64_root_hash(s)` convenience** — Rekor V2 API returns
  the root hash as standard-base64; this normalises to `[u8; 32]`
  with a wrong-length L11 error.

### 2. `transparency::cache`

`STHCache` trait + `MemorySTHCache` backed by `Mutex<HashMap<LogId,
SignedCheckpoint>>`.

- **Monotonic-advance enforcement.** `advance()` rejects strictly
  lower `tree_size` (`NonMonotonicAdvance`) and same-`tree_size`/
  differing-`root_hash` advances (`SameSizeRootMismatch`). Same STH
  twice is a no-op refresh of `observed_at`.
- **Active TTL switching.** `disaster_mode: AtomicBool` selects
  `NOMINAL_TTL_SECS = 24h` vs `DISASTER_TTL_SECS = 30d`. The verifier
  flips it via `set_disaster_mode(true)` when Disaster Mode is
  declared per ADMISSION.md §10.
- **Saturating-sub age math.** A wall-clock skew that pushes
  `now_secs < observed_at` doesn't invalidate a fresh STH; we treat
  it as zero-age. Better-lenient-than-jittery is the chosen posture.
- **L11 cache stats.** `cache_stats() → CacheStats { entries,
  disaster_mode }`.

### 3. `transparency::client`

`RekorClient<'a, C: STHCache>` + `RekorClientBuilder`.

- **Holds:** `base_url`, pinned `LogId`, `verifier_key` (C2SP `vkey`
  string), `&'a C` (shared cache), `reqwest::Client` built with
  `https_only(true) + 10s timeout`.
- **`verify_inclusion(leaf_hash, &proof, now_secs)`** — synchronous,
  deterministic orchestrator: (1) check `proof.log_id ==
  client.log_id`; (2) `cache.latest(log, now)`; (3)
  `check_proof_matches_sth`; (4)
  `verify_inclusion_proof(leaf_hash, &proof, &sth.root_hash)`. Each
  step short-circuits with a discriminated `RekorError`. This is the
  surface the verifier (1A.5) calls; no I/O, so the call is
  deterministic under the multi-seed madsim lane (ADR-0009).
- **`ingest_checkpoint(note_bytes, now_secs)`** — synchronous: verify
  + advance the cache in one call. Used by wiremock-driven tests in
  1A.5 to inject canned checkpoint bytes.
- **`refresh_sth(path, now_secs)`** — async HTTPS fetch + ingest.
  Behavioural integration coverage is deferred to 1A.5's wiremock
  surface; the synchronous half is fully tested here.

### 4. Cross-protocol identity (L15)

The `InclusionProof` carries the issuer's pubkey thumbprint
indirectly via the `log_id` it cross-references. The verifier's
job in 1A.5 is to confirm that the issuer's DID Document's
`RekorV2` service entry's pinned log key hashes to the same
`log_id` the credential claims — that's the cross-binding check
that closes the loop. The transparency client surfaces
`LogIdMismatch` so the verifier doesn't accept a proof signed
under one log against an STH cached for a different log.

## Consequences

### Positive

- **The transparency client exists.** The verifier (1A.5) can call
  `client.verify_inclusion(leaf_hash, &proof, now)` and get a single
  Boolean answer plus a discriminated error if anything fails.
- **L7 caps at four layers.** Inclusion-proof hash count (32),
  checkpoint note bytes (16 KiB), HTTP response bytes (64 KiB),
  checkpoint timeout (10 s). Each cap has an L11 discriminator.
- **L11 discriminators everywhere.** 8 `ProofError` variants, 2
  `STHError` variants, 7 `RekorError` variants — every silent-drop
  path that existed in the gen-1 Sigstore Rust SDK is named here.
- **Madsim deterministic.** The `verify_inclusion` path is sync +
  side-effect-free. All 33 transparency unit tests pass under the
  multi-seed madsim lane.
- **Two-protocol identity binding ready.** The verifier (1A.5) can
  cross-bind `claim.issuer DID` → `did:web` Document → `RekorV2`
  service entry → `LogId` → `proof.log_id` end-to-end without
  re-deriving the math here.

### Negative

- **No consistency proof between cached and new STH.** A log that
  presents two cryptographically valid STHs at the same tree size
  (split view) is detected by `SameSizeRootMismatch` only if the
  cache happens to hold one of the views. If both views are observed
  at different times, the cache holds whichever arrived first; an
  attacker swapping in the split view never advances past
  monotonic-advance because `tree_size` matches but `root_hash`
  differs — which DOES catch the attack provided the cache was
  warmed via the legitimate path first. The proper defence
  (consistency-proof check) is Phase 1D.
- **No witness cosignature quorum.** A compromised log key signs
  fraudulent STHs without external witnesses noticing. The Phase-1A
  threat model accepts this trade-off; admission deployments
  hosting their own Rekor instance have direct control over the
  log key and Phase 1D adds witnesses for the multi-issuer case.
- **Tile fetching deferred.** Offline / disaster-mirror verification
  that doesn't trust the Rekor API endpoint is not yet supported.
  Disaster Mode in 1A relies on extended cache validity, not on
  tile-based local reconstruction. The `tlog_tiles` workspace pin
  is therefore presently unused at runtime; the `tile.rs` module
  will land in Phase 1D when the tile-fetcher is wired.
- **`fetch_signed_checkpoint` / `refresh_sth` lack behavioural
  tests.** The 1A.5 wiremock surface will exercise them
  end-to-end. Pre-1A.5, the L7 caps + URL join + L11 error mapping
  are reviewed-and-static; the verifier e2e tests in 1A.5 are the
  safety net.

### Residual risks

- **C2SP `vkey` format mismatch.** `signed_note::StandardVerifier::
  new(vkey)` expects the C2SP "name+keyid+base64key" three-field
  format. Admission deployments that publish their Rekor pubkey in
  a different format need a small adapter — defer until the first
  deployment surfaces the need.
- **`Sha256Hash` from sigstore-types.** We pinned `sigstore-types
  = "0.7.0"` directly (alongside the transitively-pulled-in copy
  through sigstore-rekor). A future bump that re-exports the type
  from `sigstore-merkle` would let us drop the direct dep.
- **No mock-Rekor integration tests in this batch.** The verifier
  e2e tests (1A.5) wire the full HTTP path through wiremock;
  pre-merge, the synchronous verify path is fully exercised.

## Alternatives considered

### Reuse the `sigstore-rekor` `RekorClient` directly

Rejected because (1) its surface targets public Sigstore (Fulcio
identity binding, OIDC challenge flow) — admission deployments host
their own Rekor with a different identity model; (2) it has no STH
cache; (3) it gives back `LogEntryV2` with a Sigstore-shaped
`InclusionProofV2`, while the credentials wire format is the
`prudent_core::credentials::InclusionProof`. Wrapping is the same
work as composing; composing keeps the type system honest.

### Use `tlog_tiles::TileHashReader` for inclusion proof verification

Considered for the Phase-1A-gate-minimum scope. Rejected because
the tile-walking `TileHashReader` requires an `impl TileReader` —
which is itself the deferred infrastructure (Phase 1D). For 1A, the
direct `sigstore-merkle::verify_inclusion_proof` path matches the
shape of the inclusion proofs the Rekor v2 `/inclusion-proof/v2`
endpoint returns directly.

### Persist the STH cache to disk

Out of scope for Phase 1A. The verifier is library-shaped; daemon
deployments that want STHs to survive restart implement `STHCache`
over their preferred backend. The trait surface stays minimal so
that integration is cheap.

### Validate checkpoint via tlog_tiles' own signature path

Rejected. `tlog_tiles::Checkpoint::from_bytes` parses the verified
body but does not verify the note signature. The `signed_note::Note`
+ `StandardVerifier` path is what Sigstore Rekor V2 deployments
publish; composing them gives us the public-key-pinned verification
the spec calls for.

## Implementation notes

This sub-batch:

1. **`crates/prudent-admission/Cargo.toml`** — adds `sigstore-types =
   "0.7.0"`, `base64 = "0.22"`, and a `dev-dependencies` entry for
   `sha2` (used in tests to hand-build RFC 6962 trees).
2. **`crates/prudent-admission/src/lib.rs`** — replaces the
   `transparency` placeholder mod with the real one.
3. **`crates/prudent-admission/src/transparency/{mod,proof,cache,client}.rs`** —
   new (~960 LoC across docs + code + tests).
4. **`decisions/ADR-0015-transparency-rekor-v2.md`** — this file.
5. **`decisions/README.md`** — index ADR-0015.

**Tests at this commit:** prudent-admission gains 33 lib unit tests
on top of the 17 from 1A.3 (10 proof + 11 cache + 6 client + spread
across helpers). Workspace lane count grows by one test group
(`prudent-admission` now hosts two functional modules).

## Follow-up items

- **Consistency-proof check** between cached and new STH at
  `advance()` time. Phase 1D.
- **N-of-M witness cosignature quorum** via additional
  `signed_note` verifiers in the `VerifierList`. Phase 1D.
- **`transparency::tiles`** — on-demand tile-fetch + the
  `TileHashReader` path for offline / federated verification.
  Phase 1D.
- **HTTP integration tests via wiremock** — co-landed with the 1A.5
  verifier e2e tests where the full pipeline is exercised against a
  fixture Rekor mock.

## Post-merge review follow-ups (2026-05-18)

Applied in the immediate review-fix commit, before 1A.5:

- **Streaming response-body cap.** `refresh_sth` now accumulates
  via `bytes_stream()` and aborts mid-stream once
  `MAX_RESPONSE_BYTES` would be exceeded — the cap fires before
  the body is fully buffered, closing the prior gap where
  chunked / unknown-content-length responses could be fully
  realised before the post-fetch check.
- **`STHCache::lookup` distinguishes Stale from Missing.** The
  trait now returns `STHLookup::{Fresh, Stale, Missing}`;
  `RekorClient::verify_inclusion` surfaces the previously-dead
  `STHStale` variant. `latest()` is kept as a defaulted
  convenience for callers that don't need the distinction.
- **Checkpoint origin pinning.** `RekorClientBuilder::expected_origin`
  ties the client to a single `origin` field; mismatched
  checkpoints are rejected with the new
  `ProofError::CheckpointOriginMismatch` discriminator before
  reaching the cache.
- **`Url::join` foot-gun normalised.** `RekorClientBuilder::build`
  appends a trailing `/` to `base_url` if absent, so a deployment
  publishing `https://logs.example/prudent` resolves
  `refresh_sth("checkpoint")` against the intended prefix.
- **`parse_base64_root_hash` discriminator.** Base64-decode errors
  now emit `CheckpointMalformed`, matching the wrong-length
  branch in the same function.
- **Happy-path tests landed.** `verify_signed_checkpoint` and
  `ingest_checkpoint` are now exercised end-to-end with hand-
  built ed25519 signed notes (the C2SP strings are constructed
  directly to avoid the `rand_core 0.6` vs. `0.10` cross-version
  dependency). Origin-mismatch rejection is exercised on both
  layers.
- **Embedded `sth_ref.sig` opacity documented inline** in
  `check_proof_matches_sth` — the cached `SignedCheckpoint`'s
  `signed_note` signature is authoritative; the embedded
  `sth_ref.sig` is opaque metadata reserved for the Phase 1D
  offline-replay path.
- **`sigstore-types`, `base64`, `futures-util`** moved to
  `[workspace.dependencies]` so future sigstore-family bumps
  move together. `reqwest`'s `stream` feature is enabled
  workspace-wide for the bounded-streaming body cap.

Tests after these fixes: 58 lib unit tests in prudent-admission
(up from 50). All seven CI lanes green.

## References

- ADMISSION.md §3.4 — Rekor inclusion-proof embedding (the wire
  shape this client consumes)
- ADMISSION.md §10 — Disaster Mode (30d cache window rationale)
- REKOR_V2.md §1–§5 — composition decomposition
- C2SP transparency-log-tile, signed-note specs
- RFC 6962 — Merkle inclusion-proof algorithm
- ADR-0010 — `prudent-admission` crate scaffold
- ADR-0011 — `prudent_core::credentials::InclusionProof` (the
  embedded form)
- ADR-0013 — did:web resolver (supplies the `RekorV2` service-entry
  URL)
- ADR-0014 — review-followup discipline (size caps, L11 visibility,
  L15 enforcement at the cross-binding boundary)

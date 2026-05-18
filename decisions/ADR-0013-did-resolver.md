# ADR-0013 — `prudent_admission::did_resolver` (Phase 1A.3)

**Status:** Accepted
**Date:** 2026-05-18
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0010 (prudent-admission crate scaffold), ADR-0011 (credentials wire types + Ed25519Envelope); ADMISSION.md §9 (did:web Document schema), §5.2 (X-Site TC cache rules — same 24h/30d posture); lessons **L7** (size caps), **L11** (visible failures)

## Context

The verifier (Phase 1A.5) needs to resolve issuer DID URIs to typed
DID Documents, validate optional `did.json.sig` companions, and look
up service-entry URLs by type (`RekorV2`,
`BitstringStatusList2025`, `XSiteTrustBundle`, etc.). ADMISSION.md §9
specifies the document schema; this sub-batch implements the
resolver.

## Decision

A new `prudent_admission::did_resolver` module with three submodules.

### 1. `did_resolver::document` — typed parser

`DidDocument` parses via `serde_json::from_slice` with an L7 size cap
(`MAX_DID_DOCUMENT_BYTES = 64 KiB`). Captures W3C DID Core 1.1 fields
(`id`, `verificationMethod`, `assertionMethod`, `authentication`,
`keyAgreement`, `service`) and preserves unknown fields in
`extra: HashMap<String, serde_json::Value>` for forward-compatible
round-tripping.

Typed accessors for the six admission-layer service types per
ADMISSION.md §9:

```rust
doc.rekor_endpoint()           // RekorV2 (Phase 1A.4 target)
doc.status_list_base()         // BitstringStatusList2025 (Phase 1A.2)
doc.x_site_bundle()            // XSiteTrustBundle (Phase 1A.5 pull path)
doc.vc_issuance()              // OID4VCIIssuer (Phase 1B)
doc.disaster_officers()        // DisasterOfficerSet (Phase 1B)
doc.status_mutation_feed()     // StatusMutationFeed2025 (Phase 1A.2 subscription)
```

`VerificationMethod` is preserved as opaque JSON — multibase /
hybrid-pubkey decode for `HybridEd25519MLDSA65` /
`HybridX25519MLKEM768` is a follow-up (lands when the verifier first
needs to extract pubkeys from a freshly-resolved doc).

### 2. `did_resolver::signature` — `did.json.sig` validation

`verify_did_sig(sig_bytes, did_json_body, &VerifyingKey) -> Result`
takes a caller-provided Ed25519 verifying key and does two checks:

1. **Payload equality.** The COSE_Sign1 envelope's `payload` must be
   byte-equal to the DID Document body the caller fetched. Catches
   the "swap stale .sig for different did.json" attack.
2. **Cryptographic verify.** Delegates to `Ed25519Envelope::verify`
   from `prudent_core::codec::cose_sign1` (ADR-0011).

L7 cap: `MAX_DID_SIG_BYTES = 96 KiB` (DID Document max + COSE
framing headroom).

**The caller chooses the verification key.** Phase 1A.3 does NOT
auto-extract from the document's `verificationMethod` field —
chicken-and-egg: `verificationMethod` is only trustworthy after the
sig validates, but you need a key to verify the sig. Per ADMISSION.md
§9, TLS provides authenticity for the initial fetch; the `.sig` is
for offline / cached re-verification against a previously-pinned
root key. The verifier (1A.5) controls which key to use (typically
the cached Site root from a prior trusted chain).

### 3. `did_resolver::fetch` — HTTPS + LRU cache

`DidResolver` wraps a `reqwest::Client` (built with
`https_only(true)` + 5s timeout) and an
`Arc<Mutex<LruCache<String, CachedDocument>>>`.

`resolve(did_uri)` workflow:
1. Cache hit + within TTL → return cached document.
2. Map `did:web:host` → `https://host/.well-known/did.json`.
3. Fetch, check status + `content_length` cap, read body with hard
   cap check, parse to `DidDocument`, cache, return.

**Cache TTL:** 24h nominal (matches `ADMISSION.md §5.2` X-Site TC
cache rules), `DISASTER_TTL = 30 days` for partition-tolerant mode.

**Cache observability:** `cache_stats()` returns `(entries,
capacity)` for L11 visibility. `cached_body(did_uri)` exposes raw
bytes so the verifier can pass them to `verify_did_sig` without
re-fetching.

**did:web URI mapping:**
- `did:web:site.example` → `https://site.example/.well-known/did.json`
  ✓ supported.
- `did:web:example.com:user:alice` (path-based) — rejected with
  `UnsupportedDid` for now. Per W3C did:web spec these exist but
  are uncommon; defer until an admission deployment needs them.

### 4. Testing posture

**Lib unit tests cover:** DID Document parse positive + tampered +
oversize + empty-id + missing-id-via-serde + forward-compat `extra`
field; the six service-entry lookups; `did.json.sig` round-trip
(valid + tampered body + wrong key + oversize); did:web URI mapping
(host-only success, path-based / non-did:web / empty rejected);
resolver construction + empty cache stats. **17 tests total.**

**No HTTP integration tests in 1A.3.** The `resolve` method's
network path is exercised by the verifier e2e tests in 1A.5 (where
we wire wiremock or similar for end-to-end attack scenarios). 1A.3
ships the parser + signature primitives with deterministic
synthetic-byte tests, which run cleanly under the multi-seed madsim
lane.

## Consequences

### Positive

- **The resolver exists.** The verifier (1A.5) can chase
  `claim.issuer` → `DidDocument` → service-entry URLs → status
  bucket / Rekor / X-Site TC bundle.
- **Clean trust-key separation.** `verify_did_sig` takes the
  verifying key as an explicit parameter — the verifier orchestrates
  which key to use based on chain context. No implicit
  bootstrapping problem hidden inside the resolver.
- **L7 caps at three layers.** Document body (64 KiB), `.sig`
  envelope (96 KiB), response `content_length` check before body
  read. Each cap discriminator in its error enum (L11).
- **Forward-compat parsing.** Unknown fields land in `extra:
  HashMap` rather than failing the parse.
- **All seven CI lanes green.** prudent-admission gains 17 lib unit
  tests (was 0). Workspace lane count unchanged at 19 test groups.

### Negative

- **No integration tests against a real HTTP server.** The fetch
  layer's correctness is review-checked; behavioural test deferred
  to 1A.5 wiremock-driven e2e. If a porter changes `did_web_to_url`
  or the cache logic in a way unit tests don't catch, 1A.5's e2e
  is the safety net.
- **Path-based did:web not supported.** W3C did:web allows
  `did:web:example.com:user:alice`. ADMISSION.md doesn't show this
  form; defer until a deployment needs it.
- **Multibase / hybrid-pubkey decode deferred.** `VerificationMethod`
  is opaque. The verifier (1A.5) needs a `verifying_key()` helper
  eventually; thin follow-up adding multibase decode for
  `HybridEd25519MLDSA65` and `HybridX25519MLKEM768`.

### Residual risks

- **TLS trust model.** Uses standard WebPKI / rustls trust roots
  from `reqwest::Client::builder().build()`. Site-pinned cert
  support would need custom configuration; ADMISSION.md doesn't
  require it for v1.
- **No `https_only(true)` test.** The reqwest config asserts
  HTTPS-only, but a config drift could land silently. CI
  integration in 1A.5 catches this if a porter accidentally accepts
  `http://...`.

## Alternatives considered

### Hand-roll JSON parsing

Rejected. `serde_json` is mature; the DID Document shape is fixed
enough that derived `Deserialize` is the right tool.

### Use `ssi::did::Document` from the `ssi 0.16.0` workspace pin

Considered. Rejected because (1) `ssi`'s schema doesn't match
ADMISSION.md's admission-layer extensions (`HybridEd25519MLDSA65`,
`StatusMutationFeed2025`, `DisasterOfficerSet`); (2) we'd still need
the typed service-entry accessor layer on top. The `ssi` pin stays
worth keeping for credential-format helpers in Phase 1B; the DID
Document parser is ours.

### Auto-extract `verificationMethod` → `VerifyingKey` and verify
### `.sig` in `resolve()`

Rejected per the chicken-and-egg problem captured in Decision §2.
The caller (verifier, 1A.5) is responsible for key selection; the
resolver is a parser + fetcher, not a trust oracle.

### `wiremock`-based integration tests in 1A.3

Rejected because (1) `wiremock` runs a real localhost TCP listener
which doesn't play with madsim's deterministic runtime under the
multi-seed lane; (2) the verifier e2e tests in 1A.5 will land
mock-server integration once we know the full attack-scenario
surface. Deferring keeps 1A.3 small and reviewable.

## Implementation notes

This sub-batch:

1. **`crates/prudent-admission/Cargo.toml`** — adds:
   - `serde = { workspace = true }`
   - `serde_json = "1"`
   - `ed25519-dalek = { workspace = true }` (direct dep so resolver
     API doesn't leak transitive path through prudent-core).
2. **`crates/prudent-admission/src/did_resolver/{mod,document,signature,fetch}.rs`** — new (~750 LoC).
3. **`crates/prudent-admission/src/lib.rs`** — replaces the
   `did_resolver` placeholder mod with the real module.
4. **`decisions/ADR-0013-did-resolver.md`** — this file (lands as
   a follow-up commit after the code commit `8b3c924` because the
   first commit's Write-tool invocation for the ADR failed mid-flow).
5. **`decisions/README.md`** — index ADR-0013.

**Tests at this commit:** prudent-admission gained 17 lib unit tests
(was 0): 6 document + 4 service lookup + 4 sig validation + 3 URI
mapping + 2 cache/construction. Workspace lane count unchanged at
19 test groups.

## Follow-up items

- **`VerificationMethod::verifying_key()`** — multibase decode for
  the hybrid-pubkey types. Lands when the verifier (1A.5) first
  needs to extract pubkeys from a freshly-resolved document.
- **wiremock integration tests** — gated against the madsim lane;
  lands with 1A.5 verifier e2e where the whole HTTP-bearing
  pipeline is exercised.
- **Path-based did:web** — `did:web:host:path:components`. Add when
  a deployment surfaces the need.

## References

- ADMISSION.md §9 — did:web Document schema (the spec being
  implemented here)
- ADMISSION.md §5.2 — X-Site TC cache rules (24h / 30d posture
  mirrored here)
- W3C DID Core 1.1 — `verificationMethod`, `service`, etc.
- W3C did:web spec — URI mapping
- ADR-0010 — prudent-admission crate scaffold
- ADR-0011 — `Ed25519Envelope` (consumed by `verify_did_sig`)

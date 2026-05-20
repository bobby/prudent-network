# ADR-0034 — Push/pull X-Site TC chain discovery (Phase 1D.3)

**Status:** Accepted
**Date:** 2026-05-20
**Deciders:** Bobby Calderwood (Evident Systems)
**Related:** ADR-0011 (XSiteTC wire type), ADR-0013 (did:web resolver — pattern this ADR mirrors), ADR-0016 (verifier::chain — consumes the discovered chain), ADR-0031 (X-Site TC issuer — produces the TCs this ADR walks), ADR-0033 (cross-credential L25 — applies to each TC verified after discovery); ROADMAP §5.1 Phase 1D; lessons **L7**, **L11**, **L25**

## Context

`ROADMAP §5.1` Phase 1D includes "Push/pull X-Site TC chain discovery." Phase 1A.5 (ADR-0016) shipped `verifier::chain::walk_chain` which validates a chain of `ChainLink` entries given a `Vec<TrustedRoot>`. Phase 1D.1 (ADR-0031) shipped `build_x_site_tc` for minting individual TCs. **What's missing** is the layer that *assembles* the chain — given a target Site DID and a set of trusted roots, walk the federation graph by fetching each Site's published bundle of X-Site TCs.

The DID Document already declares an `XSiteTrustBundle` service entry (Phase 1A.3, `did_resolver::DidDocument::x_site_bundle()`), but no production code consumed it yet.

## Decision

### 1. Bundle wire type at `prudent_core::credentials::XSiteTrustBundle`

A new typed CBOR map:

```cddl
x_site_trust_bundle = {
  "v":            1,
  "issuer":       did_uri,
  "tcs":          [* bstr],   ; HybridEnvelope44 bytes; cap MAX_TCS_PER_BUNDLE=64
  "published_at": epoch_ms
}
```

The bundle lives in `prudent-core` (sibling of `x_site_tc`, `federation_group`, …) because:

- It's a wire-format artifact byte-equality gated by the Phase 1D.6 / Phase 1E two-implementation discipline.
- It uses the `pub(crate)` decode helpers (`open_map_with_limit`, `extract_string_capped`, etc.) that the other credentials modules already share.
- CDDL companion at `spec/cddl/discovery/x-site-trust-bundle.cddl`.

L7 caps:

- `MAX_BUNDLE_PAYLOAD = 1 MiB` — total bundle bytes; rejected before any sub-field decode.
- `MAX_TCS_PER_BUNDLE = 64` — same heuristic as `MAX_GROUP_MEMBERS`; bigger bundles stress discovery + decoder memory.
- `MAX_TC_BYTES = 64 KiB` — per-entry cap; defends against an adversarial bundle that ships one giant envelope inside a small bundle.

### 2. Bundle is NOT signed at the bundle layer

The bundle's authenticity flows from:

1. **HTTPS fetch** — the bundle URL is published in the Site's `did:web` DID Document; the cert-bound fetch authenticates the host.
2. **Per-TC hybrid signature** — each contained `HybridEnvelope44` is individually L25-domain-separated and verified by `walk_chain` after discovery assembles the chain.

A substituted bundle that swaps legitimate TCs for fabricated ones is rejected at chain walk. The bundle doesn't carry its own signature because:

- Adding a bundle-level signature wouldn't catch any forgery the per-TC signatures don't already catch.
- It would require yet another L25 domain-separation helper for an envelope whose authenticity is already covered by two layers.
- The `OFFLINE_OFFER_DOMAIN_TAG` precedent applies to a single signed credential, not a *collection* of credentials each carrying its own signature.

This is documented at the top of `crates/prudent-core/src/credentials/x_site_trust_bundle.rs` so future operators don't add a redundant sig.

### 3. `BundleFetcher` trait with explicit `Send`-bounded async

```rust
pub trait BundleFetcher: Send + Sync {
    fn fetch(&self, did: &DidUri)
      -> impl Future<Output = Result<XSiteTrustBundle, DiscoveryError>> + Send;
}
```

Desugared from `async fn in trait` to make the `Send` bound on the returned future explicit. Without `Send` the discovery engine couldn't be awaited from a multi-thread tokio worker. The trait is **not** dyn-compatible; the discovery engine takes `&impl BundleFetcher`, so dyn-compat isn't required.

`InMemoryBundleFetcher` is the test-side fixture. The HTTPS implementation is deferred to a Phase 1D.3 follow-up commit — landing the engine first against in-memory fixtures lets the BFS algorithm + L7 bounds be locked in unit tests without reqwest plumbing, mirroring the way `RekorSubmitter` (ADR-0019) shipped its in-memory variant before any real HTTP wiring.

### 4. BFS algorithm in `engine::discover_chain`

Given `(target_did, &[TrustedRoot], &impl BundleFetcher, now_ms)`, breadth-first from every trusted root:

1. Pop `(current_did, path)`.
2. Skip if `current_did` already visited (prevents cycles + duplicate work).
3. Skip if `path.len() >= MAX_CHAIN_HOPS` (= 32).
4. Bail out with `FetchBudgetExhausted` if total fetches `>= MAX_DISCOVERY_FETCHES` (= 64).
5. Fetch `current_did`'s bundle. Unreachable Sites are skipped; the BFS continues.
6. For each TC in the bundle:
   - Decode envelope + typed TC; malformed entries increment a counter and continue.
   - **Bundle hygiene**: drop TCs where `tc.issuer != current_did` (a Site cannot legitimately publish someone else's TC in its own bundle).
   - **Temporal pre-filter**: drop TCs outside `[valid_from, valid_until]` for `now_ms`.
   - Append `ChainLink::new(envelope)` to the path.
   - If `tc.subject == target_did`: return the path.
   - Else: enqueue `(tc.subject, new_path)`.

Termination:

- **Success** — `Ok(Vec<ChainLink>)` ready for `walk_chain`.
- **`TargetUnreachable`** — BFS exhausted without finding a path and no malformed entries seen.
- **`MalformedBundleEntry`** — same as above plus ≥ 1 decode failure encountered (so operators can distinguish "graph doesn't reach target" from "graph is broken").
- **`FetchBudgetExhausted`** — > 64 fetches attempted.

**Trivial case**: if `target_did` is itself a trusted root, returns `Ok(vec![])` (the verifier already has the keys; no chain needed). The verifier engine handles empty chains by skipping `walk_chain`.

### 5. Discovery does NOT verify signatures

The engine only assembles candidate chains. The cryptographic validation (hybrid signatures, L25 domain-separated signing input via ADR-0033, L8 subset propagation, composition continuity, temporal at-walk-time) all happens in `walk_chain`. Two reasons:

- Separates the "graph search" concern from the "credential validation" concern. The discovery layer can fail-fast on bundle decode but doesn't duplicate the chain walker.
- Avoids burning ML-DSA verify cycles on TCs that the BFS might later determine aren't on a path to the target.

Discovery's temporal pre-filter is a soft optimisation — the chain walker would reject the same TCs anyway, but pre-filtering keeps BFS work proportional to the live federation graph rather than the historical one.

## Consequences

**Positive:**

- The verifier engine (Phase 1A.5) can now serve credentials from non-trusted-root issuers without requiring the caller to assemble a chain by hand. The engine of Phase 1D.4+ can plumb the discovery output into `walk_chain` as a single `if !chain.is_empty() { walk_chain(...)? }` step.
- The Phase 1C federation testbed (ADR-0029) can in a follow-up wire `HttpBundleFetcher` between the 5 Sites to exercise true push/pull federation discovery — the daemon's chaos.sh injection already produces revocations; pairing those with discovery-traversal latency would extend the measurement surface.
- The 7 inline tests cover the algorithmic shape: happy 3-Site chain, trivial trusted-root target, unreachable target, expired-TC filtering, fetch-budget exhaustion, cycle handling, and bundle hygiene. The happy-path test goes through `build_x_site_tc → bundle → discover_chain → walk_chain` so a wire-format / signing-input drift surfaces immediately.
- `InMemoryBundleFetcher::fetch_count()` gives L11 observability into BFS cost.

**Negative:**

- **HTTPS fetcher not landed in 1D.3.** The plan's "fetch transitively via did:web `service` entries" is half-met: the trait + BFS algorithm exist, but the production HTTPS fetcher is deferred. Tracked in "Open issues" below. Justification: landing the engine against an in-memory fetcher first lets the BFS algorithm + L7 bounds be unit-tested without HTTP plumbing, mirroring the Phase 1B `RekorSubmitter` pattern.
- The `BundleFetcher` trait is not dyn-compatible. Callers that need to swap fetchers at runtime (e.g., test vs. production fetchers behind one variable) have to use an enum dispatch or a thin wrapper. Acceptable: the static-dispatch route covers every current call site.
- The `fetch_count` in `InMemoryBundleFetcher` uses a `Mutex<usize>` for &-self interior mutability. Atomic would be lighter; the mutex is fine at the test-fixture scale.

**Residual risk — bundle-substitution at fetch time.** The bundle is unsigned. A MitM that breaks the HTTPS cert pinning (or an attacker controlling the did:web host) could substitute bundles. The chain walker rejects substitutions that don't carry valid per-TC signatures, but a substituted bundle that omits legitimate TCs (denial of discovery) or that includes only legitimate TCs from a different topology can still surface as `TargetUnreachable`. The mitigation is layered: HTTPS + DNS / cert pinning at the transport layer is the standard `did:web` trust assumption.

## Alternatives considered

- **Bundle-level signature.** Rejected: every contained TC is already individually signed; a bundle-level sig wouldn't catch any forgery the per-TC sigs don't already catch, and would require another L25 domain-separation helper.
- **DFS instead of BFS.** Rejected: BFS finds the shortest chain first, which minimises `walk_chain` cost. DFS might run deeper than necessary before backtracking.
- **`async fn in trait` (no Send bound)** — would compile but block multi-thread tokio use. Rejected for production-friendliness.
- **`async-trait` crate.** Rejected: adds a workspace dep for a single trait. The desugared `impl Future<…> + Send` form does the job in vanilla Rust 1.75+ (the project pins 1.89).
- **Land HTTPS fetcher in this sub-batch.** Considered. Rejected for scope discipline + L24 cadence: discovery's algorithmic correctness is the load-bearing piece; HTTPS plumbing is well-understood mirror work that can land as a focused follow-up where the cache TTL / disaster-mode toggling can be properly reviewed.

## Implementation notes

- Wire type: `crates/prudent-core/src/credentials/x_site_trust_bundle.rs` (5 inline tests for L7 caps + round-trip)
- CDDL: `spec/cddl/discovery/x-site-trust-bundle.cddl`
- Two new `CredentialError` variants: `TooManyBundleTcs(usize)` + `BundleTcTooLarge { index, max, actual }`
- Module: `crates/prudent-admission/src/discovery/{mod,bundle,engine,fetcher,error}.rs` (~620 LoC including 7 inline tests in `engine.rs`)
- Re-exports at `prudent_admission::discovery::{discover_chain, MAX_DISCOVERY_FETCHES, BundleFetcher, InMemoryBundleFetcher, DiscoveryError}`
- No new workspace dependencies
- All three CI lanes green

## Open issues

1. **HTTPS bundle fetcher.** Mirror `did_resolver::DidResolver`: reqwest + HTTPS-only + LRU cache 24h nominal / 30d Disaster + `MAX_BUNDLE_PAYLOAD` body cap. Should land in the next sub-batch (1D.3 follow-up or 1D.4 scope), and the federation testbed can then wire it end-to-end.
2. **Conformance vectors for the bundle.** The 1D.0 generator (per ADR-0030) doesn't yet emit `x-site-trust-bundle-*.cbor` fixtures. Easy to add in a follow-up; the wire shape is locked here.
3. **Discovery integration into `verifier::engine`**. Today the engine takes a `Vec<ChainLink>` from the caller. A future review-followup can add a convenience constructor `engine.verify_with_discovery(credential, &fetcher, now)` that calls `discover_chain` then `walk_chain` in one shot. Tracked separately to keep 1D.3 scope tight.
4. **Federation-group discovery**. The bundle wire shape is X-Site-TC-only. FederationGroup envelopes have their own publishing channel implicitly via the same DID document. A follow-up could either extend the bundle (`federation_groups: [* bstr]` field) or define a separate `FederationGroupBundle` artifact. The decision was deferred to keep this ADR focused.

## References

- ADR-0011 — XSiteTC wire-format spec (the type discovery walks)
- ADR-0013 — did:web resolver (the HTTPS fetcher mirrors this)
- ADR-0016 — verifier::chain (consumes the discovered chain)
- ADR-0031 — X-Site TC issuer (produces the TCs discovery walks)
- ADR-0033 — cross-credential L25 (applies at chain walk after discovery)
- `ADMISSION.md §5.2` — federation semantics

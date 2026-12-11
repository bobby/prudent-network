//! Push/pull X-Site TC chain discovery (ADR-0034, Phase 1D.3).
//!
//! Given a target Site DID + a set of trusted-root Sites + a
//! `BundleFetcher`, assemble a chain of `XSiteTC`
//! envelopes connecting the federation graph from a trusted root to
//! the target. The result is a `Vec<ChainLink>` that
//! `crate::verifier::chain::walk_chain` validates end-to-end
//! (signatures, L8 subset, temporal, composition continuity).
//!
//! # Surface
//!
//! - `bundle` — re-exports `prudent_core::credentials::XSiteTrustBundle`
//!   for ergonomic access from this module's call sites.
//! - `engine::discover_chain` — the BFS algorithm.
//! - `fetcher::BundleFetcher` — narrow trait, async `fetch(&DidUri)`.
//! - `fetcher::InMemoryBundleFetcher` — test-side fixture.
//! - `error::DiscoveryError` — discriminated rejections (L11).
//!
//! # Trust model
//!
//! The bundle itself is unsigned; authenticity flows from (a) the
//! HTTPS fetch cert-bound to the `did:web` host and (b) each
//! contained TC envelope's hybrid signature. The discovery engine
//! verifies neither — it only assembles a candidate chain. The
//! authorizing caller MUST use `Verifier::verify`: signatures alone are not
//! admission. That engine also enforces link status/receipts and requires one
//! current, unrevoked anchor-issued group covering the entire multi-hop path
//! (ADR-0095/0096). Discovery does not confer transitive trust.
//!
//! # Bounds (L7)
//!
//! - `engine::MAX_DISCOVERY_FETCHES` — 64 bundle fetches per call.
//! - `crate::verifier::chain::MAX_CHAIN_HOPS` — 32 chain depth cap.
//! - `prudent_core::credentials::x_site_trust_bundle::MAX_BUNDLE_PAYLOAD` — 1 MiB / bundle.
//! - `prudent_core::credentials::x_site_trust_bundle::MAX_TCS_PER_BUNDLE` — 64 envelopes / bundle.
//!
//! Cycle detection via a per-call `HashSet<DidUri>` of visited Site
//! DIDs.
//!
//! # HTTPS implementation
//!
//! Phase 1D.3 ships the trait + `fetcher::InMemoryBundleFetcher`
//! only. A reqwest-based `HttpBundleFetcher` lands in the next
//! sub-batch, mirroring the
//! `crate::did_resolver::DidResolver` pattern (HTTPS-only,
//! 64 KiB body cap, LRU cache 24h nominal / 30d Disaster Mode).

pub mod bundle {
    //! Bundle wire-type re-export.
    pub use prudent_core::credentials::XSiteTrustBundle;
}
pub mod engine;
pub mod error;
pub mod fetcher;

pub use engine::{discover_chain, MAX_DISCOVERY_FETCHES};
pub use error::DiscoveryError;
pub use fetcher::{BundleFetcher, InMemoryBundleFetcher};

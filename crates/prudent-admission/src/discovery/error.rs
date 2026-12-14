//! Discriminated [`DiscoveryError`] enum (L11).

use prudent_core::credentials::{CredentialError, DidUri};
use thiserror::Error;

use crate::did_resolver::ResolverError;

/// Errors returned by [`super::engine::discover_chain`] and the
/// [`super::fetcher::BundleFetcher`] surface.
#[derive(Debug, Error)]
pub enum DiscoveryError {
    /// No chain of X-Site TCs connecting any of the configured
    /// trusted roots to the target Site was found within the BFS
    /// fetch budget.
    #[error("no chain found from any trusted root to target {target}")]
    TargetUnreachable { target: DidUri },

    /// BFS exceeded [`super::engine::MAX_DISCOVERY_FETCHES`] bundle
    /// fetches without reaching the target. Defends against an
    /// adversarial federation graph (deliberately deep or branchy)
    /// that would otherwise consume unbounded fetch cycles.
    #[error("discovery fetch budget exhausted ({fetched} fetches, max {max})")]
    FetchBudgetExhausted { fetched: usize, max: usize },

    /// BFS pruned at least one candidate path at
    /// `prudent_admission::verifier::chain::MAX_CHAIN_HOPS` and never
    /// found a chain to the target. `pruned` counts how many BFS
    /// frontier entries were dropped because their path already
    /// reached the depth cap. Surfacing this variant separately from
    /// [`Self::TargetUnreachable`] lets operators distinguish "the
    /// graph extends past our cap" (federation diameter is too
    /// large) from "the target Site simply isn't reachable" (no
    /// edges back to it). Returned only when at least one such prune
    /// happened AND no chain was found.
    #[error(
        "no chain to {target} and {pruned} candidate path(s) pruned at \
         MAX_CHAIN_HOPS={max}"
    )]
    ChainTooDeep {
        target: DidUri,
        pruned: usize,
        max: usize,
    },

    /// Bundle bytes decode failed (malformed CBOR, oversize TC entry,
    /// > MAX_TCS_PER_BUNDLE, etc.).
    #[error("bundle decode failed for {did}: {source}")]
    BundleDecode {
        did: DidUri,
        #[source]
        source: CredentialError,
    },

    /// One of the TC envelopes inside a fetched bundle failed
    /// `HybridEnvelope44::decode` during the BFS scan. The discovery
    /// engine surfaces this as an L11 warning rather than silently
    /// skipping (so operators can see when a Site is publishing
    /// malformed bundles); the BFS continues with the remaining TCs.
    /// Discovery only returns this variant if no valid chain is
    /// found AND at least one malformed envelope was encountered, to
    /// distinguish "graph is broken" from "graph doesn't reach
    /// target."
    #[error(
        "no chain to target {target} and {malformed} malformed TC \
         envelope(s) encountered during BFS"
    )]
    MalformedBundleEntry { target: DidUri, malformed: usize },

    /// HTTPS fetch failed. The HTTPS implementation reports through
    /// this variant; in-memory fetchers don't (they use
    /// [`Self::FetcherUnknown`]).
    #[error("HTTPS fetch failed for {did}: {message}")]
    Http { did: DidUri, message: String },

    /// The fetcher has no bundle for `did`. Distinct from
    /// [`Self::Http`] so an in-memory or cache-backed fetcher can
    /// report "no record" without claiming a network failure
    /// happened. The BFS engine treats both the same (skip and
    /// continue), but error-message accuracy matters for L11.
    #[error("fetcher has no bundle for {did}")]
    FetcherUnknown { did: DidUri },

    /// Underlying did:web resolver error during service-entry
    /// lookup. Reuses the existing `ResolverError` discrimination
    /// for L11 visibility into TLS / parse / size-cap failures.
    #[error("DID resolver failed for {did}: {source}")]
    Resolver {
        did: DidUri,
        #[source]
        source: ResolverError,
    },

    /// A temporary publication failure that does not attest a new result.
    #[error("Site {did} publication is temporarily unavailable")]
    PublicationUnavailable { did: DidUri },

    /// The observation cache has invalid bounds or cannot be used.
    #[error("federation publication cache is unavailable")]
    PublicationCacheUnavailable,

    #[error("configure a bounded set of distinct host-only federation Site DIDs")]
    BundleSitesInvalid,

    #[error("could not initialize the Site publication resolver")]
    BundleResolverSetup(#[source] ResolverError),

    /// The operator did not provision this Site for direct discovery.
    #[error("Site {did} is not configured for X-Site HTTPS discovery")]
    BundleSiteUnconfigured { did: DidUri },

    /// The endpoint escaped the Site's HTTPS origin or exceeded its URL bounds.
    #[error("invalid XSiteTrustBundle service endpoint for {did}")]
    BundleEndpoint { did: DidUri },

    /// The declared issuer differed from the requested Site.
    #[error("bundle issuer does not match requested Site {did}")]
    BundleIssuerMismatch { did: DidUri },

    /// The target Site's DID Document lacked an `XSiteTrustBundle`
    /// service entry. Defends operators from silently misconfigured
    /// federation: a Site that doesn't publish a bundle URL can't
    /// participate in push/pull discovery.
    #[error("DID Document for {did} lacks an XSiteTrustBundle service entry")]
    MissingBundleService { did: DidUri },
}

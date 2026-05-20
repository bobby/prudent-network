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

    /// A candidate chain assembled by BFS exceeded
    /// `prudent_admission::verifier::chain::MAX_CHAIN_HOPS`. Returned
    /// pre-emptively from discovery rather than after letting
    /// `walk_chain` reject; the BFS itself already prunes paths past
    /// the cap.
    #[error("candidate chain depth {depth} exceeds MAX_CHAIN_HOPS={max}")]
    ChainTooDeep { depth: usize, max: usize },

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
    /// this variant; in-memory fetchers in tests don't produce it.
    #[error("HTTPS fetch failed for {did}: {message}")]
    Http { did: DidUri, message: String },

    /// Underlying did:web resolver error during service-entry
    /// lookup. Reuses the existing `ResolverError` discrimination
    /// for L11 visibility into TLS / parse / size-cap failures.
    #[error("DID resolver failed for {did}: {source}")]
    Resolver {
        did: DidUri,
        #[source]
        source: ResolverError,
    },

    /// The target Site's DID Document lacked an `XSiteTrustBundle`
    /// service entry. Defends operators from silently misconfigured
    /// federation: a Site that doesn't publish a bundle URL can't
    /// participate in push/pull discovery.
    #[error("DID Document for {did} lacks an XSiteTrustBundle service entry")]
    MissingBundleService { did: DidUri },
}

//! `BundleFetcher` trait + implementations.
//!
//! The discovery engine consumes any type that implements
//! [`BundleFetcher`]; the trait surface is intentionally narrow
//! (one method) so concrete fetchers — in-memory tests, HTTPS
//! production, partition-tolerant cached, … — can be swapped without
//! changing the engine.
//!
//! # Async-trait shape
//!
//! Uses the Rust 1.75+ `async fn in trait` form. The trait is NOT
//! object-safe (no `dyn BundleFetcher`); the discovery engine takes
//! `&impl BundleFetcher` instead. Concrete production wiring (e.g.,
//! `prudent_admission::discovery::engine::discover_chain`) uses
//! generics, not trait objects, so dyn-compatibility isn't needed.
//!
//! # In-memory implementation
//!
//! [`InMemoryBundleFetcher`] is the test-side fixture. Holds a
//! `HashMap<DidUri, XSiteTrustBundle>` and returns a clone on each
//! fetch. No I/O, no caching, no async work — the `async fn` body
//! is a one-shot `Ok(clone)` for compatibility with the trait.
//!
//! The HTTPS implementation resolves the Site's document and retrieves the
//! current bundle from a bounded same-origin endpoint. The discovery engine
//! returns candidates for separate authorization.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::Mutex;

use prudent_core::credentials::{
    x_site_trust_bundle::{MAX_BUNDLE_PAYLOAD, MAX_TC_BYTES},
    DidUri, XSiteTrustBundle,
};

use crate::did_resolver::{fetch::did_web_to_url, DidResolver, ResolverError};

use super::error::DiscoveryError;

/// Fetch X-Site Trust Bundles for arbitrary Site DIDs.
///
/// One method, returning a `Send` future because the production
/// path runs under multi-thread tokio. Desugared from `async fn in
/// trait` so the `Send` bound is explicit at the trait level —
/// otherwise the `discover_chain` engine couldn't be awaited from a
/// `tokio::spawn` task on a worker thread.
pub trait BundleFetcher: Send + Sync {
    /// Fetch + decode the bundle for `did`. The returned bundle's
    /// `issuer` field MUST match `did` (HTTPS authenticity check on
    /// the production path; the in-memory impl trusts the caller's
    /// HashMap key).
    fn fetch(
        &self,
        did: &DidUri,
    ) -> impl Future<Output = Result<XSiteTrustBundle, DiscoveryError>> + Send;
}

/// Fetches a current bundle from the requesting Site's DID service.
#[derive(Clone, Debug)]
pub struct HttpsBundleFetcher {
    resolver: DidResolver,
    permitted_sites: HashSet<DidUri>,
}

impl HttpsBundleFetcher {
    /// Provision the Sites eligible for direct HTTPS pulls. Unverified
    /// links found during traversal cannot add network destinations.
    pub fn new(resolver: DidResolver, permitted_sites: HashSet<DidUri>) -> Self {
        Self {
            resolver,
            permitted_sites,
        }
    }

    /// Build a live verifier from the operator's bounded list of distinct
    /// host-only Site DIDs. This validates destinations without issuing requests.
    pub fn for_configured_sites(sites: &[DidUri]) -> Result<Self, DiscoveryError> {
        if sites.len() > super::MAX_DISCOVERY_FETCHES {
            return Err(DiscoveryError::BundleSitesInvalid);
        }
        let mut permitted_sites = HashSet::with_capacity(sites.len());
        for site in sites {
            if did_web_to_url(site.as_str()).is_err() || !permitted_sites.insert(site.clone()) {
                return Err(DiscoveryError::BundleSitesInvalid);
            }
        }
        let resolver = DidResolver::new().map_err(DiscoveryError::BundleResolverSetup)?;
        Ok(Self::new(resolver, permitted_sites))
    }

    /// Confirm that the exact credential carrier is in the current bundle.
    /// Use the ordinary verifier to authorize the confirmed credential.
    pub async fn confirm_published(
        &self,
        did: &DidUri,
        carrier: &[u8],
    ) -> Result<bool, DiscoveryError> {
        if carrier.is_empty() || carrier.len() > MAX_TC_BYTES {
            return Ok(false);
        }
        let bundle = self.fetch(did).await?;
        Ok(bundle.tcs.iter().any(|published| published == carrier))
    }
}

impl BundleFetcher for HttpsBundleFetcher {
    async fn fetch(&self, did: &DidUri) -> Result<XSiteTrustBundle, DiscoveryError> {
        if !self.permitted_sites.contains(did) {
            return Err(DiscoveryError::BundleSiteUnconfigured { did: did.clone() });
        }
        let resolver_error = |source| match source {
            ResolverError::PublicationUnavailable => {
                DiscoveryError::PublicationUnavailable { did: did.clone() }
            }
            source => DiscoveryError::Resolver {
                did: did.clone(),
                source,
            },
        };
        let origin = did_web_to_url(did.as_str()).map_err(resolver_error)?;
        let document = self
            .resolver
            .resolve(did.as_str())
            .await
            .map_err(resolver_error)?;
        let endpoint = document
            .x_site_bundle()
            .ok_or_else(|| DiscoveryError::MissingBundleService { did: did.clone() })?;
        let url = parse_bundle_endpoint(&origin, endpoint)
            .ok_or_else(|| DiscoveryError::BundleEndpoint { did: did.clone() })?;
        let wire = self
            .resolver
            .get_bounded(url, MAX_BUNDLE_PAYLOAD)
            .await
            .map_err(|error| match error {
                ResolverError::PublicationUnavailable => {
                    DiscoveryError::PublicationUnavailable { did: did.clone() }
                }
                error => DiscoveryError::Http {
                    did: did.clone(),
                    message: error.to_string(),
                },
            })?;
        let bundle = XSiteTrustBundle::decode_payload(&wire).map_err(|source| {
            DiscoveryError::BundleDecode {
                did: did.clone(),
                source,
            }
        })?;
        if bundle.issuer != *did {
            return Err(DiscoveryError::BundleIssuerMismatch { did: did.clone() });
        }
        Ok(bundle)
    }
}

fn parse_bundle_endpoint(origin: &reqwest::Url, endpoint: &str) -> Option<reqwest::Url> {
    let authority = endpoint
        .strip_prefix("https://")?
        .split(['/', '?', '#'])
        .next()?;
    if endpoint.len() > 2_048
        || !authority
            .strip_suffix(":443")
            .unwrap_or(authority)
            .eq_ignore_ascii_case(origin.host_str()?)
        || endpoint
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || byte.is_ascii_control() || byte == b'\\')
    {
        return None;
    }
    let url = reqwest::Url::parse(endpoint).ok()?;
    (url.host_str() == origin.host_str()
        && url.port_or_known_default() == Some(443)
        && url.fragment().is_none())
    .then_some(url)
}

/// In-memory bundle fetcher for unit tests + integration fixtures.
///
/// Construct via [`InMemoryBundleFetcher::new`] + add bundles via
/// [`InMemoryBundleFetcher::insert`]. Records every fetch in a
/// counter so tests can assert how many bundles the BFS touched.
#[derive(Debug, Default)]
pub struct InMemoryBundleFetcher {
    bundles: Mutex<HashMap<DidUri, XSiteTrustBundle>>,
    fetch_count: Mutex<usize>,
}

impl InMemoryBundleFetcher {
    pub fn new() -> Self {
        Self {
            bundles: Mutex::new(HashMap::new()),
            fetch_count: Mutex::new(0),
        }
    }

    /// Add a bundle for a Site. Subsequent `fetch(did)` calls return
    /// a clone.
    pub fn insert(&self, did: DidUri, bundle: XSiteTrustBundle) {
        self.bundles.lock().expect("mutex").insert(did, bundle);
    }

    /// Total fetches observed across the lifetime of this fetcher.
    /// L11 observability for tests asserting BFS fetch budgets.
    pub fn fetch_count(&self) -> usize {
        *self.fetch_count.lock().expect("mutex")
    }
}

impl BundleFetcher for InMemoryBundleFetcher {
    fn fetch(
        &self,
        did: &DidUri,
    ) -> impl Future<Output = Result<XSiteTrustBundle, DiscoveryError>> + Send {
        *self.fetch_count.lock().expect("mutex") += 1;
        let bundles = self.bundles.lock().expect("mutex");
        let result = bundles.get(did).cloned().ok_or_else(|| {
            // No bundle for this DID — distinct from
            // `DiscoveryError::Http` (which is the HTTPS-only path).
            // The BFS treats this as "no edges from this Site" and
            // continues; if every trusted root yields an unknown
            // DID, the BFS terminates with TargetUnreachable.
            DiscoveryError::FetcherUnknown { did: did.clone() }
        });
        async move { result }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trust_bundle_endpoint_requires_the_site_https_origin() {
        let origin = did_web_to_url("did:web:site-a.example").unwrap();
        assert!(parse_bundle_endpoint(&origin, "https://SITE-A.example:443/bundle").is_some());
        for endpoint in [
            "http://site-a.example/bundle",
            "https://site-b.example/bundle",
            "https://site-a.example:444/bundle",
            "https://site-a.example@site-a.example/bundle",
            "https://site-a.example/bundle#",
            "https://site-a.example/\\bundle",
        ] {
            assert!(
                parse_bundle_endpoint(&origin, endpoint).is_none(),
                "{endpoint}"
            );
        }
    }
}

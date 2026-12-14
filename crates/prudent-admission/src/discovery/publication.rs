//! Bounded observations of exact credential carriers from one bundle source.

use std::{
    collections::HashSet,
    num::NonZeroUsize,
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
};

use lru::LruCache;
use prudent_core::{
    clock::TimeInterval,
    credentials::{
        x_site_trust_bundle::{MAX_BUNDLE_PAYLOAD, MAX_TCS_PER_BUNDLE, MAX_TC_BYTES},
        DidUri, XSiteTrustBundle,
    },
};
use sha2::{Digest, Sha256};

use super::{BundleFetcher, DiscoveryError};

/// Maximum allowed age in milliseconds for a publication observation.
pub const MAX_PUBLICATION_CACHE_AGE_MS: u64 = 30 * 24 * 60 * 60 * 1000;
const MAX_SITES: usize = 256;

struct ObservedPublication {
    earliest_ms: u64,
    digests: HashSet<[u8; 32]>,
}

impl ObservedPublication {
    fn contains(&self, carrier: &[u8], now: TimeInterval, age_ms: u64) -> bool {
        self.earliest_ms <= now.earliest_ms()
            && now.latest_ms() - self.earliest_ms < age_ms
            && self
                .digests
                .contains(&<[u8; 32]>::from(Sha256::digest(carrier)))
    }
}

struct SitePublication {
    latest_pull: u64,
    observed: Option<ObservedPublication>,
}

/// Publication observations stay bound to the source that supplied them.
/// Admission still verifies status, receipts and signatures independently.
pub struct PublicationCache<F> {
    source: F,
    age_ms: u64,
    next_pull: AtomicU64,
    observations: Mutex<LruCache<DidUri, SitePublication>>,
}

impl<F: BundleFetcher> PublicationCache<F> {
    pub fn new(source: F, age_ms: u64) -> Result<Self, DiscoveryError> {
        if age_ms == 0 || age_ms > MAX_PUBLICATION_CACHE_AGE_MS {
            return Err(DiscoveryError::PublicationCacheUnavailable);
        }
        Ok(Self {
            source,
            age_ms,
            next_pull: AtomicU64::new(0),
            observations: Mutex::new(LruCache::new(
                NonZeroUsize::new(MAX_SITES).unwrap_or(NonZeroUsize::MIN),
            )),
        })
    }

    pub(crate) fn source(&self) -> &F {
        &self.source
    }

    pub(crate) fn cached_match(
        &self,
        did: &DidUri,
        carrier: &[u8],
        now: TimeInterval,
    ) -> Result<bool, DiscoveryError> {
        let mut observations = self
            .observations
            .lock()
            .map_err(|_| DiscoveryError::PublicationCacheUnavailable)?;
        Ok(observations
            .get(did)
            .and_then(|site| site.observed.as_ref())
            .is_some_and(|observed| observed.contains(carrier, now, self.age_ms)))
    }

    pub(crate) fn first_missing(
        &self,
        path: &[(DidUri, Vec<u8>)],
        now: TimeInterval,
    ) -> Result<Option<usize>, DiscoveryError> {
        let observations = self
            .observations
            .lock()
            .map_err(|_| DiscoveryError::PublicationCacheUnavailable)?;
        Ok(path.iter().position(|(did, carrier)| {
            !observations
                .peek(did)
                .and_then(|site| site.observed.as_ref())
                .is_some_and(|observed| observed.contains(carrier, now, self.age_ms))
        }))
    }

    pub(crate) async fn pull(
        &self,
        did: &DidUri,
        carrier: &[u8],
        start: TimeInterval,
    ) -> Result<bool, DiscoveryError> {
        let serial = {
            let mut observations = self
                .observations
                .lock()
                .map_err(|_| DiscoveryError::PublicationCacheUnavailable)?;
            let serial = self.next_pull.fetch_add(1, Ordering::Relaxed);
            observations
                .get_or_insert_mut(did.clone(), || SitePublication {
                    latest_pull: serial,
                    observed: None,
                })
                .latest_pull = serial;
            serial
        };
        let fetched = self.source.fetch(did).await;
        let mut observations = self
            .observations
            .lock()
            .map_err(|_| DiscoveryError::PublicationCacheUnavailable)?;
        let site = observations
            .get_mut(did)
            .filter(|site| site.latest_pull == serial)
            .ok_or(DiscoveryError::PublicationCacheUnavailable)?;
        match fetched {
            Ok(bundle) if valid_bundle(&bundle, did) => {
                let matches = bundle
                    .tcs
                    .iter()
                    .any(|published| published.as_slice() == carrier);
                site.observed = Some(ObservedPublication {
                    earliest_ms: start.earliest_ms(),
                    digests: bundle
                        .tcs
                        .iter()
                        .map(|wire| Sha256::digest(wire).into())
                        .collect(),
                });
                Ok(matches)
            }
            Ok(_) => {
                site.observed = None;
                Ok(false)
            }
            Err(error) => {
                if !matches!(error, DiscoveryError::PublicationUnavailable { .. }) {
                    site.observed = None;
                }
                Err(error)
            }
        }
    }
}

pub(crate) fn bundle_matches(bundle: &XSiteTrustBundle, did: &DidUri, carrier: &[u8]) -> bool {
    valid_bundle(bundle, did)
        && bundle
            .tcs
            .iter()
            .any(|published| published.as_slice() == carrier)
}

fn valid_bundle(bundle: &XSiteTrustBundle, did: &DidUri) -> bool {
    bundle.issuer == *did
        && bundle.tcs.len() <= MAX_TCS_PER_BUNDLE
        && bundle
            .tcs
            .iter()
            .all(|carrier| carrier.len() <= MAX_TC_BYTES)
        && bundle.tcs.iter().map(Vec::len).sum::<usize>() <= MAX_BUNDLE_PAYLOAD
}

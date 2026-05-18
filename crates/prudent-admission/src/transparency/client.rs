//! `RekorClient` — HTTP shell + orchestration over the proof + cache
//! primitives.
//!
//! The client holds:
//!
//! - The Rekor V2 base URL (resolved by the verifier from the issuer
//!   Site's `did:web` `RekorV2` service entry).
//! - The `LogId` (SHA-256 of the log's public key) that every
//!   credential `InclusionProof` cross-references.
//! - The C2SP `vkey` string for `signed_note::StandardVerifier` —
//!   used to authenticate every fetched checkpoint.
//! - A shared [`STHCache`] (typically a [`super::cache::MemorySTHCache`]).
//! - A `reqwest::Client` configured for HTTPS-only fetches with a
//!   bounded body size + timeout.
//!
//! # What lives here (Phase 1A.4)
//!
//! - `verify_inclusion` — the orchestrating method that wires
//!   `check_proof_matches_sth` (against the cached STH) and
//!   `verify_inclusion_proof` (RFC 6962 math via `sigstore-merkle`).
//!   This is the synchronous, deterministic surface the verifier
//!   (1A.5) calls; it does not perform HTTP.
//! - `MAX_RESPONSE_BYTES`, `RESPONSE_TIMEOUT_SECS` — the L7 caps used
//!   when an HTTP fetch is performed (currently only the
//!   `fetch_signed_checkpoint` + `refresh_sth` paths exercise them).
//! - `fetch_signed_checkpoint` — fetch the log's latest signed
//!   checkpoint over HTTPS, verify the note signature, return a
//!   `SignedCheckpoint`. Used by the verifier when the cache is cold
//!   or stale.
//! - `refresh_sth` — convenience: fetch + advance the cache in one
//!   call, surfacing both transport and cache-monotonic errors.
//!
//! # What does NOT live here (deferred)
//!
//! - **Entry submission** (`POST /api/v2/log/entries`). The admission
//!   issuer (Phase 1B) submits credentials; the verifier reads.
//! - **Tile fetching** (`GET /tile/<L>/<N>[.p/<W>]`). The Phase-1A-
//!   gate-minimum scope trusts the API's `inclusion-proof/v2`
//!   endpoint; tile reconstruction lands when we add offline /
//!   federated verification (Phase 1D).
//! - **Consistency proof check** between cached and new STH. Phase 1D.
//! - **Witness cosignature quorum.** Phase 1D.

use prudent_core::credentials::InclusionProof;
use thiserror::Error;
use url::Url;

use super::cache::{LogId, STHCache, STHError, SignedCheckpoint};
use super::proof::{
    check_proof_matches_sth, verify_inclusion_proof, verify_signed_checkpoint, ProofError,
};

/// Maximum response body size we'll accept from the Rekor v2 API.
///
/// Inclusion-proof responses are small (a few hundred bytes);
/// log-info and signed-checkpoint responses fit in 16 KiB. We cap at
/// 64 KiB to accommodate future API growth without becoming an
/// attack surface. Applies to every body read on the HTTP path (L7).
pub const MAX_RESPONSE_BYTES: usize = 64 * 1024;

/// HTTP timeout per request (seconds). A misbehaving Rekor instance
/// shouldn't be able to stall a verifier indefinitely.
pub const RESPONSE_TIMEOUT_SECS: u64 = 10;

/// Top-level error returned by [`RekorClient`] methods.
///
/// Discriminates between transport, cryptographic, and cache failures
/// per L11 so a verifier (1A.5) can surface the right operator
/// signal: a transport failure suggests retry; a `Proof` rejection is
/// fatal for this credential; a `STH` advance rejection is a log-
/// integrity signal.
#[derive(Debug, Error)]
pub enum RekorError {
    /// `reqwest::Client::builder().build()` rejected the configuration.
    #[error("Rekor HTTP client build failed: {0}")]
    ClientBuildFailed(String),

    /// Network or HTTP-level failure (timeout, connection refused,
    /// non-2xx status, oversized body). Stringified to avoid leaking
    /// `reqwest::Error` into our public type.
    #[error("Rekor HTTP request failed: {0}")]
    Transport(String),

    /// The credential's `InclusionProof::log_id` does not match the
    /// client's pinned `LogId`. The verifier must redirect to the
    /// right Rekor instance (typically via the issuer Site's
    /// `did:web` `RekorV2` service entry).
    #[error("inclusion-proof log_id mismatch: client log {client:?} vs proof {proof:?}")]
    LogIdMismatch { client: [u8; 32], proof: [u8; 32] },

    /// No cached STH for the pinned log. The verifier must call
    /// `refresh_sth()` (or its own equivalent) before retrying.
    #[error("no cached STH available for the pinned Rekor log")]
    NoCachedSTH,

    /// The cached STH expired against the active TTL. Verifier must
    /// refresh before retrying.
    #[error("cached STH expired against TTL; refresh required")]
    STHStale,

    /// Inclusion-proof verification failed.
    #[error("inclusion-proof verification failed: {0}")]
    Proof(#[from] ProofError),

    /// STH cache rejected an advance (non-monotonic or split-view).
    #[error("STH cache rejected advance: {0}")]
    STH(#[from] STHError),
}

/// Builder for [`RekorClient`].
///
/// Kept lightweight — only the three required fields (`base_url`,
/// `log_id`, `verifier_key`) plus the shared cache. The verifier
/// owns the underlying [`reqwest::Client`] indirectly through here so
/// it can configure it once (TLS, timeout, max body size) per
/// process.
pub struct RekorClientBuilder<'a, C: STHCache> {
    base_url: Url,
    log_id: LogId,
    verifier_key: String,
    cache: &'a C,
}

impl<'a, C: STHCache> RekorClientBuilder<'a, C> {
    /// Construct a builder. The `verifier_key` is the C2SP `vkey`
    /// string the Rekor instance publishes (origin name + base64
    /// public key + key-type tag, per `signed_note` conventions).
    pub fn new(base_url: Url, log_id: LogId, verifier_key: String, cache: &'a C) -> Self {
        Self {
            base_url,
            log_id,
            verifier_key,
            cache,
        }
    }

    /// Build the client. Constructs a `reqwest::Client` with HTTPS-
    /// only, the L7 body cap, and the bounded timeout.
    pub fn build(self) -> Result<RekorClient<'a, C>, RekorError> {
        let http = reqwest::Client::builder()
            .https_only(true)
            .timeout(std::time::Duration::from_secs(RESPONSE_TIMEOUT_SECS))
            .build()
            .map_err(|e| RekorError::ClientBuildFailed(e.to_string()))?;
        Ok(RekorClient {
            base_url: self.base_url,
            log_id: self.log_id,
            verifier_key: self.verifier_key,
            cache: self.cache,
            http,
        })
    }
}

/// A Rekor v2 client bound to a single log + STH cache.
///
/// Construct via [`RekorClientBuilder::new`] / `build`. The cache
/// reference is borrowed so multiple clients (e.g., one per
/// federated log when Phase 1D lands) share the same store; today
/// the verifier holds one cache + one client.
pub struct RekorClient<'a, C: STHCache> {
    base_url: Url,
    log_id: LogId,
    verifier_key: String,
    cache: &'a C,
    #[allow(dead_code)]
    // exercised by fetch_signed_checkpoint when network paths are tested in 1A.5
    http: reqwest::Client,
}

impl<C: STHCache> RekorClient<'_, C> {
    /// The pinned `LogId` for this client.
    pub fn log_id(&self) -> &LogId {
        &self.log_id
    }

    /// The Rekor base URL for this client.
    pub fn base_url(&self) -> &Url {
        &self.base_url
    }

    /// The C2SP `vkey` string used to verify checkpoint notes.
    pub fn verifier_key(&self) -> &str {
        &self.verifier_key
    }

    /// Verify a credential's inclusion proof against the cached STH.
    ///
    /// The verifier (1A.5) calls this synchronously inside the
    /// orchestrator: no I/O happens here, so the call is deterministic
    /// under the multi-seed madsim lane.
    ///
    /// Steps (each early-exits with a discriminated [`RekorError`]
    /// per L11):
    ///
    /// 1. **log_id match.** Proof must reference the client's pinned
    ///    log. Otherwise [`RekorError::LogIdMismatch`].
    /// 2. **STH freshness.** Cache must have a non-expired entry for
    ///    the log. Otherwise [`RekorError::NoCachedSTH`] /
    ///    [`RekorError::STHStale`] (the cache itself returns `None`
    ///    in both cases; we surface a single `NoCachedSTH` since the
    ///    cache doesn't currently distinguish never-fetched from
    ///    expired — that distinction is the operator-stat path via
    ///    `cache_stats().entries`).
    /// 3. **Proof / STH cross-check.** `tree_size` and `root_hash`
    ///    must match. Otherwise
    ///    [`ProofError::CheckpointSizeMismatch`] /
    ///    [`ProofError::CheckpointRootMismatch`] (surfaced through
    ///    the `Proof` variant).
    /// 4. **RFC 6962 math.** `sigstore-merkle` reconstructs the
    ///    root; we wrap any rejection in
    ///    [`ProofError::VerificationFailed`].
    pub fn verify_inclusion(
        &self,
        leaf_hash: &[u8; 32],
        proof: &InclusionProof,
        now_secs: u64,
    ) -> Result<(), RekorError> {
        if proof.log_id != self.log_id.0 {
            return Err(RekorError::LogIdMismatch {
                client: self.log_id.0,
                proof: proof.log_id,
            });
        }
        let sth = self
            .cache
            .latest(&self.log_id, now_secs)
            .ok_or(RekorError::NoCachedSTH)?;
        check_proof_matches_sth(proof, &sth)?;
        verify_inclusion_proof(leaf_hash, proof, &sth.root_hash)?;
        Ok(())
    }

    /// Decode + signature-verify a raw checkpoint note and advance
    /// the cache.
    ///
    /// This is the synchronous half of `refresh_sth`: callers that
    /// already hold the bytes (e.g., from a wiremock test or from a
    /// disaster-mode offline mirror) use this directly.
    pub fn ingest_checkpoint(
        &self,
        note_bytes: &[u8],
        now_secs: u64,
    ) -> Result<SignedCheckpoint, RekorError> {
        let checkpoint = verify_signed_checkpoint(note_bytes, &self.verifier_key, now_secs)?;
        self.cache.advance(&self.log_id, checkpoint.clone())?;
        Ok(checkpoint)
    }

    /// Fetch the log's current signed checkpoint, verify the note
    /// signature, advance the cache. Async because it performs an
    /// HTTPS GET; deferred to verifier e2e tests in 1A.5 for
    /// integration coverage.
    ///
    /// `path` is appended to `base_url`. The Sigstore Rekor v2
    /// convention is `/api/v2/log/checkpoint`; we don't hard-code it
    /// because admission deployments may host the log at a different
    /// well-known path.
    pub async fn refresh_sth(
        &self,
        path: &str,
        now_secs: u64,
    ) -> Result<SignedCheckpoint, RekorError> {
        let url = self
            .base_url
            .join(path)
            .map_err(|e| RekorError::Transport(format!("url join: {e}")))?;
        let resp = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|e| RekorError::Transport(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(RekorError::Transport(format!(
                "non-2xx response: {}",
                resp.status()
            )));
        }
        if let Some(len) = resp.content_length() {
            if len as usize > MAX_RESPONSE_BYTES {
                return Err(RekorError::Transport(format!(
                    "response body too large: content-length {len}"
                )));
            }
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| RekorError::Transport(e.to_string()))?;
        if bytes.len() > MAX_RESPONSE_BYTES {
            return Err(RekorError::Transport(format!(
                "response body too large: {} bytes",
                bytes.len()
            )));
        }
        self.ingest_checkpoint(&bytes, now_secs)
    }

    /// Borrow the cache for callers that want to inspect stats /
    /// flip disaster mode.
    pub fn cache(&self) -> &C {
        self.cache
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transparency::cache::MemorySTHCache;
    use prudent_core::credentials::SthRef;
    use sha2::{Digest, Sha256};

    fn rfc6962_leaf(data: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update([0u8]);
        h.update(data);
        let out = h.finalize();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&out);
        arr
    }

    fn rfc6962_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update([1u8]);
        h.update(left);
        h.update(right);
        let out = h.finalize();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&out);
        arr
    }

    fn make_client<'a>(log_byte: u8, cache: &'a MemorySTHCache) -> RekorClient<'a, MemorySTHCache> {
        RekorClientBuilder::new(
            Url::parse("https://rekor.example/").unwrap(),
            LogId([log_byte; 32]),
            "test-log+abcdef00+AAAAAA".into(),
            cache,
        )
        .build()
        .expect("client builds")
    }

    fn good_sth(tree_size: u64, root_hash: [u8; 32], observed_at: u64) -> SignedCheckpoint {
        SignedCheckpoint {
            origin: "test-log".into(),
            tree_size,
            root_hash,
            note_bytes: vec![],
            observed_at,
        }
    }

    #[test]
    fn verify_inclusion_rejects_log_id_mismatch() {
        let cache = MemorySTHCache::new();
        let client = make_client(0xAA, &cache);
        let proof = InclusionProof {
            log_id: [0xBB; 32], // wrong log
            log_index: 0,
            merkle_path: vec![],
            sth_ref: SthRef {
                tree_size: 1,
                root_hash: [0u8; 32],
                timestamp: 0,
                sig: vec![],
            },
        };
        let err = client.verify_inclusion(&[0u8; 32], &proof, 0).unwrap_err();
        assert!(matches!(err, RekorError::LogIdMismatch { .. }));
    }

    #[test]
    fn verify_inclusion_rejects_when_no_cached_sth() {
        let cache = MemorySTHCache::new();
        let client = make_client(0xAA, &cache);
        let proof = InclusionProof {
            log_id: [0xAA; 32],
            log_index: 0,
            merkle_path: vec![],
            sth_ref: SthRef {
                tree_size: 1,
                root_hash: [0u8; 32],
                timestamp: 0,
                sig: vec![],
            },
        };
        let err = client.verify_inclusion(&[0u8; 32], &proof, 0).unwrap_err();
        assert!(matches!(err, RekorError::NoCachedSTH));
    }

    #[test]
    fn verify_inclusion_round_trip_two_leaves() {
        let cache = MemorySTHCache::new();
        let client = make_client(0xAA, &cache);

        let l0 = rfc6962_leaf(b"leaf-0");
        let l1 = rfc6962_leaf(b"leaf-1");
        let root = rfc6962_node(&l0, &l1);

        cache
            .advance(&LogId([0xAA; 32]), good_sth(2, root, 100))
            .unwrap();

        let proof = InclusionProof {
            log_id: [0xAA; 32],
            log_index: 0,
            merkle_path: vec![l1],
            sth_ref: SthRef {
                tree_size: 2,
                root_hash: root,
                timestamp: 0,
                sig: vec![],
            },
        };
        client.verify_inclusion(&l0, &proof, 100).expect("verifies");
    }

    #[test]
    fn verify_inclusion_surfaces_size_mismatch_against_cached_sth() {
        let cache = MemorySTHCache::new();
        let client = make_client(0xAA, &cache);

        let l0 = rfc6962_leaf(b"leaf-0");
        let l1 = rfc6962_leaf(b"leaf-1");
        let root = rfc6962_node(&l0, &l1);

        cache
            .advance(&LogId([0xAA; 32]), good_sth(10, root, 100))
            .unwrap();

        let proof = InclusionProof {
            log_id: [0xAA; 32],
            log_index: 0,
            merkle_path: vec![l1],
            sth_ref: SthRef {
                tree_size: 2, // cache says 10
                root_hash: root,
                timestamp: 0,
                sig: vec![],
            },
        };
        let err = client.verify_inclusion(&l0, &proof, 100).unwrap_err();
        assert!(matches!(
            err,
            RekorError::Proof(ProofError::CheckpointSizeMismatch { proof: 2, sth: 10 })
        ));
    }

    #[test]
    fn verify_inclusion_surfaces_root_mismatch_against_cached_sth() {
        let cache = MemorySTHCache::new();
        let client = make_client(0xAA, &cache);

        let l0 = rfc6962_leaf(b"leaf-0");
        let l1 = rfc6962_leaf(b"leaf-1");
        let root = rfc6962_node(&l0, &l1);
        let mut other_root = root;
        other_root[0] ^= 0xFF;

        cache
            .advance(&LogId([0xAA; 32]), good_sth(2, other_root, 100))
            .unwrap();

        let proof = InclusionProof {
            log_id: [0xAA; 32],
            log_index: 0,
            merkle_path: vec![l1],
            sth_ref: SthRef {
                tree_size: 2,
                root_hash: root,
                timestamp: 0,
                sig: vec![],
            },
        };
        let err = client.verify_inclusion(&l0, &proof, 100).unwrap_err();
        assert!(matches!(
            err,
            RekorError::Proof(ProofError::CheckpointRootMismatch { tree_size: 2 })
        ));
    }

    #[test]
    fn verify_inclusion_surfaces_stale_sth() {
        // Past nominal TTL with disaster mode off → cache returns
        // None → client surfaces NoCachedSTH. The "stale vs never
        // fetched" distinction is documented as cache-stats-derived
        // per the method docstring.
        let cache = MemorySTHCache::new();
        let client = make_client(0xAA, &cache);

        let l0 = rfc6962_leaf(b"leaf-0");
        cache
            .advance(&LogId([0xAA; 32]), good_sth(1, l0, 0))
            .unwrap();

        let proof = InclusionProof {
            log_id: [0xAA; 32],
            log_index: 0,
            merkle_path: vec![],
            sth_ref: SthRef {
                tree_size: 1,
                root_hash: l0,
                timestamp: 0,
                sig: vec![],
            },
        };
        let stale_time = crate::transparency::cache::NOMINAL_TTL_SECS + 10;
        let err = client
            .verify_inclusion(&l0, &proof, stale_time)
            .unwrap_err();
        assert!(matches!(err, RekorError::NoCachedSTH));
    }

    #[test]
    fn client_accessors_round_trip() {
        let cache = MemorySTHCache::new();
        let client = make_client(0xCC, &cache);
        assert_eq!(client.log_id().0, [0xCC; 32]);
        assert_eq!(client.base_url().as_str(), "https://rekor.example/");
        assert_eq!(client.verifier_key(), "test-log+abcdef00+AAAAAA");
        assert_eq!(client.cache().cache_stats().entries, 0);
    }
}

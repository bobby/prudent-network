//! `RekorClient` — HTTP shell + orchestration over the proof + cache
//! primitives.
//!
//! The client holds:
//!
//! - The Rekor V2 base URL (resolved by the verifier from the issuer
//!   Site's `did:web` `RekorV2` service entry).
//! - The full C2SP checkpoint-key `LogId` that every
//!   credential `ContentInclusion` cross-references.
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
//!   by `refresh_sth` (the only HTTP-bearing path on the client
//!   today).
//! - `ingest_checkpoint` — synchronous: signature-verify a raw
//!   checkpoint note (with optional `expected_origin` pin) and
//!   advance the cache. Used by wiremock-driven tests in 1A.5.
//! - `refresh_sth` — async: fetch + ingest in one call, with a
//!   bounded-streaming response-body cap.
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

use futures_util::StreamExt;
use prudent_core::clock::{DecisionTime, DecisionTimeError};
use prudent_core::transparency::ContentInclusion;

use thiserror::Error;
use url::Url;

use super::cache::{LogId, STHCache, STHError, STHLookup, SignedCheckpoint};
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

    /// The credential's `ContentInclusion::log_id` does not match the
    /// client's pinned `LogId`. The verifier must redirect to the
    /// right Rekor instance (typically via the issuer Site's
    /// `did:web` `RekorV2` service entry).
    #[error("inclusion-proof log_id mismatch: client log {client:?} vs proof {proof:?}")]
    LogIdMismatch { client: [u8; 32], proof: [u8; 32] },

    /// No cached STH for the pinned log — the verifier has never
    /// observed it. First-fetch path: call `refresh_sth()` before
    /// retrying.
    #[error("no cached STH available for the pinned Rekor log")]
    NoCachedSTH,
    #[error("configured checkpoint storage is unavailable")]
    STHUnavailable,

    /// The cached STH expired against the active TTL. Verifier must
    /// refresh before retrying. Distinct from `NoCachedSTH` per L11:
    /// "log connectivity recently lost" vs. "never observed."
    #[error("cached STH expired against TTL; refresh required")]
    STHStale,
    #[error("checkpoint observation time is future or its deadline overflows")]
    STHTimeInvalid,

    #[error("invalid checkpoint endpoint")]
    CheckpointEndpoint,
    #[error("checkpoint refresh clock: {0}")]
    RefreshTime(#[from] DecisionTimeError),

    /// Inclusion-proof verification failed.
    #[error("inclusion-proof verification failed: {0}")]
    Proof(#[from] ProofError),

    /// STH cache rejected an advance (non-monotonic or split-view).
    #[error("STH cache rejected advance: {0}")]
    STH(#[from] STHError),
}

/// Builder for [`RekorClient`].
///
/// A base URL, validated key/ID/origin pin, and shared checkpoint cache. The verifier
/// owns the underlying [`reqwest::Client`] indirectly through here so
/// it can configure it once (TLS, timeout, max body size) per
/// process.
pub struct RekorClientBuilder<'a, C: STHCache> {
    base_url: Url,
    pin: super::PinnedContentLog,
    cache: &'a C,
}

impl<'a, C: STHCache> RekorClientBuilder<'a, C> {
    /// The validated pin binds the full log ID to its C2SP verifier key and
    /// requires an expected checkpoint origin. Arbitrary IDs/fake keys and
    /// unpinned origins are not accepted configurations.
    pub fn new(base_url: Url, pin: super::PinnedContentLog, cache: &'a C) -> Self {
        Self {
            base_url,
            pin,
            cache,
        }
    }

    /// Build the client. Constructs a `reqwest::Client` with HTTPS-
    /// only, the L7 body cap, and the bounded timeout. Also normalises
    /// `base_url` to end in `/` so `Url::join` against a relative
    /// path doesn't silently drop the last segment of a deployment-
    /// hosted prefix (e.g., `https://logs.example/prudent`).
    pub fn build(self) -> Result<RekorClient<'a, C>, RekorError> {
        if !valid_checkpoint_url(&self.base_url) {
            return Err(RekorError::CheckpointEndpoint);
        }
        let http = checkpoint_client_builder()
            .build()
            .map_err(|e| RekorError::ClientBuildFailed(e.to_string()))?;
        Ok(RekorClient {
            base_url: normalise_base_url(self.base_url),
            log_id: self.pin.id(),
            verifier_key: self.pin.verifier_key().into(),
            expected_origin: self.pin.origin().into(),
            cache: self.cache,
            http,
        })
    }
}

fn checkpoint_client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .retry(reqwest::retry::never())
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(RESPONSE_TIMEOUT_SECS))
}

fn valid_checkpoint_url(url: &Url) -> bool {
    url.scheme() == "https"
        && url.has_host()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
}

/// Ensure the base URL's path ends in `/` so `Url::join` against a
/// relative path appends rather than replaces the last segment. A
/// deployment that publishes `https://logs.example/prudent` (no
/// trailing slash) would otherwise see `refresh_sth("checkpoint")`
/// resolve against `https://logs.example/checkpoint` instead of
/// `https://logs.example/prudent/checkpoint`.
fn normalise_base_url(mut url: Url) -> Url {
    if !url.path().ends_with('/') {
        let new_path = format!("{}/", url.path());
        url.set_path(&new_path);
    }
    url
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
    expected_origin: String,
    cache: &'a C,
    // The `reqwest::Client` is consumed exclusively by the async
    // `refresh_sth` path. The synchronous `verify_inclusion` and
    // `ingest_checkpoint` methods are deterministic / side-effect
    // free (madsim lane). Behavioural HTTP coverage lands with the
    // 1A.5 wiremock surface.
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

    /// The pinned expected `origin` field for ingested checkpoints,
    /// selected by the validated log pin.
    pub fn expected_origin(&self) -> &str {
        &self.expected_origin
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
    ///    the log. Distinguishes [`RekorError::NoCachedSTH`]
    ///    (never observed) from [`RekorError::STHStale`] (observed
    ///    but past TTL) via the cache's [`STHLookup`] surface — the
    ///    verifier surfaces "log not yet contacted" differently from
    ///    "log connectivity recently lost."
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
        proof: &ContentInclusion,
        now_secs: u64,
    ) -> Result<(), RekorError> {
        if proof.log_id != self.log_id.0 {
            return Err(RekorError::LogIdMismatch {
                client: self.log_id.0,
                proof: proof.log_id,
            });
        }
        let sth = match self.cache.lookup(&self.log_id, now_secs) {
            STHLookup::Fresh(s, _) => s,
            STHLookup::InvalidTime => return Err(RekorError::STHTimeInvalid),
            STHLookup::Stale => return Err(RekorError::STHStale),
            STHLookup::Missing => return Err(RekorError::NoCachedSTH),
            STHLookup::Unavailable => return Err(RekorError::STHUnavailable),
        };
        check_proof_matches_sth(proof, &sth)?;
        verify_inclusion_proof(leaf_hash, proof, &sth.root_hash)?;
        Ok(())
    }

    /// Decode and authenticate a raw checkpoint note, then return the
    /// currently usable cached checkpoint.
    ///
    /// This is the synchronous half of `refresh_sth`: callers that
    /// already hold the bytes (e.g., from a wiremock test or from a
    /// disaster-mode offline mirror) use this directly. The
    /// pinned `expected_origin` (if any) is forwarded to
    /// `verify_signed_checkpoint`.
    pub fn ingest_checkpoint(
        &self,
        note_bytes: &[u8],
        now_secs: u64,
    ) -> Result<SignedCheckpoint, RekorError> {
        let checkpoint = verify_signed_checkpoint(
            note_bytes,
            &self.verifier_key,
            Some(&self.expected_origin),
            now_secs,
        )?;
        self.cache.advance(&self.log_id, checkpoint)?;
        match self.cache.lookup(&self.log_id, now_secs) {
            STHLookup::Fresh(accepted, _) => Ok(accepted),
            STHLookup::Stale => Err(RekorError::STHStale),
            STHLookup::Missing => Err(RekorError::NoCachedSTH),
            STHLookup::Unavailable => Err(RekorError::STHUnavailable),
            STHLookup::InvalidTime => Err(RekorError::STHTimeInvalid),
        }
    }

    /// Fetch the log's current signed checkpoint, verify the note
    /// signature, advance the cache. Async because it performs an
    /// HTTPS GET; behavioural integration coverage lands with the
    /// 1A.5 wiremock surface.
    ///
    /// `path` is appended to `base_url`. The Sigstore Rekor v2
    /// convention is `/api/v2/checkpoint`; we don't hard-code it
    /// because admission deployments may host the log at a different
    /// well-known path. The resolved URL must use the configured origin.
    /// Observe the decision clock after the response has been read.
    ///
    /// The response body is bounded by [`MAX_RESPONSE_BYTES`] via a
    /// streaming accumulator (per L7) so an adversarial server
    /// cannot make us buffer an unbounded chunked / no-content-length
    /// response before the cap fires.
    pub async fn refresh_sth(
        &self,
        path: &str,
        time: DecisionTime,
    ) -> Result<SignedCheckpoint, RekorError> {
        let url = self
            .base_url
            .join(path)
            .map_err(|_| RekorError::CheckpointEndpoint)?;
        if !valid_checkpoint_url(&url) || url.origin() != self.base_url.origin() {
            return Err(RekorError::CheckpointEndpoint);
        }
        time.now_ms()?;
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
        // Reject early on a misbehaved server that *does* advertise a
        // body bigger than our cap, before any bytes are pulled.
        if let Some(len) = resp.content_length() {
            if len > MAX_RESPONSE_BYTES as u64 {
                return Err(RekorError::Transport(format!(
                    "response body too large: content-length {len}"
                )));
            }
        }
        // Stream-accumulate so we hit the cap before the full body is
        // ever buffered. content-length is advisory; chunked transfers
        // and lying servers are the case this guards against.
        let mut buf = Vec::with_capacity(4 * 1024);
        let mut stream = resp.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| RekorError::Transport(e.to_string()))?;
            if chunk.len() > MAX_RESPONSE_BYTES - buf.len() {
                return Err(RekorError::Transport(format!(
                    "response body too large: would exceed {MAX_RESPONSE_BYTES} bytes"
                )));
            }
            buf.extend_from_slice(&chunk);
        }
        self.ingest_checkpoint(&buf, time.now_ms()? / 1_000)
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
    use prudent_core::transparency::CheckpointRef;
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

    fn test_pin(seed: u8) -> super::super::PinnedContentLog {
        let (_, vkey) = deterministic_signed_note_key("test-log", seed);
        super::super::PinnedContentLog::new("test-log".into(), vkey).expect("valid pin")
    }

    fn make_client<'a>(log_byte: u8, cache: &'a MemorySTHCache) -> RekorClient<'a, MemorySTHCache> {
        RekorClientBuilder::new(
            Url::parse("https://rekor.example/").unwrap(),
            test_pin(log_byte),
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
        let proof = ContentInclusion {
            log_id: [0xBB; 32], // wrong log
            log_index: 0,
            merkle_path: vec![],
            checkpoint: CheckpointRef {
                tree_size: 1,
                root_hash: [0u8; 32],
            },
        };
        let err = client.verify_inclusion(&[0u8; 32], &proof, 0).unwrap_err();
        assert!(matches!(err, RekorError::LogIdMismatch { .. }));
    }

    #[test]
    fn verify_inclusion_rejects_when_no_cached_sth() {
        let cache = MemorySTHCache::new();
        let client = make_client(0xAA, &cache);
        let proof = ContentInclusion {
            log_id: test_pin(0xAA).id().0,
            log_index: 0,
            merkle_path: vec![],
            checkpoint: CheckpointRef {
                tree_size: 1,
                root_hash: [0u8; 32],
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
            .advance(&test_pin(0xAA).id(), good_sth(2, root, 100))
            .unwrap();

        let proof = ContentInclusion {
            log_id: test_pin(0xAA).id().0,
            log_index: 0,
            merkle_path: vec![l1],
            checkpoint: CheckpointRef {
                tree_size: 2,
                root_hash: root,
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
            .advance(&test_pin(0xAA).id(), good_sth(10, root, 100))
            .unwrap();

        let proof = ContentInclusion {
            log_id: test_pin(0xAA).id().0,
            log_index: 0,
            merkle_path: vec![l1],
            checkpoint: CheckpointRef {
                tree_size: 2, // cache says 10
                root_hash: root,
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
            .advance(&test_pin(0xAA).id(), good_sth(2, other_root, 100))
            .unwrap();

        let proof = ContentInclusion {
            log_id: test_pin(0xAA).id().0,
            log_index: 0,
            merkle_path: vec![l1],
            checkpoint: CheckpointRef {
                tree_size: 2,
                root_hash: root,
            },
        };
        let err = client.verify_inclusion(&l0, &proof, 100).unwrap_err();
        assert!(matches!(
            err,
            RekorError::Proof(ProofError::CheckpointRootMismatch { tree_size: 2 })
        ));
    }

    #[test]
    fn verify_inclusion_surfaces_stale_sth_distinctly_from_missing() {
        // Two arms: never-fetched → NoCachedSTH; observed-but-expired
        // → STHStale. The verifier (1A.5) drives different recovery
        // for the two (refresh-and-retry vs. first-fetch-path).
        let cache = MemorySTHCache::new();
        let client = make_client(0xAA, &cache);

        let l0 = rfc6962_leaf(b"leaf-0");
        let proof_template = ContentInclusion {
            log_id: test_pin(0xAA).id().0,
            log_index: 0,
            merkle_path: vec![],
            checkpoint: CheckpointRef {
                tree_size: 1,
                root_hash: l0,
            },
        };

        // Arm 1: never-fetched.
        let err = client
            .verify_inclusion(&l0, &proof_template, 0)
            .unwrap_err();
        assert!(matches!(err, RekorError::NoCachedSTH));

        // Arm 2: observed-but-expired.
        cache
            .advance(&test_pin(0xAA).id(), good_sth(1, l0, 0))
            .unwrap();
        let stale_time = crate::transparency::cache::NOMINAL_TTL_SECS + 10;
        let err = client
            .verify_inclusion(&l0, &proof_template, stale_time)
            .unwrap_err();
        assert!(matches!(err, RekorError::STHStale));
    }

    #[test]
    fn client_accessors_round_trip() {
        let cache = MemorySTHCache::new();
        let client = make_client(0xCC, &cache);
        assert_eq!(*client.log_id(), test_pin(0xCC).id());
        assert_eq!(client.base_url().as_str(), "https://rekor.example/");
        assert_eq!(client.verifier_key(), test_pin(0xCC).verifier_key());
        assert_eq!(client.expected_origin(), "test-log");
        assert_eq!(client.cache().cache_stats().entries, 0);
    }

    #[test]
    fn base_url_normalised_to_trailing_slash() {
        // A deployment that publishes its base URL without a trailing
        // slash would otherwise see Url::join silently drop the last
        // segment. Builder must normalise.
        let cache = MemorySTHCache::new();
        let client = RekorClientBuilder::new(
            Url::parse("https://logs.example/prudent").unwrap(),
            test_pin(0xAA),
            &cache,
        )
        .build()
        .expect("client builds");
        assert_eq!(client.base_url().as_str(), "https://logs.example/prudent/");
        let joined = client.base_url().join("checkpoint").unwrap();
        assert_eq!(joined.as_str(), "https://logs.example/prudent/checkpoint");
    }

    #[test]
    fn builder_propagates_expected_origin() {
        let cache = MemorySTHCache::new();
        let client = RekorClientBuilder::new(
            Url::parse("https://rekor.example/").unwrap(),
            super::super::PinnedContentLog::new(
                "rekor.example.com/log-1".into(),
                test_pin(0xAA).verifier_key().into(),
            )
            .expect("pin"),
            &cache,
        )
        .build()
        .expect("client builds");
        assert_eq!(client.expected_origin(), "rekor.example.com/log-1");
    }

    /// Dedicated deterministic log fixture key; no internal RNG or private-key string.
    fn deterministic_signed_note_key(
        origin: &str,
        seed: u8,
    ) -> (signed_note::Ed25519NoteSigner, String) {
        let name = signed_note::KeyName::new(origin.to_owned()).expect("valid fixture name");
        let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let vkey = signed_note::new_encoded_ed25519_verifier_key(&name, &key.verifying_key());
        (signed_note::Ed25519NoteSigner::new(name, key), vkey)
    }

    /// Build a signed checkpoint note for `origin / tree_size /
    /// root_hash` and return the wire bytes plus the matching vkey.
    fn build_signed_checkpoint(
        origin: &str,
        tree_size: u64,
        root_hash: [u8; 32],
    ) -> (Vec<u8>, String) {
        use base64::engine::general_purpose::STANDARD as BASE64;
        use base64::Engine;
        let (signer, vkey) = deterministic_signed_note_key(origin, 0x11);
        let body = format!("{origin}\n{tree_size}\n{}\n", BASE64.encode(root_hash));
        let mut note = signed_note::Note::new(body.as_bytes(), &[]).expect("note new");
        note.add_sigs(&[&signer]).expect("sign note");
        (note.to_bytes(), vkey)
    }

    #[test]
    fn ingest_checkpoint_happy_path_advances_cache() {
        let origin = "rekor.example.com/log-1";
        let root = [0x99u8; 32];
        let (note_bytes, vkey) = build_signed_checkpoint(origin, 7, root);

        let cache = MemorySTHCache::new();
        let client = RekorClientBuilder::new(
            Url::parse("https://rekor.example/").unwrap(),
            super::super::PinnedContentLog::new(origin.into(), vkey).expect("pin"),
            &cache,
        )
        .build()
        .expect("client builds");

        let sc = client
            .ingest_checkpoint(&note_bytes, 1_700_000_000)
            .expect("ingest succeeds");
        assert_eq!(sc.tree_size, 7);
        assert_eq!(sc.root_hash, root);
        // Cache should now hold the STH.
        let cached = client
            .cache()
            .latest(client.log_id(), 1_700_000_000)
            .unwrap();
        assert_eq!(cached.tree_size, 7);
    }

    #[test]
    fn repeated_signed_checkpoint_does_not_renew_authority() {
        let origin = "rekor.example.com/log-1";
        let (original, vkey) = build_signed_checkpoint(origin, 7, [0x91; 32]);
        let (advanced, _) = build_signed_checkpoint(origin, 8, [0x92; 32]);
        let cache = MemorySTHCache::new();
        let client = RekorClientBuilder::new(
            Url::parse("https://rekor.example/").unwrap(),
            super::super::PinnedContentLog::new(origin.into(), vkey).unwrap(),
            &cache,
        )
        .build()
        .unwrap();
        let now = 1_700_000_000;
        let expires = now + super::super::cache::NOMINAL_TTL_SECS;
        client.ingest_checkpoint(&original, now).unwrap();
        assert_eq!(
            client
                .ingest_checkpoint(&original, expires - 1)
                .unwrap()
                .observed_at,
            now,
        );
        assert!(matches!(
            client.ingest_checkpoint(&original, expires),
            Err(RekorError::STHStale)
        ));
        assert_eq!(
            client
                .ingest_checkpoint(&advanced, expires)
                .unwrap()
                .observed_at,
            expires
        );
    }

    #[cfg(not(madsim))]
    #[tokio::test]
    async fn refresh_rejects_a_different_endpoint_origin_before_io() {
        let cache = MemorySTHCache::new();
        let client = make_client(0xaa, &cache);
        let clock = prudent_core::clock::FixedClock::new(1_700_000_000_000);
        for path in [
            "https://other.example/checkpoint",
            "//other.example/checkpoint",
            "/checkpoint?member=example",
        ] {
            assert!(matches!(
                client.refresh_sth(path, clock.decision()).await,
                Err(RekorError::CheckpointEndpoint)
            ));
        }
        assert_eq!(cache.cache_stats().entries, 0);
    }

    #[cfg(not(madsim))]
    #[tokio::test]
    async fn refresh_observes_time_after_the_signed_https_response() {
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = listener.local_addr().unwrap();
        let key = rcgen::generate_simple_self_signed(vec![host.ip().to_string()]).unwrap();
        let root = reqwest::Certificate::from_der(key.cert.der()).unwrap();
        let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![key.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(key.signing_key.serialize_der()).into(),
        )
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
        let origin = "rekor.example.com/log-1";
        let (note, vkey) = build_signed_checkpoint(origin, 8, [0x91; 32]);
        let local_time = prudent_core::clock::FixedClock::new(1_700_000_000_000);
        let response_clock = local_time.clone();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut stream = acceptor.accept(tcp).await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                assert!(request.len() < 2048);
                request.push(stream.read_u8().await.unwrap());
            }
            assert!(request.starts_with(b"GET /checkpoint HTTP/1.1"));
            response_clock.advance(2_000);
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                note.len()
            );
            stream.write_all(head.as_bytes()).await.unwrap();
            stream.write_all(&note).await.unwrap();
            stream.shutdown().await.unwrap();
        });

        let cache = MemorySTHCache::new();
        let mut client = RekorClientBuilder::new(
            Url::parse(&format!("https://{host}/")).unwrap(),
            super::super::PinnedContentLog::new(origin.into(), vkey).unwrap(),
            &cache,
        )
        .build()
        .unwrap();
        client.http = checkpoint_client_builder()
            .tls_certs_only([root])
            .build()
            .unwrap();
        let installed = client
            .refresh_sth("checkpoint", local_time.decision())
            .await
            .unwrap();
        assert_eq!(installed.observed_at, 1_700_000_002);
        assert_eq!(
            cache
                .latest(client.log_id(), installed.observed_at)
                .unwrap()
                .tree_size,
            8
        );
        server.await.unwrap();
    }

    #[test]
    fn ingest_checkpoint_rejects_origin_mismatch() {
        let signed_origin = "rekor.example.com/log-1";
        let (note_bytes, vkey) = build_signed_checkpoint(signed_origin, 7, [0x99u8; 32]);

        let cache = MemorySTHCache::new();
        let client = RekorClientBuilder::new(
            Url::parse("https://rekor.example/").unwrap(),
            super::super::PinnedContentLog::new("rekor.example.com/log-2".into(), vkey)
                .expect("pin"),
            &cache,
        )
        // Pin a DIFFERENT origin than what the note carries.
        .build()
        .expect("client builds");

        let err = client.ingest_checkpoint(&note_bytes, 0).unwrap_err();
        assert!(matches!(
            err,
            RekorError::Proof(ProofError::CheckpointOriginMismatch { .. })
        ));
        // Cache must NOT have been advanced.
        assert_eq!(client.cache().cache_stats().entries, 0);
    }
}

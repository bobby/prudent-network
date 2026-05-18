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

use futures_util::StreamExt;
use prudent_core::credentials::InclusionProof;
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

    /// The credential's `InclusionProof::log_id` does not match the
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

    /// The cached STH expired against the active TTL. Verifier must
    /// refresh before retrying. Distinct from `NoCachedSTH` per L11:
    /// "log connectivity recently lost" vs. "never observed."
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
    expected_origin: Option<String>,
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
            expected_origin: None,
            cache,
        }
    }

    /// Pin the expected checkpoint origin. When set, every ingested
    /// checkpoint must carry exactly this `origin` field or it is
    /// rejected with [`ProofError::CheckpointOriginMismatch`] (per
    /// L11). Defends against the operator-misconfiguration case
    /// where the same C2SP `vkey` ends up bound to multiple logs.
    pub fn expected_origin(mut self, origin: impl Into<String>) -> Self {
        self.expected_origin = Some(origin.into());
        self
    }

    /// Build the client. Constructs a `reqwest::Client` with HTTPS-
    /// only, the L7 body cap, and the bounded timeout. Also normalises
    /// `base_url` to end in `/` so `Url::join` against a relative
    /// path doesn't silently drop the last segment of a deployment-
    /// hosted prefix (e.g., `https://logs.example/prudent`).
    pub fn build(self) -> Result<RekorClient<'a, C>, RekorError> {
        let http = reqwest::Client::builder()
            .https_only(true)
            .timeout(std::time::Duration::from_secs(RESPONSE_TIMEOUT_SECS))
            .build()
            .map_err(|e| RekorError::ClientBuildFailed(e.to_string()))?;
        Ok(RekorClient {
            base_url: normalise_base_url(self.base_url),
            log_id: self.log_id,
            verifier_key: self.verifier_key,
            expected_origin: self.expected_origin,
            cache: self.cache,
            http,
        })
    }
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
    expected_origin: Option<String>,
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
    /// if one was set via [`RekorClientBuilder::expected_origin`].
    pub fn expected_origin(&self) -> Option<&str> {
        self.expected_origin.as_deref()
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
        proof: &InclusionProof,
        now_secs: u64,
    ) -> Result<(), RekorError> {
        if proof.log_id != self.log_id.0 {
            return Err(RekorError::LogIdMismatch {
                client: self.log_id.0,
                proof: proof.log_id,
            });
        }
        let sth = match self.cache.lookup(&self.log_id, now_secs) {
            STHLookup::Fresh(s) => s,
            STHLookup::Stale => return Err(RekorError::STHStale),
            STHLookup::Missing => return Err(RekorError::NoCachedSTH),
        };
        check_proof_matches_sth(proof, &sth)?;
        verify_inclusion_proof(leaf_hash, proof, &sth.root_hash)?;
        Ok(())
    }

    /// Decode + signature-verify a raw checkpoint note and advance
    /// the cache.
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
            self.expected_origin.as_deref(),
            now_secs,
        )?;
        self.cache.advance(&self.log_id, checkpoint.clone())?;
        Ok(checkpoint)
    }

    /// Fetch the log's current signed checkpoint, verify the note
    /// signature, advance the cache. Async because it performs an
    /// HTTPS GET; behavioural integration coverage lands with the
    /// 1A.5 wiremock surface.
    ///
    /// `path` is appended to `base_url`. The Sigstore Rekor v2
    /// convention is `/api/v2/log/checkpoint`; we don't hard-code it
    /// because admission deployments may host the log at a different
    /// well-known path.
    ///
    /// The response body is bounded by [`MAX_RESPONSE_BYTES`] via a
    /// streaming accumulator (per L7) so an adversarial server
    /// cannot make us buffer an unbounded chunked / no-content-length
    /// response before the cap fires.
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
        // Reject early on a misbehaved server that *does* advertise a
        // body bigger than our cap, before any bytes are pulled.
        if let Some(len) = resp.content_length() {
            if len as usize > MAX_RESPONSE_BYTES {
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
            if buf.len() + chunk.len() > MAX_RESPONSE_BYTES {
                return Err(RekorError::Transport(format!(
                    "response body too large: would exceed {MAX_RESPONSE_BYTES} bytes"
                )));
            }
            buf.extend_from_slice(&chunk);
        }
        self.ingest_checkpoint(&buf, now_secs)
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
    fn verify_inclusion_surfaces_stale_sth_distinctly_from_missing() {
        // Two arms: never-fetched → NoCachedSTH; observed-but-expired
        // → STHStale. The verifier (1A.5) drives different recovery
        // for the two (refresh-and-retry vs. first-fetch-path).
        let cache = MemorySTHCache::new();
        let client = make_client(0xAA, &cache);

        let l0 = rfc6962_leaf(b"leaf-0");
        let proof_template = InclusionProof {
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

        // Arm 1: never-fetched.
        let err = client
            .verify_inclusion(&l0, &proof_template, 0)
            .unwrap_err();
        assert!(matches!(err, RekorError::NoCachedSTH));

        // Arm 2: observed-but-expired.
        cache
            .advance(&LogId([0xAA; 32]), good_sth(1, l0, 0))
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
        assert_eq!(client.log_id().0, [0xCC; 32]);
        assert_eq!(client.base_url().as_str(), "https://rekor.example/");
        assert_eq!(client.verifier_key(), "test-log+abcdef00+AAAAAA");
        assert_eq!(client.expected_origin(), None);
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
            LogId([0xAA; 32]),
            "test-log+abcdef00+AAAAAA".into(),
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
            LogId([0xAA; 32]),
            "test-log+abcdef00+AAAAAA".into(),
            &cache,
        )
        .expected_origin("rekor.example.com/log-1")
        .build()
        .expect("client builds");
        assert_eq!(client.expected_origin(), Some("rekor.example.com/log-1"));
    }

    /// Deterministic ed25519 vkey/skey pair for round-trip tests —
    /// duplicated from `proof.rs` tests so each module's test surface
    /// is self-contained. See the comment in `proof.rs::tests` for
    /// why we hand-build the C2SP strings instead of using
    /// `signed_note::generate_key` (rand_core 0.6 vs. 0.10).
    fn deterministic_signed_note_key(origin: &str, seed: u8) -> (String, String) {
        const ALG_ED25519: u8 = 1;
        use base64::engine::general_purpose::STANDARD as BASE64;
        use base64::Engine;
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let pubkey: Vec<u8> = std::iter::once(ALG_ED25519)
            .chain(signing_key.verifying_key().to_bytes())
            .collect();
        let privkey: Vec<u8> = std::iter::once(ALG_ED25519)
            .chain(signing_key.to_bytes())
            .collect();
        let id = signed_note::key_id(origin, &pubkey);
        let skey = format!(
            "PRIVATE+KEY+{}+{:08x}+{}",
            origin,
            id,
            BASE64.encode(&privkey)
        );
        let vkey = signed_note::new_ed25519_verifier_key(origin, &signing_key.verifying_key());
        (skey, vkey)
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
        let (skey, vkey) = deterministic_signed_note_key(origin, 0x11);
        let signer = signed_note::StandardSigner::new(&skey).expect("signer parses");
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
            LogId([0xAA; 32]),
            vkey,
            &cache,
        )
        .expected_origin(origin)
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
            .latest(&LogId([0xAA; 32]), 1_700_000_000)
            .unwrap();
        assert_eq!(cached.tree_size, 7);
    }

    #[test]
    fn ingest_checkpoint_rejects_origin_mismatch() {
        let signed_origin = "rekor.example.com/log-1";
        let (note_bytes, vkey) = build_signed_checkpoint(signed_origin, 7, [0x99u8; 32]);

        let cache = MemorySTHCache::new();
        let client = RekorClientBuilder::new(
            Url::parse("https://rekor.example/").unwrap(),
            LogId([0xAA; 32]),
            vkey,
            &cache,
        )
        // Pin a DIFFERENT origin than what the note carries.
        .expected_origin("rekor.example.com/log-2")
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

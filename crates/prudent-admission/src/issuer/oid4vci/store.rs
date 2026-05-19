//! Pluggable stores the OID4VCI issuer depends on:
//!
//! - [`PreAuthCodeStore`] — pre-authorized codes (10-min TTL,
//!   single-use). Keyed by the base64url-encoded 32-byte code.
//! - [`AccessTokenStore`] — bearer access tokens with c_nonce
//!   (5-min TTL, single-use). Keyed by the opaque token string.
//!
//! Production deployments back these with Redis / RocksDB for
//! daemon-style availability. The in-memory impls are good enough
//! for tests + single-Site deployments.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use prudent_core::capability::ScopeSet;
use prudent_core::credentials::{DidUri, StatusListRef};
use prudent_core::identity::PubkeyThumbprint;

/// One pre-authorized-code entry — the issuer creates this when
/// generating a `CredentialOffer` and looks it up at the /token
/// endpoint.
#[derive(Clone, Debug)]
pub struct PreAuthCodeEntry {
    /// The member's `pubkey_thumbprint` — server enforces that the
    /// keys presented at /credential hash to this value (L15 at
    /// the issuance boundary).
    pub subject_pubkey_thumbprint: PubkeyThumbprint,
    /// Capabilities the issued credential will grant. The wallet
    /// doesn't see these until the VC is issued.
    pub capabilities: ScopeSet,
    /// Optional PIN required at /token redemption.
    pub tx_code: Option<String>,
    /// `now_ms + 10 min` from offer generation.
    pub expires_at_ms: u64,
    /// Member's status-list slot — stamped into the issued VC's
    /// `status_list_ref` field.
    pub status_list_ref: StatusListRef,
    /// `valid_from` of the issued VC (typically `now_ms`).
    pub vc_valid_from_ms: u64,
    /// `valid_until` of the issued VC (typically `vc_valid_from +
    /// 1 year` per `ADMISSION.md §3.2`).
    pub vc_valid_until_ms: u64,
}

/// Trait the issuer uses to cache pre-authorized codes. Per
/// `ADMISSION.md §6.1`, codes are single-use: [`Self::take`] is
/// atomic remove-and-return so a replay finds nothing on the second
/// attempt.
pub trait PreAuthCodeStore: Send + Sync {
    /// Insert a fresh code.
    fn insert(&self, code: String, entry: PreAuthCodeEntry);
    /// Atomically lookup + remove. `None` on miss / replay.
    fn take(&self, code: &str) -> Option<PreAuthCodeEntry>;
    /// Evict entries past their TTL. Optional periodic call.
    fn evict_expired(&self, now_ms: u64);
    /// Count — operator visibility (L11).
    fn len(&self) -> usize;
    /// True when the store has no entries.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// `HashMap`-backed [`PreAuthCodeStore`].
#[derive(Clone, Debug, Default)]
pub struct InMemoryPreAuthCodeStore {
    inner: Arc<Mutex<HashMap<String, PreAuthCodeEntry>>>,
}

impl InMemoryPreAuthCodeStore {
    /// Construct empty.
    pub fn new() -> Self {
        Self::default()
    }
}

impl PreAuthCodeStore for InMemoryPreAuthCodeStore {
    fn insert(&self, code: String, entry: PreAuthCodeEntry) {
        self.inner
            .lock()
            .expect("pre-auth code store mutex poisoned")
            .insert(code, entry);
    }

    fn take(&self, code: &str) -> Option<PreAuthCodeEntry> {
        self.inner
            .lock()
            .expect("pre-auth code store mutex poisoned")
            .remove(code)
    }

    fn evict_expired(&self, now_ms: u64) {
        self.inner
            .lock()
            .expect("pre-auth code store mutex poisoned")
            .retain(|_, e| e.expires_at_ms >= now_ms);
    }

    fn len(&self) -> usize {
        self.inner
            .lock()
            .expect("pre-auth code store mutex poisoned")
            .len()
    }
}

/// One access-token entry — the issuer creates this on /token and
/// looks it up at /credential.
#[derive(Clone, Debug)]
pub struct AccessTokenEntry {
    /// `c_nonce` the wallet signs at /credential.
    pub c_nonce: String,
    /// `now_ms + 5 min` from token issuance.
    pub expires_at_ms: u64,
    /// Issuer DID — server hashes `SHA-256(c_nonce ‖ issuer_did)`
    /// and expects the proof payload to match.
    pub issuer_did: DidUri,
    /// Carries the pre-auth context the credential will be built
    /// from. The /token endpoint copies it across when redeeming
    /// the code.
    pub pre_auth: PreAuthCodeEntry,
}

/// Trait the issuer uses to cache access tokens. Same single-use
/// semantics as [`PreAuthCodeStore`] for [`Self::take`]; a non-
/// consuming [`Self::get`] is also exposed so the issuer can
/// validate-before-take (see `handle_credential_request` —
/// peek-then-take means a wallet whose proof is malformed gets to
/// retry against the same token rather than have it burned).
pub trait AccessTokenStore: Send + Sync {
    /// Insert a fresh token.
    fn insert(&self, token: String, entry: AccessTokenEntry);
    /// Non-consuming lookup. Returns a clone of the entry if present.
    fn get(&self, token: &str) -> Option<AccessTokenEntry>;
    /// Atomically lookup + remove.
    fn take(&self, token: &str) -> Option<AccessTokenEntry>;
    /// Evict expired entries.
    fn evict_expired(&self, now_ms: u64);
    /// Count — operator visibility.
    fn len(&self) -> usize;
    /// True when the store has no entries.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// `HashMap`-backed [`AccessTokenStore`].
#[derive(Clone, Debug, Default)]
pub struct InMemoryAccessTokenStore {
    inner: Arc<Mutex<HashMap<String, AccessTokenEntry>>>,
}

impl InMemoryAccessTokenStore {
    /// Construct empty.
    pub fn new() -> Self {
        Self::default()
    }
}

impl AccessTokenStore for InMemoryAccessTokenStore {
    fn insert(&self, token: String, entry: AccessTokenEntry) {
        self.inner
            .lock()
            .expect("access token store mutex poisoned")
            .insert(token, entry);
    }

    fn get(&self, token: &str) -> Option<AccessTokenEntry> {
        self.inner
            .lock()
            .expect("access token store mutex poisoned")
            .get(token)
            .cloned()
    }

    fn take(&self, token: &str) -> Option<AccessTokenEntry> {
        self.inner
            .lock()
            .expect("access token store mutex poisoned")
            .remove(token)
    }

    fn evict_expired(&self, now_ms: u64) {
        self.inner
            .lock()
            .expect("access token store mutex poisoned")
            .retain(|_, e| e.expires_at_ms >= now_ms);
    }

    fn len(&self) -> usize {
        self.inner
            .lock()
            .expect("access token store mutex poisoned")
            .len()
    }
}

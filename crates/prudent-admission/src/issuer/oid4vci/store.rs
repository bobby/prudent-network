//! Pluggable stores the OID4VCI issuer depends on:
//!
//! - [`PreAuthCodeStore`] — pre-authorized codes (10-min TTL,
//!   single-use). Keyed by the base64url-encoded 32-byte code.
//! - [`AccessTokenStore`] — bearer access tokens with c_nonce
//!   (5-min TTL, single-use). Keyed by the opaque token string.
//!
//! The provided stores are in-process implementations. A durable or
//! multi-process deployment needs atomic reservations and encrypted persistence
//! of pending signed artifacts/openings; implementing a token map alone does not
//! provide that contract. Production persistence remains an explicit gate.

use std::collections::{hash_map::Entry, HashMap};
use std::sync::{Arc, Mutex};

use prudent_core::capability::ScopeSet;
use prudent_core::credentials::{DidUri, StatusListRef};
use prudent_core::identity::PubkeyThumbprint;

pub const MAX_PENDING_ENROLLMENT_ENTRIES: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum StoreError {
    #[error("enrollment store capacity is outside the supported range")]
    Capacity,
    #[error("enrollment store is full")]
    Full,
    #[error("enrollment secret already identifies an active entry")]
    Duplicate,
}

fn insert_bounded<T>(
    entries: &mut HashMap<TokenLookupKey, T>,
    capacity: usize,
    key: &str,
    value: T,
) -> Result<(), StoreError> {
    let full = entries.len() >= capacity;
    match entries.entry(TokenLookupKey::new(key)) {
        Entry::Occupied(_) => Err(StoreError::Duplicate),
        Entry::Vacant(_) if full => Err(StoreError::Full),
        Entry::Vacant(slot) => {
            slot.insert(value);
            Ok(())
        }
    }
}

/// Opaque lookup keys keep raw bearer values out of map keys. Equality of
/// stored and presented secret-derived values is fixed-length constant time.
#[derive(Clone)]
struct TokenLookupKey([u8; 32]);
impl std::hash::Hash for TokenLookupKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        state.write(&self.0);
    }
}
impl PartialEq for TokenLookupKey {
    fn eq(&self, other: &Self) -> bool {
        use subtle::ConstantTimeEq as _;
        bool::from(self.0.ct_eq(&other.0))
    }
}
impl Eq for TokenLookupKey {}
impl TokenLookupKey {
    fn new(value: &str) -> Self {
        use sha2::{Digest as _, Sha256};
        Self(Sha256::digest(value.as_bytes()).into())
    }
}
impl std::fmt::Debug for TokenLookupKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TokenLookupKey([REDACTED])")
    }
}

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
    fn insert(&self, code: &str, entry: PreAuthCodeEntry) -> Result<(), StoreError>;
    /// Non-consuming lookup used to validate before redemption.
    fn get(&self, code: &str) -> Option<PreAuthCodeEntry>;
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
#[derive(Clone, Debug)]
pub struct InMemoryPreAuthCodeStore {
    inner: Arc<Mutex<HashMap<TokenLookupKey, PreAuthCodeEntry>>>,
    capacity: usize,
}

impl Default for InMemoryPreAuthCodeStore {
    fn default() -> Self {
        Self {
            inner: Arc::new(Mutex::new(HashMap::new())),
            capacity: MAX_PENDING_ENROLLMENT_ENTRIES,
        }
    }
}

impl InMemoryPreAuthCodeStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_capacity(capacity: usize) -> Result<Self, StoreError> {
        if !(1..=MAX_PENDING_ENROLLMENT_ENTRIES).contains(&capacity) {
            return Err(StoreError::Capacity);
        }
        Ok(Self {
            capacity,
            ..Self::default()
        })
    }
}

impl PreAuthCodeStore for InMemoryPreAuthCodeStore {
    fn get(&self, code: &str) -> Option<PreAuthCodeEntry> {
        self.inner
            .lock()
            .expect("pre-auth store mutex poisoned")
            .get(&TokenLookupKey::new(code))
            .cloned()
    }
    fn insert(&self, code: &str, entry: PreAuthCodeEntry) -> Result<(), StoreError> {
        insert_bounded(
            &mut self.inner.lock().expect("enrollment store mutex poisoned"),
            self.capacity,
            code,
            entry,
        )
    }

    fn take(&self, code: &str) -> Option<PreAuthCodeEntry> {
        self.inner
            .lock()
            .expect("pre-auth code store mutex poisoned")
            .remove(&TokenLookupKey::new(code))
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
    /// Shared retry state; get() MUST preserve this Arc, including across clones.
    /// A multi-process store must provide equivalent atomic reservation semantics.
    pub(crate) pending: Arc<tokio::sync::Mutex<Option<super::issuer::PreparedCredential>>>,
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

impl AccessTokenEntry {
    /// Identity of a single reservation, including across non-consuming reads.
    pub fn same_reservation(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.pending, &other.pending)
    }
}

/// Trait the issuer uses to cache access tokens. Same single-use
/// semantics as [`PreAuthCodeStore`] for [`Self::take`]; a non-
/// consuming [`Self::get`] is also exposed so the issuer can
/// validate-before-take (see `handle_credential_request` —
/// peek-then-take means a wallet whose proof is malformed gets to
/// retry against the same token rather than have it burned).
pub trait AccessTokenStore: Send + Sync {
    /// Insert a fresh token.
    fn insert(&self, token: &str, entry: AccessTokenEntry) -> Result<(), StoreError>;
    /// Non-consuming lookup. Returns a clone of the entry if present.
    fn get(&self, token: &str) -> Option<AccessTokenEntry>;
    /// Atomically remove only the exact reservation expected by the caller.
    fn take_current(&self, token: &str, expected: &AccessTokenEntry) -> Option<AccessTokenEntry>;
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
#[derive(Clone, Debug)]
pub struct InMemoryAccessTokenStore {
    inner: Arc<Mutex<HashMap<TokenLookupKey, AccessTokenEntry>>>,
    capacity: usize,
}

impl Default for InMemoryAccessTokenStore {
    fn default() -> Self {
        Self {
            inner: Arc::new(Mutex::new(HashMap::new())),
            capacity: MAX_PENDING_ENROLLMENT_ENTRIES,
        }
    }
}

impl InMemoryAccessTokenStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_capacity(capacity: usize) -> Result<Self, StoreError> {
        if !(1..=MAX_PENDING_ENROLLMENT_ENTRIES).contains(&capacity) {
            return Err(StoreError::Capacity);
        }
        Ok(Self {
            capacity,
            ..Self::default()
        })
    }
}

impl AccessTokenStore for InMemoryAccessTokenStore {
    fn insert(&self, token: &str, entry: AccessTokenEntry) -> Result<(), StoreError> {
        insert_bounded(
            &mut self.inner.lock().expect("enrollment store mutex poisoned"),
            self.capacity,
            token,
            entry,
        )
    }

    fn get(&self, token: &str) -> Option<AccessTokenEntry> {
        self.inner
            .lock()
            .expect("access token store mutex poisoned")
            .get(&TokenLookupKey::new(token))
            .cloned()
    }

    fn take_current(&self, token: &str, expected: &AccessTokenEntry) -> Option<AccessTokenEntry> {
        let mut entries = self
            .inner
            .lock()
            .expect("access token store mutex poisoned");
        match entries.entry(TokenLookupKey::new(token)) {
            Entry::Occupied(slot) if slot.get().same_reservation(expected) => Some(slot.remove()),
            _ => None,
        }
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

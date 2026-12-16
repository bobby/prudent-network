//! Pluggable RAC stores. Challenge lookup is non-consuming; successful
//! proof validation is followed by atomic conditional redemption (ADR-0099).
//! Full signed evidence is re-authenticated at both messages; no raw member
//! registry exists (ADR-0100). Freshness/rollback policy remains #63/#80.

use std::fmt;
use std::sync::{Arc, Mutex};

use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

use prudent_core::clock::{DecisionTime, DecisionTimeError};
use prudent_core::{
    credentials::{AdmissionAudience, DidUri, MemberCredentialDigest},
    reaffirmation::ReAffirmChallenge,
};

/// Absolute count cap, including redeemed records retained for nonce/ID
/// uniqueness. Variable-length metadata uses bounded Site identifiers.
pub const MAX_RETAINED_CHALLENGES: usize = 4096;

/// One challenge issued by the server. Secret nonce/ID material is
/// redacted in Debug and zeroized on drop, including lookup copies.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct CachedChallenge {
    /// UUIDv7 — the lookup key.
    pub challenge_id: [u8; 16],
    /// The 16-byte nonce the server generated.
    pub nonce: [u8; 16],
    /// Public scope selected by the issuer before signing the challenge.
    #[zeroize(skip)]
    pub site_did: DidUri,
    pub site_key: [u8; 32],
    #[zeroize(skip)]
    pub audience: AdmissionAudience,
    /// Server's wall-clock at issuance (epoch ms).
    pub site_timestamp_ms: u64,
    /// `site_timestamp + DEFAULT_CHALLENGE_VALIDITY_MS`.
    pub valid_until_ms: u64,
    /// The VC the member wants re-affirmed — server confirms
    /// Message 3's `vc_id` matches this to detect a member who
    /// swapped VC IDs between Message 1 and Message 3.
    pub vc_id: [u8; 16],
    pub credential_digest: MemberCredentialDigest,
    pub authority_valid_until: u64,
}

impl fmt::Debug for CachedChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachedChallenge")
            .field("site_timestamp_ms", &self.site_timestamp_ms)
            .field("valid_until_ms", &self.valid_until_ms)
            .finish_non_exhaustive()
    }
}

impl CachedChallenge {
    pub(crate) fn challenge(&self) -> ReAffirmChallenge {
        ReAffirmChallenge {
            nonce: self.nonce,
            site_timestamp: self.site_timestamp_ms,
            site_did: self.site_did.clone(),
            valid_until: self.valid_until_ms,
            challenge_id: self.challenge_id,
            vc_id: self.vc_id,
            credential_digest: self.credential_digest,
            authority_valid_until: self.authority_valid_until,
        }
    }

    fn matches(&self, other: &Self) -> bool {
        let secrets = self.challenge_id.ct_eq(&other.challenge_id)
            & self.nonce.ct_eq(&other.nonce)
            & self.vc_id.ct_eq(&other.vc_id)
            & self.credential_digest.0.ct_eq(&other.credential_digest.0);
        bool::from(secrets)
            && self.site_did == other.site_did
            && self.site_key == other.site_key
            && self.audience == other.audience
            && self.site_timestamp_ms == other.site_timestamp_ms
            && self.valid_until_ms == other.valid_until_ms
            && self.authority_valid_until == other.authority_valid_until
    }
}

/// A non-consuming view of an active challenge. Backends allocate a
/// strictly increasing revision on insertion, never wrapping or reusing it
/// during a store lifetime. A DB backend must preserve it across workers.
#[derive(Clone, Debug)]
pub struct ChallengeSnapshot {
    pub cached: CachedChallenge,
    pub revision: u64,
}

/// Every rejection is visible to callers (L11); no poisoned-lock panic or
/// implicit eviction/overwrite is part of the contract.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ChallengeStoreError {
    #[error("challenge redemption time rejected: {0}")]
    DecisionTime(#[from] DecisionTimeError),
    #[error("redemption clock precedes challenge issuance")]
    ClockBeforeChallenge,
    #[error("challenge store capacity must be in 1..={MAX_RETAINED_CHALLENGES}")]
    InvalidCapacity,
    #[error("challenge store is at capacity")]
    AtCapacity,
    #[error("challenge ID already retained")]
    DuplicateId,
    #[error("challenge nonce already retained")]
    DuplicateNonce,
    #[error("challenge validity interval is empty or reversed")]
    InvalidInterval,
    #[error("challenge store revision exhausted")]
    RevisionExhausted,
    #[error("challenge store lock poisoned")]
    Poisoned,
}

/// Bounded, exact single-use challenge state. Insert MUST reject duplicate
/// IDs/nonces (including redeemed records until expiry), without mutation.
/// Get MUST NOT consume. Redeem MUST atomically match an active snapshot's
/// revision AND all cached fields, mark redeemed, and retain its nonce/ID
/// until expiry. Errors leave previous state unchanged. Backends must bound
/// retained records and never silently evict an active record for capacity.
pub trait ChallengeStore: Send + Sync {
    fn insert(&self, cached: CachedChallenge) -> Result<(), ChallengeStoreError>;
    /// `None` if absent or already redeemed. The caller checks the time.
    fn get(
        &self,
        challenge_id: &[u8; 16],
    ) -> Result<Option<ChallengeSnapshot>, ChallengeStoreError>;
    /// `false` if already redeemed, absent, replaced, or snapshot differs.
    fn redeem(
        &self,
        snapshot: &ChallengeSnapshot,
        time: &DecisionTime,
        authority_valid_until: u64,
    ) -> Result<bool, ChallengeStoreError>;
    /// Remove records at or past expiry, returning their count. Caller
    /// supplies time; this is not a trusted-clock or rollback policy.
    fn evict_expired(&self, now_ms: u64) -> Result<usize, ChallengeStoreError>;
    /// Retained records, including redeemed tombstones (L11).
    fn len(&self) -> Result<usize, ChallengeStoreError>;

    /// True when the store has no entries — convenience for L11 stats
    /// dashboards. Default implementation in terms of `len`.
    fn is_empty(&self) -> Result<bool, ChallengeStoreError> {
        self.len().map(|len| len == 0)
    }
}

struct Record {
    snapshot: ChallengeSnapshot,
    redeemed: bool,
}

#[derive(Default)]
struct ChallengeState {
    // A bounded linear table avoids secret-key ordinary HashMap equality
    // and internally randomized hash seeds. No iteration-order dependence.
    records: Vec<Record>,
    revision: u64,
}

/// Fixed-record, bounded backend. Clones share the same state and capacity.
/// Redemption tombstones occupy capacity until explicit expiry eviction.
#[derive(Clone)]
pub struct InMemoryChallengeStore {
    inner: Arc<Mutex<ChallengeState>>,
    capacity: usize,
}

impl fmt::Debug for InMemoryChallengeStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryChallengeStore")
            .field("capacity", &self.capacity)
            .finish_non_exhaustive()
    }
}

impl Default for InMemoryChallengeStore {
    fn default() -> Self {
        Self {
            inner: Arc::new(Mutex::new(ChallengeState::default())),
            capacity: MAX_RETAINED_CHALLENGES,
        }
    }
}

impl InMemoryChallengeStore {
    /// Construct empty.
    pub fn new() -> Self {
        Self::default()
    }

    /// Use a smaller positive capacity (maximum 4,096, including tombstones).
    pub fn with_capacity(capacity: usize) -> Result<Self, ChallengeStoreError> {
        if !(1..=MAX_RETAINED_CHALLENGES).contains(&capacity) {
            return Err(ChallengeStoreError::InvalidCapacity);
        }
        Ok(Self {
            capacity,
            ..Self::default()
        })
    }
}

impl ChallengeStore for InMemoryChallengeStore {
    fn insert(&self, cached: CachedChallenge) -> Result<(), ChallengeStoreError> {
        if cached.site_timestamp_ms >= cached.valid_until_ms
            || cached.valid_until_ms > cached.authority_valid_until
        {
            return Err(ChallengeStoreError::InvalidInterval);
        }
        let mut state = self
            .inner
            .lock()
            .map_err(|_| ChallengeStoreError::Poisoned)?;
        if state
            .records
            .iter()
            .any(|r| bool::from(r.snapshot.cached.challenge_id.ct_eq(&cached.challenge_id)))
        {
            return Err(ChallengeStoreError::DuplicateId);
        }
        if state
            .records
            .iter()
            .any(|r| bool::from(r.snapshot.cached.nonce.ct_eq(&cached.nonce)))
        {
            return Err(ChallengeStoreError::DuplicateNonce);
        }
        if state.records.len() >= self.capacity {
            return Err(ChallengeStoreError::AtCapacity);
        }
        let revision = state
            .revision
            .checked_add(1)
            .ok_or(ChallengeStoreError::RevisionExhausted)?;
        state.revision = revision;
        state.records.push(Record {
            snapshot: ChallengeSnapshot { cached, revision },
            redeemed: false,
        });
        Ok(())
    }

    fn get(
        &self,
        challenge_id: &[u8; 16],
    ) -> Result<Option<ChallengeSnapshot>, ChallengeStoreError> {
        let state = self
            .inner
            .lock()
            .map_err(|_| ChallengeStoreError::Poisoned)?;
        Ok(state
            .records
            .iter()
            .find(|r| bool::from(r.snapshot.cached.challenge_id.ct_eq(challenge_id)))
            .filter(|record| !record.redeemed)
            .map(|record| record.snapshot.clone()))
    }

    fn redeem(
        &self,
        snapshot: &ChallengeSnapshot,
        time: &DecisionTime,
        authority_valid_until: u64,
    ) -> Result<bool, ChallengeStoreError> {
        let mut state = self
            .inner
            .lock()
            .map_err(|_| ChallengeStoreError::Poisoned)?;
        let Some(record) = state.records.iter_mut().find(|r| {
            bool::from(
                r.snapshot
                    .cached
                    .challenge_id
                    .ct_eq(&snapshot.cached.challenge_id),
            )
        }) else {
            return Ok(false);
        };
        if record.redeemed
            || record.snapshot.revision != snapshot.revision
            || !record.snapshot.cached.matches(&snapshot.cached)
        {
            return Ok(false);
        }
        let deadline = authority_valid_until
            .min(record.snapshot.cached.valid_until_ms)
            .min(record.snapshot.cached.authority_valid_until);
        let now = time.check_until(deadline)?;
        if now < record.snapshot.cached.site_timestamp_ms {
            return Err(ChallengeStoreError::ClockBeforeChallenge);
        }
        record.redeemed = true;
        Ok(true)
    }

    fn evict_expired(&self, now_ms: u64) -> Result<usize, ChallengeStoreError> {
        let mut state = self
            .inner
            .lock()
            .map_err(|_| ChallengeStoreError::Poisoned)?;
        let before = state.records.len();
        state
            .records
            .retain(|record| record.snapshot.cached.valid_until_ms > now_ms);
        Ok(before - state.records.len())
    }

    fn len(&self) -> Result<usize, ChallengeStoreError> {
        let state = self
            .inner
            .lock()
            .map_err(|_| ChallengeStoreError::Poisoned)?;
        Ok(state.records.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn challenge(n: u8) -> CachedChallenge {
        CachedChallenge {
            challenge_id: [n; 16],
            nonce: [n + 1; 16],
            site_did: DidUri::new("did:web:site.example").unwrap(),
            site_key: [3; 32],
            audience: AdmissionAudience::new([0x31; 32]).unwrap(),
            site_timestamp_ms: 10,
            valid_until_ms: 20,
            vc_id: [0; 16],
            credential_digest: MemberCredentialDigest([1; 32]),
            authority_valid_until: 30,
        }
    }

    #[test]
    fn challenge_revision_exhaustion_preserves_existing_state() {
        let store = InMemoryChallengeStore::new();
        store.insert(challenge(1)).unwrap();
        let original = store.get(&[1; 16]).unwrap().unwrap();
        // Fault injection at the counter boundary, not an issuance fixture.
        store.inner.lock().unwrap().revision = u64::MAX;
        assert_eq!(
            store.insert(challenge(2)),
            Err(ChallengeStoreError::RevisionExhausted)
        );
        assert_eq!(store.len().unwrap(), 1);
        assert!(store.get(&[2; 16]).unwrap().is_none());
        assert!(store
            .redeem(
                &original,
                &prudent_core::clock::FixedClock::new(10).decision(),
                u64::MAX
            )
            .unwrap());
    }

    #[test]
    fn poisoned_challenge_store_returns_errors_instead_of_panicking() {
        let store = InMemoryChallengeStore::new();
        store.insert(challenge(1)).unwrap();
        let snapshot = store.get(&[1; 16]).unwrap().unwrap();
        let result = std::panic::catch_unwind(|| {
            let _guard = store.inner.lock().unwrap();
            panic!("injected backend failure");
        });
        assert!(result.is_err());
        assert_eq!(
            store.insert(challenge(2)),
            Err(ChallengeStoreError::Poisoned)
        );
        assert!(matches!(
            store.get(&[1; 16]),
            Err(ChallengeStoreError::Poisoned)
        ));
        assert_eq!(
            store.redeem(
                &snapshot,
                &prudent_core::clock::FixedClock::new(10).decision(),
                u64::MAX
            ),
            Err(ChallengeStoreError::Poisoned)
        );
        assert_eq!(store.evict_expired(20), Err(ChallengeStoreError::Poisoned));
        assert_eq!(store.len(), Err(ChallengeStoreError::Poisoned));
        assert_eq!(store.is_empty(), Err(ChallengeStoreError::Poisoned));
    }

    #[test]
    fn empty_or_reversed_challenge_intervals_do_not_enter_the_store() {
        let store = InMemoryChallengeStore::new();
        for deadline in [9, 10] {
            let mut invalid = challenge(1);
            invalid.valid_until_ms = deadline;
            assert_eq!(
                store.insert(invalid),
                Err(ChallengeStoreError::InvalidInterval)
            );
            assert!(store.is_empty().unwrap());
        }
        store.insert(challenge(1)).unwrap();
        assert!(store
            .redeem(
                &store.get(&[1; 16]).unwrap().unwrap(),
                &prudent_core::clock::FixedClock::new(10).decision(),
                u64::MAX
            )
            .unwrap());
    }
}

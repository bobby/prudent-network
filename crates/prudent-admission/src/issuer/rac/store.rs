//! Pluggable stores the RAC server depends on:
//!
//! - [`MemberKeyStore`] (in [`super::server`]) — lookup
//!   `vc_id → (member Ed25519 pubkey, status-list ref, thumbprint)`.
//! - [`ChallengeStore`] — cache the in-flight challenges by
//!   `challenge_id` for the 5-minute window, single-use on lookup.
//!
//! Production deployments back these by Redis / RocksDB / SQLite as
//! the `MemberKeyStore` may grow to the full member roster. The
//! Phase 1B.1 in-memory impls are good enough for the test suite
//! and small single-Site deployments.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use super::server::{MemberKeyEntry, MemberKeyStore};

/// One cached challenge — `super::server::RacServer` writes these
/// on Message 1 and reads-and-removes them on Message 3.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CachedChallenge {
    /// UUIDv7 — the lookup key.
    pub challenge_id: [u8; 16],
    /// The 16-byte nonce the server generated.
    pub nonce: [u8; 16],
    /// Server's wall-clock at issuance (epoch ms).
    pub site_timestamp_ms: u64,
    /// `site_timestamp + DEFAULT_CHALLENGE_VALIDITY_MS`.
    pub valid_until_ms: u64,
    /// The VC the member wants re-affirmed — server confirms
    /// Message 3's `vc_id` matches this to detect a member who
    /// swapped VC IDs between Message 1 and Message 3.
    pub vc_id: [u8; 16],
}

/// Trait the RAC server uses to cache in-flight challenges. Per
/// `ADMISSION.md §7.2`, challenges are single-use: [`Self::take`]
/// returns AND removes the entry atomically, so a duplicate Message
/// 3 with the same `challenge_id` finds nothing on second redemption.
pub trait ChallengeStore: Send + Sync {
    /// Insert a fresh challenge.
    fn insert(&self, cached: CachedChallenge);
    /// Atomically lookup + remove. `None` if absent (never issued,
    /// already redeemed, or evicted).
    fn take(&self, challenge_id: &[u8; 16]) -> Option<CachedChallenge>;
    /// Evict entries past their `valid_until_ms`. Callers invoke
    /// periodically (e.g., from a 1-minute ticker). May be a no-op
    /// for backends that lazy-expire on lookup.
    fn evict_expired(&self, now_ms: u64);
    /// Count of currently-held challenges — operator visibility (L11).
    fn len(&self) -> usize;

    /// True when the store has no entries — convenience for L11 stats
    /// dashboards. Default implementation in terms of `len`.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// `HashMap`-backed [`ChallengeStore`] for tests + single-Site
/// deployments.
#[derive(Clone, Debug, Default)]
pub struct InMemoryChallengeStore {
    inner: Arc<Mutex<HashMap<[u8; 16], CachedChallenge>>>,
}

impl InMemoryChallengeStore {
    /// Construct empty.
    pub fn new() -> Self {
        Self::default()
    }
}

impl ChallengeStore for InMemoryChallengeStore {
    fn insert(&self, cached: CachedChallenge) {
        self.inner
            .lock()
            .expect("challenge cache mutex poisoned")
            .insert(cached.challenge_id, cached);
    }

    fn take(&self, challenge_id: &[u8; 16]) -> Option<CachedChallenge> {
        self.inner
            .lock()
            .expect("challenge cache mutex poisoned")
            .remove(challenge_id)
    }

    fn evict_expired(&self, now_ms: u64) {
        self.inner
            .lock()
            .expect("challenge cache mutex poisoned")
            .retain(|_, c| c.valid_until_ms >= now_ms);
    }

    fn len(&self) -> usize {
        self.inner
            .lock()
            .expect("challenge cache mutex poisoned")
            .len()
    }
}

/// In-memory [`MemberKeyStore`] keyed by `vc_id`. Tests insert
/// entries with [`Self::insert`]; production deployments back
/// this with their member-roster database.
#[derive(Clone, Debug, Default)]
pub struct InMemoryMemberKeyStore {
    inner: Arc<Mutex<HashMap<[u8; 16], MemberKeyEntry>>>,
}

impl InMemoryMemberKeyStore {
    /// Construct empty.
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert (or replace) an entry for `vc_id`.
    pub fn insert(&self, vc_id: [u8; 16], entry: MemberKeyEntry) {
        self.inner
            .lock()
            .expect("member key store mutex poisoned")
            .insert(vc_id, entry);
    }

    /// Remove the entry at `vc_id`. Used by tests that simulate
    /// "member's keys rotated" scenarios.
    pub fn remove(&self, vc_id: &[u8; 16]) -> Option<MemberKeyEntry> {
        self.inner
            .lock()
            .expect("member key store mutex poisoned")
            .remove(vc_id)
    }

    /// Count — operator visibility (L11).
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .expect("member key store mutex poisoned")
            .len()
    }

    /// True when the store has no entries.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl MemberKeyStore for InMemoryMemberKeyStore {
    fn lookup(&self, vc_id: &[u8; 16]) -> Option<MemberKeyEntry> {
        self.inner
            .lock()
            .expect("member key store mutex poisoned")
            .get(vc_id)
            .cloned()
    }
}

//! [`DisasterLog`] trait + [`InMemoryDisasterLog`] — local
//! append-only storage of disaster log entries.
//!
//! Each entry is paired with the [`Ed25519Envelope`] that the Site
//! root signed over the entry's canonical encoding. The trait surface
//! is intentionally narrow so a future durable implementation
//! (RocksDB, SQLite, append-only journal file) can satisfy it without
//! pulling in the rest of the issuer machinery.
//!
//! # Concurrency
//!
//! The in-memory implementation serializes all mutations behind a
//! `Mutex` so a single Site can clone the `Arc<InMemoryDisasterLog>`
//! across multiple request workers and still append entries safely.
//! Phase 1C work — when persistent storage lands — will reconsider
//! whether the trait should be `async` or remain sync.

use std::sync::Mutex;

use prudent_core::codec::cose_sign1::Ed25519Envelope;
use prudent_core::disaster::DisasterLogEntry;

/// Append-only storage of disaster log entries paired with their
/// Site-root Ed25519 envelopes.
pub trait DisasterLog: Send + Sync {
    /// Next `seq` value to assign. Returns `0` for an empty log.
    fn next_seq(&self) -> u64;

    /// Canonical-CBOR hash of the most recently appended entry, or
    /// [`DisasterLogEntry::genesis_prev_hash`] when the log is empty.
    fn last_canonical_hash(&self) -> [u8; 32];

    /// Round identifier the log is currently bookkeeping. `None`
    /// until the first `open_round` has been appended.
    fn current_round_id(&self) -> Option<[u8; 8]>;

    /// Whether the log is "open" — at least one entry, and the most
    /// recent entry is NOT a `RoundClose`. Issuance entries are only
    /// permitted on an open log.
    fn is_round_open(&self) -> bool;

    /// Append an entry. The caller is responsible for ensuring the
    /// entry's `seq`/`prev_hash`/`round_id` are coherent with the
    /// log's current state — this method does no validation beyond
    /// length-of-log bookkeeping. The issuer state machine is the
    /// usual caller and enforces the invariants.
    fn append(&self, entry: DisasterLogEntry, envelope: Ed25519Envelope);

    /// Borrow every `(entry, envelope)` pair appended to date.
    /// Returned in append order. Used by [`super::build_batch`] when
    /// the round closes and the Site is ready to submit to Rekor.
    fn snapshot(&self) -> Vec<(DisasterLogEntry, Ed25519Envelope)>;
}

/// In-memory implementation. Suitable for tests + single-process
/// deployments; production multi-process Site daemons supply a
/// durable implementation.
#[derive(Default)]
pub struct InMemoryDisasterLog {
    inner: Mutex<Vec<(DisasterLogEntry, Ed25519Envelope)>>,
}

impl InMemoryDisasterLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.inner.lock().expect("poisoned").len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.lock().expect("poisoned").is_empty()
    }
}

impl DisasterLog for InMemoryDisasterLog {
    fn next_seq(&self) -> u64 {
        self.inner.lock().expect("poisoned").len() as u64
    }

    fn last_canonical_hash(&self) -> [u8; 32] {
        let guard = self.inner.lock().expect("poisoned");
        match guard.last() {
            Some((entry, _)) => entry.canonical_hash(),
            None => DisasterLogEntry::genesis_prev_hash(),
        }
    }

    fn current_round_id(&self) -> Option<[u8; 8]> {
        let guard = self.inner.lock().expect("poisoned");
        guard.last().map(|(e, _)| e.round_id)
    }

    fn is_round_open(&self) -> bool {
        let guard = self.inner.lock().expect("poisoned");
        match guard.last() {
            Some((entry, _)) => !matches!(
                entry.entry_type,
                prudent_core::disaster::EntryType::RoundClose
            ),
            None => false,
        }
    }

    fn append(&self, entry: DisasterLogEntry, envelope: Ed25519Envelope) {
        self.inner.lock().expect("poisoned").push((entry, envelope));
    }

    fn snapshot(&self) -> Vec<(DisasterLogEntry, Ed25519Envelope)> {
        self.inner.lock().expect("poisoned").clone()
    }
}

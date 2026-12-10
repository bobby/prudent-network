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
use prudent_core::disaster::{DisasterError, DisasterLogEntry};

/// Append-only storage of disaster log entries paired with their
/// Site-root Ed25519 envelopes.
///
/// # TOCTOU note
///
/// Pre-1B.5-follow-up the trait exposed `next_seq()` /
/// `last_canonical_hash()` / `append()` as three separate methods,
/// each acquiring its own lock — a concurrent caller could observe a
/// stale `next_seq` and then double-append at the same sequence. The
/// trait now exposes [`Self::append_with_links`] as the atomic
/// append primitive: it acquires the log lock once, samples
/// next-seq + last-canonical-hash, passes them to a caller-supplied
/// closure that produces the entry + envelope, and commits the pair.
/// The three sampling methods remain on the trait for read-only
/// callers (snapshot consumers, externally-driven verifiers) but
/// MUST NOT be used to construct the next entry by hand — go through
/// `append_with_links`.
pub trait DisasterLog: Send + Sync {
    /// Next `seq` value to assign. Returns `0` for an empty log.
    /// Read-only; not safe to compose with [`Self::append`] across
    /// threads — use [`Self::append_with_links`] for that.
    fn next_seq(&self) -> u64;

    /// Canonical-CBOR hash of the most recently appended entry, or
    /// [`DisasterLogEntry::genesis_prev_hash`] when the log is empty.
    /// Read-only; same TOCTOU caveat as [`Self::next_seq`].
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
    /// log's current state — this method does no validation. Used
    /// for restoring a snapshot or in tests; the issuer state machine
    /// goes through [`Self::append_with_links`].
    fn append(&self, entry: DisasterLogEntry, envelope: Ed25519Envelope);

    /// Atomic append: read `(next_seq, last_canonical_hash)` under
    /// the log lock, pass them to `builder` (which produces the
    /// `(entry, envelope)` pair using those links), and commit the
    /// result before any other writer can observe the same `seq`.
    /// Returns the appended `seq`.
    fn append_with_links(
        &self,
        builder: &mut dyn FnMut(
            u64,
            [u8; 32],
        )
            -> Result<(DisasterLogEntry, Ed25519Envelope), DisasterError>,
    ) -> Result<u64, DisasterError>;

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

    fn append_with_links(
        &self,
        builder: &mut dyn FnMut(
            u64,
            [u8; 32],
        )
            -> Result<(DisasterLogEntry, Ed25519Envelope), DisasterError>,
    ) -> Result<u64, DisasterError> {
        // One lock acquisition spans: sample → build → commit. No
        // other writer can observe the same (next_seq,
        // last_canonical_hash) pair between sampling and commit.
        let mut guard = self.inner.lock().expect("poisoned");
        let seq = guard.len() as u64;
        let prev_hash = match guard.last() {
            Some((entry, _)) => entry.canonical_hash(),
            None => DisasterLogEntry::genesis_prev_hash(),
        };
        let (entry, envelope) = builder(seq, prev_hash)?;
        guard.push((entry, envelope));
        Ok(seq)
    }

    fn snapshot(&self) -> Vec<(DisasterLogEntry, Ed25519Envelope)> {
        self.inner.lock().expect("poisoned").clone()
    }
}

#[cfg(test)]
mod cose_atomic_tests {
    use super::*;
    #[test]
    fn failing_builder_does_not_consume_sequence_or_append() {
        let log = InMemoryDisasterLog::new();
        let before_hash = log.last_canonical_hash();
        let err = log
            .append_with_links(&mut |seq, hash| {
                assert_eq!(seq, 0);
                assert_eq!(hash, before_hash);
                Err(DisasterError::LogChainEmpty)
            })
            .expect_err("builder failure must propagate");
        assert!(matches!(err, DisasterError::LogChainEmpty));
        assert!(log.is_empty());
        assert_eq!(log.next_seq(), 0);
        assert_eq!(log.last_canonical_hash(), before_hash);
        assert_eq!(log.current_round_id(), None);
    }
}

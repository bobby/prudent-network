//! [`DisasterLog`] trait + [`InMemoryDisasterLog`] — local
//! append-only storage of disaster log entries.
//!
//! Each entry is paired with the Site root's original signed envelope.

use std::collections::BTreeMap;
use std::sync::Mutex;

use prudent_core::codec::cose_sign1::Ed25519Envelope;
use prudent_core::disaster::{DisasterLogEntry, EntryType, MAX_LOG_ENTRIES_PER_BATCH};

use super::DisasterIssuerError;

/// Builds an entry from the next sequence and the atomically sampled log head.
pub type BuildLogEntry<'a> = dyn FnMut(
        u64,
        [u8; 32],
        Option<&DisasterLogEntry>,
    ) -> Result<(DisasterLogEntry, Ed25519Envelope), DisasterIssuerError>
    + 'a;

/// Append-only storage of disaster log entries paired with their
/// Site-root Ed25519 envelopes.
///
/// The head and snapshot are observations. An append must sample and validate
/// the preceding entry inside its write transaction.
pub trait DisasterLog: Send + Sync {
    fn head(&self) -> Result<Option<DisasterLogEntry>, DisasterIssuerError>;

    /// Atomic append: read the next sequence, previous hash and entry under
    /// the log lock, pass them to `builder` (which produces the
    /// `(entry, envelope)` pair using those links), and commit the
    /// result before any other writer can observe the same `seq`. Check the
    /// round capacity and reserve each issuance ID in the same transaction.
    /// Returns the appended `seq`.
    fn append_with_links(
        &self,
        builder: &mut BuildLogEntry<'_>,
    ) -> Result<u64, DisasterIssuerError>;

    /// Read every `(entry, envelope)` pair appended to date.
    /// Returned in append order. Used by [`super::build_batch`] when
    /// the round closes and the Site is ready to submit to Rekor.
    fn snapshot(&self) -> Result<Vec<SignedLogEntry>, DisasterIssuerError>;
}

/// Process-local implementation for tests and synthetic rehearsals.
#[derive(Default)]
pub struct InMemoryDisasterLog {
    inner: Mutex<RoundLog>,
}

pub type SignedLogEntry = (DisasterLogEntry, Ed25519Envelope);

#[derive(Default)]
pub(super) struct RoundLog {
    pub(super) entries: Vec<SignedLogEntry>,
    issuance_sequences: BTreeMap<[u8; 16], u64>,
}

impl InMemoryDisasterLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.inner.lock().expect("poisoned").entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.lock().expect("poisoned").entries.is_empty()
    }
}

impl DisasterLog for InMemoryDisasterLog {
    fn head(&self) -> Result<Option<DisasterLogEntry>, DisasterIssuerError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| DisasterIssuerError::LogUnavailable)?;
        Ok(guard.entries.last().map(|(entry, _)| entry.clone()))
    }

    fn append_with_links(
        &self,
        builder: &mut BuildLogEntry<'_>,
    ) -> Result<u64, DisasterIssuerError> {
        // One lock acquisition spans: sample → build → commit. No
        // other writer can observe the same (next_seq,
        // last_canonical_hash) pair between sampling and commit.
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| DisasterIssuerError::LogUnavailable)?;
        let record = guard.build(builder)?;
        guard.push(record)
    }

    fn snapshot(&self) -> Result<Vec<SignedLogEntry>, DisasterIssuerError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| DisasterIssuerError::LogUnavailable)?;
        Ok(guard.entries.clone())
    }
}

impl RoundLog {
    pub(super) fn build(
        &self,
        builder: &mut BuildLogEntry<'_>,
    ) -> Result<SignedLogEntry, DisasterIssuerError> {
        let previous = self.entries.last().map(|(entry, _)| entry);
        let prev_hash = previous.map_or_else(
            DisasterLogEntry::genesis_prev_hash,
            DisasterLogEntry::canonical_hash,
        );
        builder(self.entries.len() as u64, prev_hash, previous)
    }

    pub(super) fn push(
        &mut self,
        (entry, envelope): SignedLogEntry,
    ) -> Result<u64, DisasterIssuerError> {
        let seq = self.entries.len() as u64;
        // A full round must still have space for the closing audit record.
        let capacity = if entry.entry_type == EntryType::RoundClose {
            MAX_LOG_ENTRIES_PER_BATCH
        } else {
            MAX_LOG_ENTRIES_PER_BATCH - 1
        };
        if self.entries.len() >= capacity {
            return Err(DisasterIssuerError::RoundCapacity);
        }
        if entry.entry_type == EntryType::Issuance {
            let id = entry.decode_issuance()?.issuance_id;
            match self.issuance_sequences.entry(id) {
                std::collections::btree_map::Entry::Occupied(prior) => {
                    return Err(DisasterIssuerError::IssuanceAlreadyRecorded {
                        sequence: *prior.get(),
                    });
                }
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(seq);
                }
            }
        }
        self.entries.push((entry, envelope));
        Ok(seq)
    }
}

#[cfg(test)]
mod cose_atomic_tests {
    use super::*;
    #[test]
    fn a_round_reserves_space_for_its_closing_record() {
        let log = InMemoryDisasterLog::new();
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x41; 32]);
        let sign = |seq, prev_hash, entry_type| -> Result<_, DisasterIssuerError> {
            Ok(prudent_core::disaster::chain::sign_entry(
                DisasterLogEntry {
                    seq,
                    prev_hash,
                    round_id: [0xAA; 8],
                    timestamp: 100,
                    roughtime_proof: vec![],
                    entry_type,
                    payload: vec![],
                },
                &key,
            )?)
        };
        // Fill just the storage used by this capacity check with a synthetic
        // record, leaving the final slot unused.
        let record = sign(
            0,
            DisasterLogEntry::genesis_prev_hash(),
            EntryType::RoundOpen,
        )
        .expect("signed fixture");
        log.inner.lock().unwrap().entries = vec![record; MAX_LOG_ENTRIES_PER_BATCH - 1];
        let boundary = log
            .head()
            .unwrap()
            .as_ref()
            .map(DisasterLogEntry::canonical_hash);
        assert!(matches!(
            log.append_with_links(&mut |seq, hash, _| sign(seq, hash, EntryType::Issuance)),
            Err(DisasterIssuerError::RoundCapacity)
        ));
        assert_eq!(
            log.head()
                .unwrap()
                .as_ref()
                .map(DisasterLogEntry::canonical_hash),
            boundary
        );
        assert_eq!(
            log.append_with_links(&mut |seq, hash, _| sign(seq, hash, EntryType::RoundClose))
                .unwrap(),
            MAX_LOG_ENTRIES_PER_BATCH as u64 - 1
        );
        assert_eq!(log.len(), MAX_LOG_ENTRIES_PER_BATCH);
    }

    #[test]
    fn failing_builder_does_not_consume_sequence_or_append() {
        let log = InMemoryDisasterLog::new();
        let before_hash = log
            .head()
            .unwrap()
            .as_ref()
            .map(DisasterLogEntry::canonical_hash);
        let err = log
            .append_with_links(&mut |seq, hash, previous| {
                assert_eq!(seq, 0);
                assert_eq!(hash, before_hash);
                assert!(previous.is_none());
                Err(DisasterIssuerError::EmptyLog)
            })
            .expect_err("builder failure must propagate");
        assert!(matches!(err, DisasterIssuerError::EmptyLog));
        assert!(log.is_empty());
        assert_eq!(log.len(), 0);
        assert_eq!(
            log.head()
                .unwrap()
                .as_ref()
                .map(DisasterLogEntry::canonical_hash),
            before_hash
        );
        assert_eq!(log.head().unwrap(), None);
    }
}

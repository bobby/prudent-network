use crate::{Bound, Error, Frame, Message, Storage};

/// Negentropy V1 reconciler.
///
/// Owns a [`Storage`] backend and drives the reconcile state machine.
/// Synchronous, sans I/O — the caller owns transport.
pub struct Reconciler<S: Storage> {
    storage: S,
    frame_size_limit: usize,
    initiated: bool,
    is_initiator: bool,
    rounds: u32,
}

/// Outcome of one reconcile step.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Outcome {
    /// Continue: send `reply` to peer; process discovered IDs.
    NeedRound {
        /// Reply message bytes.
        reply: alloc::vec::Vec<u8>,
        /// IDs the local side has that the peer lacks.
        have: alloc::vec::Vec<[u8; 32]>,
        /// IDs the local side lacks that the peer has.
        need: alloc::vec::Vec<[u8; 32]>,
    },
    /// Reconciliation complete.
    Done {
        /// IDs the local side has that the peer lacks.
        have: alloc::vec::Vec<[u8; 32]>,
        /// IDs the local side lacks that the peer has.
        need: alloc::vec::Vec<[u8; 32]>,
    },
    /// Peer cannot speak our version.
    VersionDowngrade {
        /// Peer's highest supported version.
        peer_highest: u8,
    },
}

/// Threshold below which a bucket is sent as an `IdList` instead of a
/// `Fingerprint`.
const ID_LIST_THRESHOLD: usize = 16;

/// Default number of buckets per partition level.
const BUCKET_COUNT: usize = 16;

/// Maximum rounds before giving up (DoS mitigation). 100 rounds is
/// far above the expected depth for any realistic set size.
const MAX_ROUNDS: u32 = 100;

impl<S: Storage> Reconciler<S> {
    /// Construct a new reconciler.
    ///
    /// `frame_size_limit` is 0 (unlimited) or ≥ 4096.
    pub fn new(storage: S, frame_size_limit: usize) -> Result<Self, Error> {
        if frame_size_limit != 0 && frame_size_limit < 4096 {
            return Err(Error::FrameSizeTooSmall);
        }
        if frame_size_limit > 65536 {
            return Err(Error::FrameSizeTooLarge);
        }
        Ok(Self {
            storage,
            frame_size_limit,
            initiated: false,
            is_initiator: false,
            rounds: 0,
        })
    }

    /// Construct a reconciler that is already in initiator mode.
    ///
    /// Used by multi-round callers that reconstruct the reconciler
    /// from saved state between rounds.
    pub fn for_initiator(storage: S, frame_size_limit: usize) -> Result<Self, Error> {
        let mut reconciler = Self::new(storage, frame_size_limit)?;
        reconciler.initiated = true;
        reconciler.is_initiator = true;
        Ok(reconciler)
    }

    /// Current round count.
    pub fn rounds(&self) -> u32 {
        self.rounds
    }

    /// Build the initiator's first message.
    ///
    /// Sets `is_initiator = true`.  Returns the version byte (`0x61`)
    /// followed by the initial range partition.
    pub fn initiate(&mut self) -> Result<alloc::vec::Vec<u8>, Error> {
        if self.initiated {
            return Err(Error::AlreadyInitiated);
        }
        self.initiated = true;
        self.is_initiator = true;

        let msg = self.build_initial_message()?;
        Ok(msg)
    }

    /// Process an inbound message.
    ///
    /// Returns either a reply to send (`NeedRound`), completion (`Done`),
    /// or a version downgrade response.
    pub fn reconcile(&mut self, msg: &[u8]) -> Result<Outcome, Error> {
        if !self.initiated {
            // Responder's first call — mark as started.
            self.initiated = true;
            self.is_initiator = false;
        }

        self.rounds = self.rounds.saturating_add(1);
        if self.rounds > MAX_ROUNDS {
            return Err(Error::TooManyRounds { max: MAX_ROUNDS });
        }

        let inbound = Message::decode(msg)?;
        let mut have = alloc::vec::Vec::new();
        let mut need = alloc::vec::Vec::new();
        let mut reply_ranges = alloc::vec::Vec::new();
        let mut prev_bound = Bound::new(0, &[]);

        for (bound, frame) in inbound.ranges {
            let begin = self
                .storage
                .find_lower_bound(0, self.storage.size(), &prev_bound);
            let end = self
                .storage
                .find_lower_bound(begin, self.storage.size(), &bound);

            match frame {
                Frame::Skip => {
                    // Peer agrees — nothing to do.
                }
                Frame::IdList { ids } => {
                    // Peer sent us their IDs in this range.
                    // Build a hash set of local IDs in [begin, end).
                    let mut local_ids = alloc::vec::Vec::new();
                    self.storage.iterate(begin, end, &mut |item, _| {
                        local_ids.push(item.id);
                        true
                    });

                    // IDs we have that peer doesn't = local_ids - ids
                    // IDs we need = ids - local_ids
                    //
                    // Naïve O(count²) comparison. `count` is capped at
                    // 1_000 by `OversizedIdList`, so at most ~1 M
                    // comparisons — acceptable for a single frame.
                    for local_id in &local_ids {
                        if !ids.contains(local_id) {
                            have.push(*local_id);
                        }
                    }
                    for peer_id in &ids {
                        if !local_ids.contains(peer_id) {
                            need.push(*peer_id);
                        }
                    }

                    // IdList is terminal — no reply needed for this range.
                }
                Frame::Fingerprint(peer_fp) => {
                    let local_fp = self.storage.fingerprint(begin, end);
                    if local_fp == peer_fp {
                        // Agree — reply Skip.
                        reply_ranges.push((bound.clone(), Frame::Skip));
                    } else {
                        // Disagree — sub-split into BUCKET_COUNT sub-buckets.
                        let sub_ranges = self.split_range(begin, end, &bound)?;
                        for (sub_bound, sub_frame) in sub_ranges {
                            reply_ranges.push((sub_bound, sub_frame));
                        }
                    }
                }
            }
            prev_bound = bound;
        }

        if reply_ranges.is_empty() {
            return Ok(Outcome::Done { have, need });
        }

        let reply_msg = Message {
            ranges: reply_ranges,
        };
        let reply_bytes = reply_msg.encode();

        if self.frame_size_limit != 0 && reply_bytes.len() > self.frame_size_limit {
            return Err(Error::OversizedRange {
                bytes: reply_bytes.len(),
            });
        }

        Ok(Outcome::NeedRound {
            reply: reply_bytes,
            have,
            need,
        })
    }

    /// Immutable access to the underlying storage.
    pub fn storage(&self) -> &S {
        &self.storage
    }

    /// Mutable access to the underlying storage.
    pub fn storage_mut(&mut self) -> &mut S {
        &mut self.storage
    }

    // ------------------------------------------------------------------
    // Internal helpers
    // ------------------------------------------------------------------

    fn build_initial_message(&self) -> Result<alloc::vec::Vec<u8>, Error> {
        let size = self.storage.size();
        if size == 0 {
            // Empty storage — send a single Skip with a max bound.
            let msg = Message {
                ranges: alloc::vec::Vec::from([(Bound::new(u64::MAX, &[]), Frame::Skip)]),
            };
            return Ok(msg.encode());
        }

        let mut ranges = alloc::vec::Vec::new();
        let bucket_size = size.div_ceil(BUCKET_COUNT);

        for i in 0..BUCKET_COUNT {
            let begin = i * bucket_size;
            if begin >= size {
                break;
            }
            let end = (begin + bucket_size).min(size);

            let bound = if end < size {
                let item = self.storage.get_item(end);
                Bound::new(item.timestamp, &item.id[..])
            } else {
                Bound::new(u64::MAX, &[])
            };

            let count = end - begin;
            let frame = if count <= ID_LIST_THRESHOLD {
                let mut ids = alloc::vec::Vec::with_capacity(count);
                self.storage.iterate(begin, end, &mut |item, _| {
                    ids.push(item.id);
                    true
                });
                Frame::IdList { ids }
            } else {
                Frame::Fingerprint(self.storage.fingerprint(begin, end))
            };

            ranges.push((bound, frame));
        }

        let msg = Message { ranges };
        let bytes = msg.encode();
        if self.frame_size_limit != 0 && bytes.len() > self.frame_size_limit {
            return Err(Error::OversizedRange { bytes: bytes.len() });
        }
        Ok(bytes)
    }

    fn split_range(
        &self,
        begin: usize,
        end: usize,
        upper_bound: &Bound,
    ) -> Result<alloc::vec::Vec<(Bound, Frame)>, Error> {
        let count = end - begin;
        if count == 0 {
            return Ok(alloc::vec::Vec::from([(upper_bound.clone(), Frame::Skip)]));
        }

        if count <= ID_LIST_THRESHOLD {
            let mut ids = alloc::vec::Vec::with_capacity(count);
            self.storage.iterate(begin, end, &mut |item, _| {
                ids.push(item.id);
                true
            });
            return Ok(alloc::vec::Vec::from([(
                upper_bound.clone(),
                Frame::IdList { ids },
            )]));
        }

        let mut sub_ranges = alloc::vec::Vec::new();
        let sub_bucket_size = count.div_ceil(BUCKET_COUNT);

        for i in 0..BUCKET_COUNT {
            let sub_begin = begin + i * sub_bucket_size;
            if sub_begin >= end {
                break;
            }
            let sub_end = (sub_begin + sub_bucket_size).min(end);

            let bound = if sub_end < end {
                let item = self.storage.get_item(sub_end);
                Bound::new(item.timestamp, &item.id[..])
            } else {
                upper_bound.clone()
            };

            let sub_count = sub_end - sub_begin;
            let frame = if sub_count <= ID_LIST_THRESHOLD {
                let mut ids = alloc::vec::Vec::with_capacity(sub_count);
                self.storage.iterate(sub_begin, sub_end, &mut |item, _| {
                    ids.push(item.id);
                    true
                });
                Frame::IdList { ids }
            } else {
                Frame::Fingerprint(self.storage.fingerprint(sub_begin, sub_end))
            };

            sub_ranges.push((bound, frame));
        }

        Ok(sub_ranges)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Item, VecStorage};

    #[test]
    fn empty_storage_initiate() {
        let storage = VecStorage::new();
        let mut reconciler = Reconciler::new(storage, 0).unwrap();
        let msg = reconciler.initiate().unwrap();
        assert_eq!(msg[0], 0x61);
    }

    #[test]
    fn identical_sets_converge_in_one_round() {
        let mut storage_a = VecStorage::new();
        for i in 0..100u64 {
            storage_a.insert(Item::new(i, [i as u8; 32])).unwrap();
        }
        storage_a.seal();

        let mut storage_b = VecStorage::new();
        for i in 0..100u64 {
            storage_b.insert(Item::new(i, [i as u8; 32])).unwrap();
        }
        storage_b.seal();

        let mut initiator = Reconciler::new(storage_a, 0).unwrap();
        let mut responder = Reconciler::new(storage_b, 0).unwrap();

        let msg1 = initiator.initiate().unwrap();
        let outcome1 = responder.reconcile(&msg1).unwrap();

        match outcome1 {
            Outcome::NeedRound { reply, have, need } => {
                assert!(
                    have.is_empty(),
                    "identical sets: responder should have no 'have'"
                );
                assert!(
                    need.is_empty(),
                    "identical sets: responder should have no 'need'"
                );

                let outcome2 = initiator.reconcile(&reply).unwrap();
                match outcome2 {
                    Outcome::Done { have, need } => {
                        assert!(have.is_empty());
                        assert!(need.is_empty());
                    }
                    _ => panic!("expected Done after identical-set exchange"),
                }
            }
            Outcome::Done { have, need } => {
                assert!(have.is_empty());
                assert!(need.is_empty());
            }
            _ => panic!("unexpected outcome"),
        }
    }

    #[test]
    fn divergent_sets_find_differences() {
        let mut storage_a = VecStorage::new();
        for i in 0..50u64 {
            storage_a.insert(Item::new(i, [i as u8; 32])).unwrap();
        }
        storage_a.seal();

        let mut storage_b = VecStorage::new();
        for i in 25..75u64 {
            storage_b.insert(Item::new(i, [i as u8; 32])).unwrap();
        }
        storage_b.seal();

        let mut initiator = Reconciler::new(storage_a, 0).unwrap();
        let mut responder = Reconciler::new(storage_b, 0).unwrap();

        let msg1 = initiator.initiate().unwrap();
        let mut all_have = alloc::vec::Vec::new();
        let mut all_need = alloc::vec::Vec::new();

        let mut msg = msg1;
        let mut turn = 0;
        loop {
            let outcome = if turn % 2 == 0 {
                responder.reconcile(&msg).unwrap()
            } else {
                initiator.reconcile(&msg).unwrap()
            };

            match outcome {
                Outcome::NeedRound { reply, have, need } => {
                    all_have.extend(have);
                    all_need.extend(need);
                    msg = reply;
                    turn += 1;
                    if turn > 20 {
                        panic!("reconciliation did not converge in 20 rounds");
                    }
                }
                Outcome::Done { have, need } => {
                    all_have.extend(have);
                    all_need.extend(need);
                    break;
                }
                _ => panic!("unexpected version downgrade"),
            }
        }

        // A has 0..50, B has 25..75.
        // A's have = IDs A has that B lacks = 0..25
        // A's need = IDs A lacks that B has = 50..75
        assert_eq!(all_have.len(), 25, "have count");
        assert_eq!(all_need.len(), 25, "need count");
    }

    #[test]
    fn double_initiate_fails() {
        let storage = VecStorage::new();
        let mut reconciler = Reconciler::new(storage, 0).unwrap();
        reconciler.initiate().unwrap();
        assert_eq!(reconciler.initiate(), Err(Error::AlreadyInitiated));
    }
}

//! Group-DEK epoch manager (ADR-0084 §3/§5, `PROTOCOLS.md §9.6`).
//!
//! Owns both roles of the single-distributor group-key scheme:
//!
//! - **Distributor** ([`GroupEpochManager::maybe_bump`]): on member
//!   removal, rotate to a fresh DEK at `epoch + 1`, floored by the
//!   ADR-0083 debounce (`MIN_EPOCH_BUMP_INTERVAL_MS`); on member
//!   addition, no bump (the new member gets an envelope at the current
//!   epoch). Suppressed bumps are counted, then coalesce on the next
//!   tick past the floor.
//! - **Receiver** ([`GroupEpochManager::apply_epoch`],
//!   [`GroupEpochManager::accept_epoch`]): accept a distributor
//!   envelope only when its `(generation, epoch)` is strictly greater
//!   than current; move the prior DEK into a grace slot valid for
//!   `EPOCH_GRACE_MS`; classify inbound frames as
//!   Current / Grace / AheadDrop / BehindDrop.
//!
//! u16 epoch exhaustion is a full re-establishment event
//! ([`EpochError::Exhausted`]) — never a modular wrap.

use std::collections::BTreeSet;

use zeroize::Zeroizing;

use super::error::L2ShimError;
use super::keys::{group_traffic_key, TrafficKey};
use prudent_core::identity::PubkeyThumbprint;
use prudent_core::l2::MacAddr;

/// ADR-0083 debounce floor between consecutive epoch bumps.
pub const MIN_EPOCH_BUMP_INTERVAL_MS: u64 = 1_000;

/// How long the previous epoch's DEK stays acceptable after a bump
/// (`PROTOCOLS.md §9.6`) — the propagation grace window.
pub const EPOCH_GRACE_MS: u64 = 60_000;

/// What `maybe_bump` decided this tick.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BumpDecision {
    /// No membership change; nothing to do.
    NoChange,
    /// A member was added (no removal); recipients get an envelope at
    /// the current epoch, no bump.
    AdditionOnly { epoch: u16 },
    /// A removal forced a bump to `epoch`.
    Bumped { epoch: u16 },
    /// A removal wanted a bump but the debounce floor suppressed it;
    /// it will fire on the next tick past the floor.
    Suppressed,
}

/// Classification of an inbound group frame's epoch against local
/// state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EpochAcceptance {
    /// The current epoch — decrypt with the current DEK.
    Current,
    /// The immediately-previous epoch within the grace window.
    Grace,
    /// An epoch newer than we hold (envelope not yet arrived) — drop
    /// and count; never plaintext fallback.
    AheadDrop,
    /// An epoch older than the grace window (or older than previous) —
    /// drop and count.
    BehindDrop,
}

/// Fatal epoch errors (L11).
#[derive(Debug, thiserror::Error, Eq, PartialEq)]
pub enum EpochError {
    /// u16 epoch space exhausted — the group MUST fully re-establish
    /// (new group id / fresh epoch-0 DEK), never wrap modularly.
    #[error("epoch space exhausted (u16 wrap) — full re-establishment required")]
    Exhausted,
}

/// A previous-epoch DEK held for the grace window.
struct GraceSlot {
    epoch: u16,
    dek: Zeroizing<[u8; 32]>,
    expires_at_ms: u64,
}

/// Group-DEK epoch manager. `Zeroizing` DEKs (L10).
pub struct GroupEpochManager {
    current_epoch: u16,
    current_dek: Zeroizing<[u8; 32]>,
    /// Highest `(generation, epoch)` accepted — receivers reject any
    /// envelope not strictly greater (single-distributor ordering).
    current_generation: u64,
    previous: Option<GraceSlot>,
    last_bump_ms: u64,
    suppressed_bumps: u64,
    /// Distributor-side: the membership set the current epoch was
    /// minted for.
    previous_members: BTreeSet<PubkeyThumbprint>,
    /// True once a removal has been observed but suppressed by the
    /// floor — the pending bump re-fires on the next eligible tick.
    pending_bump: bool,
}

impl GroupEpochManager {
    /// Start at epoch 0 with the supplied initial DEK and generation.
    pub fn new(initial_dek: [u8; 32], generation: u64) -> Self {
        Self {
            current_epoch: 0,
            current_dek: Zeroizing::new(initial_dek),
            current_generation: generation,
            previous: None,
            last_bump_ms: 0,
            suppressed_bumps: 0,
            previous_members: BTreeSet::new(),
            pending_bump: false,
        }
    }

    pub fn current_epoch(&self) -> u16 {
        self.current_epoch
    }

    pub fn current_generation(&self) -> u64 {
        self.current_generation
    }

    pub fn suppressed_bumps(&self) -> u64 {
        self.suppressed_bumps
    }

    /// A plaintext copy of the current DEK — the distributor needs it
    /// to seal per-recipient envelopes. Kept out of the public API
    /// surface intent by name; the copy is the caller's to zeroize
    /// (it flows straight into `seal_epoch_dek`).
    pub fn current_dek_copy(&self) -> [u8; 32] {
        *self.current_dek
    }

    /// Distributor side. Compare `members` (current admitted set) to
    /// the set the epoch was minted for and decide whether to bump.
    ///
    /// `fresh_dek` is caller-supplied (L26); it is consumed only when a
    /// bump actually fires. `generation` is the admission-state
    /// generation driving this tick — it stamps the new epoch so
    /// receivers order envelopes.
    pub fn maybe_bump(
        &mut self,
        members: &BTreeSet<PubkeyThumbprint>,
        now_ms: u64,
        generation: u64,
        fresh_dek: [u8; 32],
    ) -> Result<BumpDecision, EpochError> {
        let removed = self.previous_members.difference(members).next().is_some();
        let added = members.difference(&self.previous_members).next().is_some();
        let wants_bump = removed || self.pending_bump;

        // Refresh the membership snapshot regardless of the decision.
        self.previous_members = members.clone();

        if !wants_bump {
            return Ok(if added {
                BumpDecision::AdditionOnly {
                    epoch: self.current_epoch,
                }
            } else {
                BumpDecision::NoChange
            });
        }

        // A removal (or a previously-suppressed removal) wants a bump.
        // Apply the ADR-0083 floor.
        let floor_ok = self.last_bump_ms == 0
            || now_ms.saturating_sub(self.last_bump_ms) >= MIN_EPOCH_BUMP_INTERVAL_MS;
        if !floor_ok {
            self.pending_bump = true;
            self.suppressed_bumps = self.suppressed_bumps.saturating_add(1);
            return Ok(BumpDecision::Suppressed);
        }

        let next = self
            .current_epoch
            .checked_add(1)
            .ok_or(EpochError::Exhausted)?;
        self.rotate_to(next, generation, fresh_dek, now_ms);
        self.pending_bump = false;
        self.last_bump_ms = now_ms;
        Ok(BumpDecision::Bumped { epoch: next })
    }

    /// Move the current DEK into the grace slot and install the fresh
    /// one at `epoch`.
    fn rotate_to(&mut self, epoch: u16, generation: u64, dek: [u8; 32], now_ms: u64) {
        let old = std::mem::replace(&mut self.current_dek, Zeroizing::new(dek));
        self.previous = Some(GraceSlot {
            epoch: self.current_epoch,
            dek: old,
            expires_at_ms: now_ms.saturating_add(EPOCH_GRACE_MS),
        });
        self.current_epoch = epoch;
        self.current_generation = generation;
    }

    /// Receiver side. Apply a distributor envelope's decrypted DEK.
    /// Accept iff `(generation, epoch)` is strictly greater than the
    /// current pair (single-distributor ordering); returns whether it
    /// was applied.
    pub fn apply_epoch(&mut self, generation: u64, epoch: u16, dek: [u8; 32], now_ms: u64) -> bool {
        let strictly_greater = (generation, epoch) > (self.current_generation, self.current_epoch);
        if !strictly_greater {
            return false;
        }
        self.rotate_to(epoch, generation, dek, now_ms);
        true
    }

    /// Receiver side. Classify an inbound group frame's epoch.
    pub fn accept_epoch(&self, epoch: u16, now_ms: u64) -> EpochAcceptance {
        if epoch == self.current_epoch {
            return EpochAcceptance::Current;
        }
        if epoch > self.current_epoch {
            return EpochAcceptance::AheadDrop;
        }
        // epoch < current: acceptable only if it is the immediately-
        // previous epoch AND still inside the grace window.
        match &self.previous {
            Some(slot) if slot.epoch == epoch && now_ms < slot.expires_at_ms => {
                EpochAcceptance::Grace
            }
            _ => EpochAcceptance::BehindDrop,
        }
    }

    /// Derive the per-sender traffic key for `epoch` (Current or Grace
    /// only). Returns `None` for a dropped epoch.
    pub fn traffic_key(
        &self,
        epoch: u16,
        now_ms: u64,
        src_mac: MacAddr,
        boot_nonce: &[u8; 8],
    ) -> Result<Option<TrafficKey>, L2ShimError> {
        match self.accept_epoch(epoch, now_ms) {
            EpochAcceptance::Current => Ok(Some(group_traffic_key(
                &self.current_dek,
                src_mac,
                boot_nonce,
            )?)),
            EpochAcceptance::Grace => {
                let slot = self.previous.as_ref().expect("grace implies a slot");
                Ok(Some(group_traffic_key(&slot.dek, src_mac, boot_nonce)?))
            }
            EpochAcceptance::AheadDrop | EpochAcceptance::BehindDrop => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn thumb(b: u8) -> PubkeyThumbprint {
        PubkeyThumbprint([b; 32])
    }

    fn members(bs: &[u8]) -> BTreeSet<PubkeyThumbprint> {
        bs.iter().map(|b| thumb(*b)).collect()
    }

    #[test]
    fn addition_does_not_bump_removal_does() {
        let mut m = GroupEpochManager::new([0x00; 32], 1);
        // Establish membership {1,2}.
        let d = m
            .maybe_bump(&members(&[1, 2]), 1_000, 1, [0x01; 32])
            .unwrap();
        assert_eq!(d, BumpDecision::AdditionOnly { epoch: 0 });
        assert_eq!(m.current_epoch(), 0);

        // Add member 3 → no bump.
        let d = m
            .maybe_bump(&members(&[1, 2, 3]), 5_000, 2, [0x02; 32])
            .unwrap();
        assert_eq!(d, BumpDecision::AdditionOnly { epoch: 0 });
        assert_eq!(m.current_epoch(), 0);

        // Remove member 2 → bump to epoch 1.
        let d = m
            .maybe_bump(&members(&[1, 3]), 10_000, 3, [0x03; 32])
            .unwrap();
        assert_eq!(d, BumpDecision::Bumped { epoch: 1 });
        assert_eq!(m.current_epoch(), 1);
        assert_eq!(m.current_generation(), 3);
    }

    #[test]
    fn debounce_floor_suppresses_then_coalesces() {
        let mut m = GroupEpochManager::new([0x00; 32], 1);
        m.maybe_bump(&members(&[1, 2, 3]), 1_000, 1, [0x01; 32])
            .unwrap();
        // First removal bumps at t=1000.
        let d = m
            .maybe_bump(&members(&[1, 2]), 1_000, 2, [0x02; 32])
            .unwrap();
        assert_eq!(d, BumpDecision::Bumped { epoch: 1 });

        // Second removal 500ms later — inside the 1000ms floor → suppressed.
        let d = m.maybe_bump(&members(&[1]), 1_500, 3, [0x03; 32]).unwrap();
        assert_eq!(d, BumpDecision::Suppressed);
        assert_eq!(m.suppressed_bumps(), 1);
        assert_eq!(m.current_epoch(), 1);

        // Next tick past the floor — no further membership change, but
        // the pending bump coalesces and fires.
        let d = m.maybe_bump(&members(&[1]), 2_600, 4, [0x04; 32]).unwrap();
        assert_eq!(d, BumpDecision::Bumped { epoch: 2 });
        assert_eq!(m.current_epoch(), 2);
    }

    #[test]
    fn grace_window_accepts_previous_then_drops() {
        let mut m = GroupEpochManager::new([0x00; 32], 1);
        m.maybe_bump(&members(&[1, 2]), 1_000, 1, [0x01; 32])
            .unwrap();
        m.maybe_bump(&members(&[1]), 10_000, 2, [0x02; 32]).unwrap();
        assert_eq!(m.current_epoch(), 1);

        // Current epoch accepted.
        assert_eq!(m.accept_epoch(1, 10_100), EpochAcceptance::Current);
        // Previous epoch inside grace.
        assert_eq!(m.accept_epoch(0, 10_100), EpochAcceptance::Grace);
        // Previous epoch after grace expiry.
        assert_eq!(
            m.accept_epoch(0, 10_000 + EPOCH_GRACE_MS + 1),
            EpochAcceptance::BehindDrop
        );
        // A future epoch we don't hold → ahead-drop, never plaintext.
        assert_eq!(m.accept_epoch(2, 10_100), EpochAcceptance::AheadDrop);
    }

    #[test]
    fn receiver_rejects_non_increasing_generation_epoch() {
        let mut m = GroupEpochManager::new([0x00; 32], 5);
        // Apply a strictly-greater envelope.
        assert!(m.apply_epoch(6, 1, [0x11; 32], 1_000));
        assert_eq!(m.current_epoch(), 1);
        // Same pair → rejected.
        assert!(!m.apply_epoch(6, 1, [0x22; 32], 2_000));
        // Lower generation → rejected even with higher epoch.
        assert!(!m.apply_epoch(5, 9, [0x33; 32], 3_000));
        // Higher generation → accepted.
        assert!(m.apply_epoch(7, 2, [0x44; 32], 4_000));
        assert_eq!(m.current_epoch(), 2);
    }

    #[test]
    fn traffic_key_none_for_dropped_epochs() {
        let mut m = GroupEpochManager::new([0x00; 32], 1);
        m.maybe_bump(&members(&[1, 2]), 1_000, 1, [0x01; 32])
            .unwrap();
        m.maybe_bump(&members(&[1]), 10_000, 2, [0x02; 32]).unwrap();
        let mac = MacAddr([9; 6]);
        assert!(m.traffic_key(1, 10_100, mac, &[0; 8]).unwrap().is_some());
        assert!(m.traffic_key(0, 10_100, mac, &[0; 8]).unwrap().is_some());
        assert!(m.traffic_key(2, 10_100, mac, &[0; 8]).unwrap().is_none());
        assert!(m
            .traffic_key(0, 10_000 + EPOCH_GRACE_MS + 1, mac, &[0; 8])
            .unwrap()
            .is_none());
    }

    #[test]
    fn epoch_exhaustion_is_an_error_not_a_wrap() {
        let mut m = GroupEpochManager::new([0x00; 32], 1);
        m.current_epoch = u16::MAX;
        m.previous_members = members(&[1, 2]);
        let err = m
            .maybe_bump(&members(&[1]), 1_000, 2, [0x01; 32])
            .unwrap_err();
        assert_eq!(err, EpochError::Exhausted);
    }
}

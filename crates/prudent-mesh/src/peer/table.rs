//! Peer table — thread-safe view of every peer this node has heard
//! advertise itself (Phase 2B.2).
//!
//! Populated by [`super::super::routing::runner::TreeRunner`] from
//! inbound [`prudent_core::routing::PeerAdvertisement`]s. Consumed
//! by [`super::super::routing::forward::pick_next_hop`] for greedy +
//! snake forwarding decisions.
//!
//! The table is bounded ([`MAX_PEERS`]). Two complementary defences:
//!
//! - **Insert-time admission control.** When the table is full, an
//!   advert for a **new** thumbprint is REFUSED rather than allowed
//!   to displace an existing entry. Refreshes of already-known peers
//!   are always honoured. This prevents the flood-displacement
//!   attack: an adversary who fires `MAX_PEERS+1` fresh thumbprints
//!   in a burst stamps every entry with ~the same local `now_ms`,
//!   which would otherwise let a legitimate-but-quieter peer become
//!   the "stalest" target and be evicted.
//! - **Periodic [`PeerTable::prune_stale`] from the runner tick.** Entries
//!   older than [`STALE_PEER_AGE_MS`] (local-clock age since last
//!   refresh) are removed — bounding how long an attacker who
//!   filled the table during boot can hold the seats hostage.

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use prudent_core::identity::PubkeyThumbprint;
use prudent_core::routing::{PeerAdvertisement, TreeCoordinate};

use super::selection::{PeerCandidate, PeerTier};

/// L7 cap on the peer table size. 4096 simultaneous peers is well
/// above any single-node operational scale. On overflow, new
/// thumbprints are REFUSED (refreshes of existing entries always
/// succeed); see module docs for the admission-control rationale.
pub const MAX_PEERS: usize = 4096;

/// Entries older than this are considered stale and pruned by
/// [`PeerTable::prune_stale`]. 5 minutes ≈ 10 advertisement
/// intervals (30s each); a peer that misses 10 ticks is offline by
/// any reasonable definition.
pub const STALE_PEER_AGE_MS: u64 = 5 * 60 * 1_000;

/// One peer's entry in the table.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerEntry {
    pub tree_coord: TreeCoordinate,
    pub last_seen_ms: u64,
    pub signal_strength: Option<u8>,
    pub tier: PeerTier,
    pub neighbor_count: u32,
}

/// Discriminated outcome of [`PeerTable::update_from_advert`] (L11).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UpdateOutcome {
    /// Brand-new thumbprint; entry was inserted.
    Inserted,
    /// Existing thumbprint; entry was refreshed in place. Always
    /// honoured even when the table is at capacity.
    Refreshed,
    /// Table is full ([`MAX_PEERS`]) and the advert is for a
    /// thumbprint not already present. The caller should surface
    /// this as a metric — sustained `FullRefusedNew` indicates either
    /// operational growth past `MAX_PEERS` or a flood attempt.
    FullRefusedNew { thumb: PubkeyThumbprint },
}

/// Concurrent peer table. `Arc<RwLock<...>>` because the runner's
/// event loop writes from one task while [`super::super::routing::forward::pick_next_hop`]
/// reads from another (the future packet-forwarding path). The
/// critical sections are O(log N) BTreeMap operations.
#[derive(Debug, Default)]
pub struct PeerTable {
    inner: RwLock<BTreeMap<PubkeyThumbprint, PeerEntry>>,
}

impl PeerTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn arc() -> Arc<Self> {
        Arc::new(Self::new())
    }

    /// Outcome of [`update_from_advert`]. The discriminator makes
    /// the L7 admission-control path visible (L11): callers can
    /// surface flood-refused inserts as a metric / log rather than
    /// silently dropping them.
    ///
    /// [`update_from_advert`]: PeerTable::update_from_advert
    /// Insert / refresh an entry from a verified
    /// [`PeerAdvertisement`]. Returns an [`UpdateOutcome`] indicating
    /// whether the entry was new, an in-place refresh, or refused
    /// because the table is full and the advert is for a thumbprint
    /// not already present.
    pub fn update_from_advert(&self, adv: &PeerAdvertisement, now_ms: u64) -> UpdateOutcome {
        let thumb = PubkeyThumbprint(adv.node_pubkey_thumbprint);
        let entry = PeerEntry {
            tree_coord: adv.tree_coord.clone(),
            last_seen_ms: now_ms,
            signal_strength: None,
            tier: PeerTier::Single,
            neighbor_count: adv.neighbor_count,
        };
        let mut map = self.inner.write().expect("peer table rwlock poisoned");
        // Always honour a refresh: an already-known peer cannot be
        // bumped by an attacker (its slot is already occupied) and
        // the refresh is the legitimate path that keeps the entry
        // out of `prune_stale`'s reach.
        if let Some(existing) = map.get_mut(&thumb) {
            *existing = entry;
            return UpdateOutcome::Refreshed;
        }
        if map.len() >= MAX_PEERS {
            // L7 admission control: refuse the new thumbprint. See
            // module docs for the flood-displacement rationale.
            return UpdateOutcome::FullRefusedNew { thumb };
        }
        map.insert(thumb, entry);
        UpdateOutcome::Inserted
    }

    /// Remove a peer (e.g. on PeerDown). Returns `true` if the
    /// entry existed.
    pub fn remove(&self, thumb: PubkeyThumbprint) -> bool {
        self.inner
            .write()
            .expect("peer table rwlock poisoned")
            .remove(&thumb)
            .is_some()
    }

    /// Look up one entry. Returns `None` if the peer is unknown.
    pub fn get(&self, thumb: PubkeyThumbprint) -> Option<PeerEntry> {
        self.inner
            .read()
            .expect("peer table rwlock poisoned")
            .get(&thumb)
            .cloned()
    }

    /// Snapshot the table as a `Vec<PeerCandidate>` for forwarding
    /// decisions. Snapshotting bounds the critical section + lets
    /// the caller compute against a stable view.
    pub fn snapshot(&self) -> Vec<PeerCandidate> {
        let map = self.inner.read().expect("peer table rwlock poisoned");
        map.iter()
            .map(|(thumb, e)| PeerCandidate {
                thumb: *thumb,
                tree_coord: e.tree_coord.clone(),
                tier: e.tier,
                signal_strength: e.signal_strength,
                last_seen_ms: e.last_seen_ms,
            })
            .collect()
    }

    /// Prune entries older than [`STALE_PEER_AGE_MS`] relative to
    /// `now_ms`. Returns the number of entries removed.
    pub fn prune_stale(&self, now_ms: u64) -> usize {
        let mut map = self.inner.write().expect("peer table rwlock poisoned");
        let before = map.len();
        map.retain(|_, e| now_ms.saturating_sub(e.last_seen_ms) <= STALE_PEER_AGE_MS);
        before - map.len()
    }

    /// Number of entries (for tests + diagnostics).
    pub fn len(&self) -> usize {
        self.inner.read().expect("peer table rwlock poisoned").len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prudent_core::address::Ipv6Address;
    use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes};

    fn advert(seed: u8, root_thumb: [u8; 32], path: Vec<u16>, ms: u64) -> PeerAdvertisement {
        let (ks, _) = derive_keyset_from_seed([seed; 32]);
        let kb: KeySetBytes = (&ks).into();
        PeerAdvertisement {
            node_pubkey_thumbprint: ks.thumbprint().0,
            node_keyset: kb,
            node_address: Ipv6Address::new([0u8; 16]),
            tree_coord: TreeCoordinate {
                root_pubkey_thumbprint: root_thumb,
                root_sequence: 1,
                path,
            },
            neighbor_count: 3,
            uptime_ms: 0,
            advertised_at: ms,
        }
    }

    #[test]
    fn insert_and_lookup() {
        let t = PeerTable::new();
        let a = advert(0x10, [0xAA; 32], vec![1], 1_000);
        assert_eq!(t.update_from_advert(&a, 1_000), UpdateOutcome::Inserted);
        let thumb = PubkeyThumbprint(a.node_pubkey_thumbprint);
        let entry = t.get(thumb).expect("entry present");
        assert_eq!(entry.tree_coord.path, vec![1]);
        assert_eq!(entry.last_seen_ms, 1_000);
    }

    #[test]
    fn update_overwrites_previous() {
        let t = PeerTable::new();
        let a1 = advert(0x10, [0xAA; 32], vec![1], 1_000);
        let mut a2 = a1.clone();
        a2.tree_coord.path = vec![1, 2, 3];
        assert_eq!(t.update_from_advert(&a1, 1_000), UpdateOutcome::Inserted);
        assert_eq!(t.update_from_advert(&a2, 2_000), UpdateOutcome::Refreshed);
        let thumb = PubkeyThumbprint(a1.node_pubkey_thumbprint);
        let entry = t.get(thumb).unwrap();
        assert_eq!(entry.tree_coord.path, vec![1, 2, 3]);
        assert_eq!(entry.last_seen_ms, 2_000);
    }

    #[test]
    fn remove_clears_entry() {
        let t = PeerTable::new();
        let a = advert(0x10, [0xAA; 32], vec![1], 1_000);
        let _ = t.update_from_advert(&a, 1_000);
        let thumb = PubkeyThumbprint(a.node_pubkey_thumbprint);
        assert!(t.remove(thumb));
        assert!(t.get(thumb).is_none());
        // Second remove returns false.
        assert!(!t.remove(thumb));
    }

    #[test]
    fn snapshot_returns_all_candidates() {
        let t = PeerTable::new();
        for seed in 0x10u8..0x15 {
            let a = advert(seed, [0xAA; 32], vec![seed as u16], 1_000);
            let _ = t.update_from_advert(&a, 1_000);
        }
        let snap = t.snapshot();
        assert_eq!(snap.len(), 5);
    }

    #[test]
    fn prune_stale_evicts_old_entries() {
        let t = PeerTable::new();
        let a_old = advert(0x10, [0xAA; 32], vec![1], 1_000);
        let a_new = advert(0x20, [0xAA; 32], vec![2], 1_000_000);
        let _ = t.update_from_advert(&a_old, 1_000);
        let _ = t.update_from_advert(&a_new, 1_000_000);
        // `now_ms` is well past STALE_PEER_AGE_MS from a_old, but
        // not from a_new.
        let pruned = t.prune_stale(1_000_000);
        assert_eq!(pruned, 1);
        assert_eq!(t.len(), 1);
        assert!(t
            .get(PubkeyThumbprint(a_new.node_pubkey_thumbprint))
            .is_some());
    }

    /// Flood-displacement regression: an attacker firing MAX_PEERS+1
    /// fresh thumbprints in a burst MUST NOT evict legitimate peers
    /// that were inserted first. New thumbprints past the cap are
    /// refused; existing entries are unaffected.
    #[test]
    fn legitimate_peer_survives_flood() {
        let t = PeerTable::new();
        // 1) Insert one legitimate peer.
        let legit = advert(0xCA, [0xAA; 32], vec![1], 1_000);
        let legit_thumb = PubkeyThumbprint(legit.node_pubkey_thumbprint);
        let _ = t.update_from_advert(&legit, 1_000);
        // 2) Fill the table with MAX_PEERS-1 other thumbprints.
        for i in 0..(MAX_PEERS - 1) {
            let mut seed = [0u8; 32];
            seed[0] = ((i >> 8) & 0xFF) as u8;
            seed[1] = (i & 0xFF) as u8;
            seed[31] = 0xBB;
            let (ks, _) = prudent_core::identity::derive_keyset_from_seed(seed);
            let kb: prudent_core::identity::KeySetBytes = (&ks).into();
            let a = PeerAdvertisement {
                node_pubkey_thumbprint: ks.thumbprint().0,
                node_keyset: kb,
                node_address: prudent_core::address::Ipv6Address::new([0u8; 16]),
                tree_coord: TreeCoordinate {
                    root_pubkey_thumbprint: [0xAA; 32],
                    root_sequence: 1,
                    path: vec![1],
                },
                neighbor_count: 1,
                uptime_ms: 0,
                advertised_at: 1_100,
            };
            let _ = t.update_from_advert(&a, 1_100);
        }
        assert_eq!(t.len(), MAX_PEERS);
        // 3) Attacker fires 64 fresh thumbprints at one large now_ms.
        let mut refused = 0usize;
        for i in 0..64 {
            let mut seed = [0xFFu8; 32];
            seed[30] = 0xAA;
            seed[31] = i as u8;
            let (ks, _) = prudent_core::identity::derive_keyset_from_seed(seed);
            let kb: prudent_core::identity::KeySetBytes = (&ks).into();
            let attacker_thumb = ks.thumbprint();
            if attacker_thumb == legit_thumb {
                continue;
            }
            let a = PeerAdvertisement {
                node_pubkey_thumbprint: attacker_thumb.0,
                node_keyset: kb,
                node_address: prudent_core::address::Ipv6Address::new([0u8; 16]),
                tree_coord: TreeCoordinate {
                    root_pubkey_thumbprint: [0xCC; 32],
                    root_sequence: 1,
                    path: vec![],
                },
                neighbor_count: 1,
                uptime_ms: 0,
                advertised_at: 1_000_000,
            };
            match t.update_from_advert(&a, 1_000_000) {
                UpdateOutcome::FullRefusedNew { .. } => refused += 1,
                UpdateOutcome::Refreshed => {} // pre-existing
                UpdateOutcome::Inserted => {
                    panic!("attacker should not displace legitimate entries")
                }
            }
        }
        assert!(refused >= 1, "expected at least one FullRefusedNew");
        // 4) The legitimate peer is still there.
        assert!(
            t.get(legit_thumb).is_some(),
            "legitimate peer was evicted by attacker flood",
        );
    }
}

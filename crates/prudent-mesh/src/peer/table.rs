//! Peer table — thread-safe view of every peer this node has heard
//! advertise itself (Phase 2B.2).
//!
//! Populated by [`super::super::routing::runner::TreeRunner`] from
//! inbound [`prudent_core::routing::PeerAdvertisement`]s. Consumed
//! by [`super::super::routing::forward::pick_next_hop`] for greedy +
//! snake forwarding decisions.
//!
//! The table is bounded ([`MAX_PEERS`]) — on overflow, the staleest
//! entry is evicted. Staleness is also pruned periodically by the
//! runner (entries older than [`STALE_PEER_AGE_MS`] are removed; a
//! peer that stops advertising for >5 minutes is effectively
//! unreachable for routing purposes).

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use prudent_core::identity::PubkeyThumbprint;
use prudent_core::routing::{PeerAdvertisement, TreeCoordinate};

use super::selection::{PeerCandidate, PeerTier};

/// L7 cap on the peer table size. 4096 simultaneous peers is well
/// above any single-node operational scale; on overflow the
/// staleest entry is evicted (a flooding attacker cannot displace
/// known-good live peers).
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

    /// Insert / update an entry from a verified [`PeerAdvertisement`].
    /// On overflow ([`MAX_PEERS`] reached) evicts the staleest
    /// entry (smallest `last_seen_ms`).
    pub fn update_from_advert(&self, adv: &PeerAdvertisement, now_ms: u64) {
        let thumb = PubkeyThumbprint(adv.node_pubkey_thumbprint);
        let entry = PeerEntry {
            tree_coord: adv.tree_coord.clone(),
            last_seen_ms: now_ms,
            signal_strength: None,
            tier: PeerTier::Single,
            neighbor_count: adv.neighbor_count,
        };
        let mut map = self.inner.write().expect("peer table rwlock poisoned");
        map.insert(thumb, entry);
        if map.len() > MAX_PEERS {
            // Evict the staleest entry.
            if let Some((&stalest_thumb, _)) = map
                .iter()
                .min_by_key(|(_, e)| e.last_seen_ms)
                .map(|(t, e)| (t, e.clone()))
                .as_ref()
                .map(|(t, e)| (*t, e.clone()))
                .as_ref()
            {
                map.remove(&stalest_thumb);
            }
        }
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
        t.update_from_advert(&a, 1_000);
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
        t.update_from_advert(&a1, 1_000);
        t.update_from_advert(&a2, 2_000);
        let thumb = PubkeyThumbprint(a1.node_pubkey_thumbprint);
        let entry = t.get(thumb).unwrap();
        assert_eq!(entry.tree_coord.path, vec![1, 2, 3]);
        assert_eq!(entry.last_seen_ms, 2_000);
    }

    #[test]
    fn remove_clears_entry() {
        let t = PeerTable::new();
        let a = advert(0x10, [0xAA; 32], vec![1], 1_000);
        t.update_from_advert(&a, 1_000);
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
            t.update_from_advert(&a, 1_000);
        }
        let snap = t.snapshot();
        assert_eq!(snap.len(), 5);
    }

    #[test]
    fn prune_stale_evicts_old_entries() {
        let t = PeerTable::new();
        let a_old = advert(0x10, [0xAA; 32], vec![1], 1_000);
        let a_new = advert(0x20, [0xAA; 32], vec![2], 1_000_000);
        t.update_from_advert(&a_old, 1_000);
        t.update_from_advert(&a_new, 1_000_000);
        // `now_ms` is well past STALE_PEER_AGE_MS from a_old, but
        // not from a_new.
        let pruned = t.prune_stale(1_000_000);
        assert_eq!(pruned, 1);
        assert_eq!(t.len(), 1);
        assert!(t
            .get(PubkeyThumbprint(a_new.node_pubkey_thumbprint))
            .is_some());
    }
}

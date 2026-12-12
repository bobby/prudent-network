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

use prudent_core::address::Ipv6Address;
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
    /// Phase 2C.1 (ADR-0048): the peer's mesh IPv6 address (as
    /// declared in its `PeerAdvertisement.node_address`). Cached
    /// here so the address-to-thumbprint reverse lookup
    /// ([`PeerTable::find_by_address`]) is O(log N) instead of
    /// O(N) over the table.
    pub node_address: Ipv6Address,
    /// ADR-0077: the peer most recently advertised `is_gateway = true`.
    /// Set from the (hybrid-signature-covered) advert field, then
    /// optionally downgraded by the admission-trust gate. Read by the
    /// forwarder to route non-member destinations toward a gateway.
    pub is_gateway: bool,
    /// M5 (scoped federation adverts): the peer-network prefixes this
    /// peer most recently advertised it can reach across a federation
    /// boundary. Set from the (hybrid-signature-covered) advert field,
    /// then optionally cleared by the admission-trust gate (a peer whose
    /// VC lacks `mesh.federation` has the claim stripped at ingest).
    /// Read by the forwarder to route a non-member destination that
    /// falls inside one of the prefixes toward this peer. Bounded per
    /// advert by `MAX_FEDERATED_PREFIXES` (L7); across the table by
    /// [`MAX_PEERS`].
    pub federated_prefixes: Vec<prudent_core::address::Ipv6Prefix>,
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

/// Actual cached claims removed by a current verified role decision.
#[cfg(feature = "admission-trust")]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct WithdrawnRoles {
    pub(crate) gateway: bool,
    pub(crate) federation: bool,
}

/// Concurrent peer table. `Arc<RwLock<...>>` because the runner's
/// event loop writes from one task while
/// [`super::super::routing::forward::pick_next_hop`] reads from
/// another (the future packet-forwarding path). The critical
/// sections are O(log N) BTreeMap operations.
///
/// Phase 2C.1: a parallel `address_to_thumb: BTreeMap<Ipv6Address,
/// PubkeyThumbprint>` index is maintained alongside the primary
/// thumbprint-keyed map so the TUN ingress path
/// (`outbound IPv6 packet → which peer thumbprint`) is O(log N).
/// Both maps live under the same `RwLock` so they stay consistent
/// across inserts / refreshes / removes.
#[derive(Debug, Default)]
pub struct PeerTable {
    inner: RwLock<PeerTableInner>,
}

#[derive(Debug, Default)]
struct PeerTableInner {
    entries: BTreeMap<PubkeyThumbprint, PeerEntry>,
    /// Reverse index: address → thumbprint. Maintained in lock-step
    /// with `entries`. Per `MESH_ROUTING §2.1` IPv6 addresses derive
    /// uniquely from the thumbprint (HKDF over the four pubkeys), so
    /// a fresh `PeerAdvertisement` with a colliding address would
    /// imply two distinct keysets HKDF-collide — astronomically
    /// improbable. The reverse index nevertheless treats the
    /// address as the key and the thumbprint as the value: an
    /// incoming `update_from_advert` for a known thumbprint with a
    /// changed address (which shouldn't happen — addresses are
    /// derived, not declared) updates both entries atomically.
    address_to_thumb: BTreeMap<Ipv6Address, PubkeyThumbprint>,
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
            node_address: adv.node_address,
            is_gateway: adv.is_gateway,
            federated_prefixes: adv.federated_prefixes.clone(),
        };
        let mut inner = self.inner.write().expect("peer table rwlock poisoned");
        // Always honour a refresh: an already-known peer cannot be
        // bumped by an attacker (its slot is already occupied) and
        // the refresh is the legitimate path that keeps the entry
        // out of `prune_stale`'s reach.
        // 2C.1: if the entry exists, handle the address-changed
        // edge before the &mut borrow on `entries` so we can also
        // touch `address_to_thumb`. (Avoid splitting the borrow:
        // grab the old address first, then do the swap.)
        let prev_addr = inner.entries.get(&thumb).map(|e| e.node_address);
        if let Some(prev) = prev_addr {
            if prev != adv.node_address {
                inner.address_to_thumb.remove(&prev);
                inner.address_to_thumb.insert(adv.node_address, thumb);
            }
            inner.entries.insert(thumb, entry);
            return UpdateOutcome::Refreshed;
        }
        if inner.entries.len() >= MAX_PEERS {
            // L7 admission control: refuse the new thumbprint. See
            // module docs for the flood-displacement rationale.
            return UpdateOutcome::FullRefusedNew { thumb };
        }
        inner.address_to_thumb.insert(adv.node_address, thumb);
        inner.entries.insert(thumb, entry);
        UpdateOutcome::Inserted
    }

    /// Remove a peer (e.g. on PeerDown). Returns `true` if the
    /// entry existed. Also evicts the reverse-index entry for the
    /// peer's IPv6 address (2C.1).
    pub fn remove(&self, thumb: PubkeyThumbprint) -> bool {
        let mut inner = self.inner.write().expect("peer table rwlock poisoned");
        if let Some(entry) = inner.entries.remove(&thumb) {
            inner.address_to_thumb.remove(&entry.node_address);
            true
        } else {
            false
        }
    }

    /// Remove cached privileges that the current verified admission denies.
    /// Never restore a stripped claim: positive claims still require an advert.
    /// No address/routing/liveness metadata or reverse index is changed.
    #[cfg(feature = "admission-trust")]
    pub(crate) fn restrict_roles(
        &self,
        peer: PubkeyThumbprint,
        roles: crate::transport::PeerRoles,
    ) -> WithdrawnRoles {
        let mut inner = self.inner.write().expect("peer table rwlock poisoned");
        let Some(entry) = inner.entries.get_mut(&peer) else {
            return WithdrawnRoles::default();
        };
        let removed = WithdrawnRoles {
            gateway: !roles.gateway && entry.is_gateway,
            federation: !roles.federation && !entry.federated_prefixes.is_empty(),
        };
        if !roles.gateway {
            entry.is_gateway = false;
        }
        if !roles.federation {
            entry.federated_prefixes.clear();
        }
        removed
    }

    /// Look up one entry. Returns `None` if the peer is unknown.
    pub fn get(&self, thumb: PubkeyThumbprint) -> Option<PeerEntry> {
        self.inner
            .read()
            .expect("peer table rwlock poisoned")
            .entries
            .get(&thumb)
            .cloned()
    }

    /// Address-to-thumbprint reverse lookup per ADR-0048 / 2C.1.
    /// Returns the thumbprint of the peer whose declared mesh
    /// address is `address`, or `None` if no such peer is currently
    /// in the table. The TUN ingress path uses this to translate
    /// outbound IPv6 packets into next-hop forwarding decisions.
    ///
    /// O(log N) via the `address_to_thumb` index maintained in
    /// lock-step with the primary entries map.
    pub fn find_by_address(&self, address: Ipv6Address) -> Option<PubkeyThumbprint> {
        self.inner
            .read()
            .expect("peer table rwlock poisoned")
            .address_to_thumb
            .get(&address)
            .copied()
    }

    /// Snapshot the table as a `Vec<PeerCandidate>` for forwarding
    /// decisions. Snapshotting bounds the critical section + lets
    /// the caller compute against a stable view.
    pub fn snapshot(&self) -> Vec<PeerCandidate> {
        let inner = self.inner.read().expect("peer table rwlock poisoned");
        inner
            .entries
            .iter()
            .map(|(thumb, e)| PeerCandidate {
                thumb: *thumb,
                tree_coord: e.tree_coord.clone(),
                tier: e.tier,
                signal_strength: e.signal_strength,
                last_seen_ms: e.last_seen_ms,
                is_gateway: e.is_gateway,
                federated_prefixes: e.federated_prefixes.clone(),
            })
            .collect()
    }

    /// ADR-0077: IPv6 addresses of every peer currently advertising
    /// `is_gateway = true`. The data-plane next-hop table uses this to
    /// route non-member (internet) destinations toward a gateway. The
    /// caller intersects with its live transport links before
    /// forwarding (a gateway in the table may not be a direct peer).
    pub fn gateway_addresses(&self) -> Vec<Ipv6Address> {
        let inner = self.inner.read().expect("peer table rwlock poisoned");
        inner
            .entries
            .values()
            .filter(|e| e.is_gateway)
            .map(|e| e.node_address)
            .collect()
    }

    /// M5 (scoped federation adverts): for a non-member destination
    /// `dest`, the IPv6 address of every peer currently advertising a
    /// federated prefix that contains `dest`, paired with the longest
    /// such prefix length (the peer's most specific claim covering
    /// `dest`). The data-plane next-hop table uses this to route a
    /// federated destination toward a carrier — picking the longest
    /// prefix first (most specific route), mirroring how
    /// [`Self::gateway_addresses`] serves the unscoped internet path.
    /// The caller intersects with its live transport links before
    /// forwarding (a carrier in the table may not be a direct peer).
    pub fn federation_carrier_addresses(&self, dest: Ipv6Address) -> Vec<(Ipv6Address, u8)> {
        let inner = self.inner.read().expect("peer table rwlock poisoned");
        inner
            .entries
            .values()
            .filter_map(|e| {
                e.federated_prefixes
                    .iter()
                    .filter(|p| p.contains(&dest))
                    .map(|p| p.prefix_len())
                    .max()
                    .map(|len| (e.node_address, len))
            })
            .collect()
    }

    /// Prune entries older than [`STALE_PEER_AGE_MS`] relative to
    /// `now_ms`. Returns the number of entries removed. Also evicts
    /// matching reverse-index entries (2C.1).
    pub fn prune_stale(&self, now_ms: u64) -> usize {
        let mut inner = self.inner.write().expect("peer table rwlock poisoned");
        let before = inner.entries.len();
        let stale_addrs: Vec<Ipv6Address> = inner
            .entries
            .iter()
            .filter(|(_, e)| now_ms.saturating_sub(e.last_seen_ms) > STALE_PEER_AGE_MS)
            .map(|(_, e)| e.node_address)
            .collect();
        inner
            .entries
            .retain(|_, e| now_ms.saturating_sub(e.last_seen_ms) <= STALE_PEER_AGE_MS);
        for addr in stale_addrs {
            inner.address_to_thumb.remove(&addr);
        }
        before - inner.entries.len()
    }

    /// Number of entries (for tests + diagnostics).
    pub fn len(&self) -> usize {
        self.inner
            .read()
            .expect("peer table rwlock poisoned")
            .entries
            .len()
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
        // 2C.1: distinct addresses per seed so tests can exercise
        // the address-to-thumbprint reverse index. (In production
        // the address derives deterministically from the keyset
        // per `MESH_ROUTING §2.1`; here we synthesise a unique
        // address keyed on the seed for test convenience.)
        let mut addr = [0u8; 16];
        addr[0] = 0xFD; // ULA prefix per RFC 4193
        addr[15] = seed;
        PeerAdvertisement {
            node_pubkey_thumbprint: ks.thumbprint().0,
            node_keyset: kb,
            node_address: Ipv6Address::new(addr),
            tree_coord: TreeCoordinate {
                root_pubkey_thumbprint: root_thumb,
                root_sequence: 1,
                path,
            },
            neighbor_count: 3,
            uptime_ms: 0,
            advertised_at: ms,
            is_gateway: false,
            federated_prefixes: Vec::new(),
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

    // --- 2C.1 / ADR-0048: address reverse-lookup ----------------------

    #[test]
    fn find_by_address_after_insert() {
        let t = PeerTable::new();
        let a = advert(0x10, [0xAA; 32], vec![1], 1_000);
        let _ = t.update_from_advert(&a, 1_000);
        let thumb = PubkeyThumbprint(a.node_pubkey_thumbprint);
        // Direct lookup by the address the advert declared.
        let pick = t.find_by_address(a.node_address).expect("address indexed");
        assert_eq!(pick, thumb);
    }

    #[test]
    fn find_by_address_returns_none_for_unknown_address() {
        let t = PeerTable::new();
        let a = advert(0x10, [0xAA; 32], vec![1], 1_000);
        let _ = t.update_from_advert(&a, 1_000);
        let unknown = Ipv6Address::new([0xCC; 16]);
        assert!(t.find_by_address(unknown).is_none());
    }

    #[test]
    fn find_by_address_after_remove_returns_none() {
        let t = PeerTable::new();
        let a = advert(0x10, [0xAA; 32], vec![1], 1_000);
        let _ = t.update_from_advert(&a, 1_000);
        let thumb = PubkeyThumbprint(a.node_pubkey_thumbprint);
        assert!(t.remove(thumb));
        assert!(
            t.find_by_address(a.node_address).is_none(),
            "reverse-index entry must be evicted alongside the primary entry",
        );
    }

    #[test]
    fn find_by_address_after_prune_returns_none() {
        let t = PeerTable::new();
        // STALE_PEER_AGE_MS = 5 minutes; insert at t=1_000 and
        // prune at t=10_000_000 ms (well past 5 min) → evicted.
        let a = advert(0x10, [0xAA; 32], vec![1], 1_000);
        let _ = t.update_from_advert(&a, 1_000);
        let pruned = t.prune_stale(10_000_000);
        assert_eq!(pruned, 1);
        assert!(
            t.find_by_address(a.node_address).is_none(),
            "reverse-index entry must be evicted alongside `prune_stale`",
        );
    }

    #[test]
    fn refresh_with_changed_address_rekeys_index() {
        // 2C.1 edge case: the spec says addresses derive from
        // keysets, so a refresh shouldn't change the address. But
        // if a peer DID send a different address on refresh, the
        // reverse index must re-key atomically (no stale entry).
        let t = PeerTable::new();
        let mut a = advert(0x10, [0xAA; 32], vec![1], 1_000);
        let original_addr = a.node_address;
        let _ = t.update_from_advert(&a, 1_000);
        // Mutate the address (same thumbprint).
        let new_addr = Ipv6Address::new([0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99]);
        a.node_address = new_addr;
        let _ = t.update_from_advert(&a, 2_000);
        // Old address no longer maps; new address does.
        assert!(t.find_by_address(original_addr).is_none());
        let thumb = PubkeyThumbprint(a.node_pubkey_thumbprint);
        assert_eq!(t.find_by_address(new_addr), Some(thumb));
    }

    /// M5: `federation_carrier_addresses` returns each advertising
    /// peer's address paired with its LONGEST prefix covering the
    /// destination, and excludes peers whose prefixes don't match.
    #[test]
    fn federation_carrier_addresses_longest_match_per_peer() {
        use prudent_core::address::Ipv6Prefix;
        let dest = Ipv6Address::new([
            0xfd, 0x99, 0xaa, 0xbb, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
        ]);
        let broad = Ipv6Prefix::new([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 8)
            .expect("prefix");
        let specific = Ipv6Prefix::new(
            [0xfd, 0x99, 0xaa, 0xbb, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            32,
        )
        .expect("prefix");
        let unrelated = Ipv6Prefix::new(
            [0xfd, 0x11, 0x22, 0x33, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            32,
        )
        .expect("prefix");

        let t = PeerTable::new();
        // Carrier advertising BOTH a broad and a specific covering
        // prefix — reported once, at the longest match (32).
        let mut carrier = advert(0x10, [0xAA; 32], vec![1], 1_000);
        carrier.federated_prefixes = vec![broad, specific];
        let _ = t.update_from_advert(&carrier, 1_000);
        // Peer advertising only an unrelated prefix — excluded.
        let mut other = advert(0x20, [0xAA; 32], vec![2], 1_000);
        other.federated_prefixes = vec![unrelated];
        let _ = t.update_from_advert(&other, 1_000);
        // Peer with no federation claim — excluded.
        let plain = advert(0x30, [0xAA; 32], vec![3], 1_000);
        let _ = t.update_from_advert(&plain, 1_000);

        let out = t.federation_carrier_addresses(dest);
        assert_eq!(out, vec![(carrier.node_address, 32)]);
        // A destination outside every prefix matches nothing.
        let internet = Ipv6Address::new([
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
        ]);
        assert!(t.federation_carrier_addresses(internet).is_empty());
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
                is_gateway: false,
                federated_prefixes: Vec::new(),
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
                is_gateway: false,
                federated_prefixes: Vec::new(),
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

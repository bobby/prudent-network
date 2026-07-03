//! Data-plane next-hop lookup (Phase 2C.7, ADR-0054).
//!
//! `MESH_ROUTING.md §3.5` defines the routing-layer forwarding
//! decision: given a destination thumbprint, return `Local` / `Forward(thumb)`
//! / `Drop`. The **routing layer** ([`crate::routing::forward`])
//! operates on `PubkeyThumbprint` because it's driven by the
//! `RootAnnouncement` + `PeerAdvertisement` graph (thumbprint-keyed
//! tree coordinates).
//!
//! This module defines the **data-plane** analogue: given a
//! destination IPv6 address (extracted from a TUN packet or a
//! Data-tagged QUIC datagram), return the next-hop peer's IPv6
//! address. The data plane works in IPv6 land — that's what comes
//! off the TUN device and goes onto it; the routing-protocol's
//! thumbprint view is one translation step removed.
//!
//! The two layers are kept separate by design:
//!
//! - **Routing layer (`routing::forward`):** thumbprint-keyed; output
//!   of the spanning-tree algorithm + snake fallback.
//! - **Data plane (`data_plane::next_hop`):** IPv6-keyed; consumes
//!   either the routing layer's output translated through
//!   [`crate::peer::PeerTable`]'s address ↔ thumbprint index, or
//!   (for 2C.7 testing) a hand-supplied static table.
//!
//! Phase 2C ships the data plane with a [`StaticNextHopTable`] — the
//! routing-protocol integration that drives a dynamic table from
//! `RootAnnouncement` exchanges is post-2C.

use std::collections::HashMap;
use std::sync::Arc;

use prudent_core::address::Ipv6Address;

/// Data-plane forwarding decision (IPv6-keyed analogue of
/// [`crate::routing::forward::ForwardingDecision`]).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NextHopDecision {
    /// Destination is the local node; deliver to TUN.
    Local,
    /// Forward via the named peer (peer's IPv6 address).
    Forward(Ipv6Address),
    /// ADR-0077: the destination is a non-member (internet) address and
    /// **this node is a gateway** — write the packet back to the TUN so
    /// the host kernel routes it out the uplink (with NAT/NAT64). Distinct
    /// from `Local` only so the forwarder can count egress separately;
    /// both terminate the mesh path at the local TUN.
    Egress,
    /// M5 (scoped federation adverts): the destination is a non-member
    /// address inside one of **this node's own** federated prefixes —
    /// write the packet back to the TUN so the host kernel routes it
    /// toward the federated interface (a peer Site's link, a Yggdrasil
    /// tun, …). Same TUN mechanics as [`Self::Egress`]; the distinct
    /// variant keeps internet and federation egress separately counted
    /// (L28) and never lets a federation carrier forward a destination
    /// it covers (the federation mirror of ADR-0077 loop guard 1).
    FederationEgress,
    /// No route — drop.
    Drop,
}

/// Pluggable next-hop oracle. Implementers MUST be `Send + Sync +
/// 'static` so the forwarder task can hold an `Arc<dyn NextHopTable>`
/// across spawn points.
pub trait NextHopTable: Send + Sync + 'static {
    /// Look up the next-hop decision for a given destination IPv6.
    fn lookup(&self, dest: Ipv6Address) -> NextHopDecision;
}

/// Static next-hop table — caller-supplied `(destination → next_hop)`
/// map plus an explicit `self_address`. Suitable for tests + the
/// 3-node ping6 fixture; the routing-protocol integration drives a
/// dynamic [`NextHopTable`] impl in a future commit.
#[derive(Clone, Debug)]
pub struct StaticNextHopTable {
    self_address: Ipv6Address,
    routes: Arc<HashMap<Ipv6Address, Ipv6Address>>,
}

impl StaticNextHopTable {
    /// Build a table with `self_address` (the local node's mesh IPv6)
    /// and an explicit destination → next-hop map.
    pub fn new(self_address: Ipv6Address, routes: HashMap<Ipv6Address, Ipv6Address>) -> Self {
        Self {
            self_address,
            routes: Arc::new(routes),
        }
    }

    /// Convenience builder: start with an empty table.
    pub fn new_empty(self_address: Ipv6Address) -> Self {
        Self::new(self_address, HashMap::new())
    }

    /// Borrow the local node's IPv6.
    pub fn local_address(&self) -> Ipv6Address {
        self.self_address
    }

    /// Borrow the underlying route map (read-only).
    pub fn routes(&self) -> &HashMap<Ipv6Address, Ipv6Address> {
        &self.routes
    }
}

impl NextHopTable for StaticNextHopTable {
    fn lookup(&self, dest: Ipv6Address) -> NextHopDecision {
        if dest == self.self_address {
            return NextHopDecision::Local;
        }
        match self.routes.get(&dest) {
            Some(next) => NextHopDecision::Forward(*next),
            None => NextHopDecision::Drop,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv6(byte: u8) -> Ipv6Address {
        let mut a = [0u8; 16];
        a[0] = 0xfd;
        a[15] = byte;
        Ipv6Address(a)
    }

    #[test]
    fn lookup_self_returns_local() {
        let me = ipv6(1);
        let table = StaticNextHopTable::new_empty(me);
        assert_eq!(table.lookup(me), NextHopDecision::Local);
    }

    #[test]
    fn lookup_known_destination_returns_forward() {
        let me = ipv6(1);
        let peer = ipv6(2);
        let dest = ipv6(3);
        let mut routes = HashMap::new();
        routes.insert(dest, peer);
        let table = StaticNextHopTable::new(me, routes);
        assert_eq!(table.lookup(dest), NextHopDecision::Forward(peer));
    }

    #[test]
    fn lookup_unknown_destination_returns_drop() {
        let me = ipv6(1);
        let table = StaticNextHopTable::new_empty(me);
        assert_eq!(table.lookup(ipv6(99)), NextHopDecision::Drop);
    }

    #[test]
    fn self_address_takes_precedence_over_route_entry() {
        // If a route table mistakenly contains an entry whose key is
        // the local address, the Local decision still wins. (Defense
        // against operator misconfiguration.)
        let me = ipv6(1);
        let peer = ipv6(2);
        let mut routes = HashMap::new();
        routes.insert(me, peer);
        let table = StaticNextHopTable::new(me, routes);
        assert_eq!(table.lookup(me), NextHopDecision::Local);
    }
}

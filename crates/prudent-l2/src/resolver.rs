//! Substrate resolver: destination-client-MAC → owning originator MAC
//! (ADR-0084 §1/§6).
//!
//! The core prudent-l2 protocol needs exactly one substrate-specific
//! service: to select the pairwise SA for a client-sourced unicast
//! frame, resolve the destination client MAC to the node that owns it.
//!
//! - Flat substrates where nodes *are* the endpoints (plain 802.11s
//!   MBSS, wired Ethernet): identity = the MAC itself
//!   ([`IdentityResolver`]).
//! - batman-adv: resolve via the translation table (genl / `batctl
//!   tg`), roam-invalidated — deferred to Gate V4; the trait boundary
//!   lives here so that adapter slots in without touching the core.
//! - Tests / static topologies: [`StaticResolver`] (a capped map).

use std::collections::BTreeMap;
use std::sync::RwLock;

use prudent_core::l2::MacAddr;

/// L7 cap on a [`StaticResolver`] map (an adversary-controlled TT
/// mirror must not grow unbounded).
pub const MAX_RESOLVER_ENTRIES: usize = 4096;

/// Resolve a destination client MAC to the owning originator identity.
pub trait SubstrateResolver: Send + Sync {
    /// Return the originator MAC that owns `dst_client_mac`, or `None`
    /// if unknown (the caller drops + counts).
    fn resolve(&self, dst_client_mac: MacAddr) -> Option<MacAddr>;

    /// Invalidate a cached entry on a roam event (batman-adv TT
    /// change). Default no-op for stateless resolvers.
    fn invalidate(&self, _client_mac: MacAddr) {}
}

/// Degenerate substrates where the destination MAC *is* the owning
/// node (no translation table).
pub struct IdentityResolver;

impl SubstrateResolver for IdentityResolver {
    fn resolve(&self, dst_client_mac: MacAddr) -> Option<MacAddr> {
        Some(dst_client_mac)
    }
}

/// A static client-MAC → originator map (tests / fixed topologies).
/// Capped at [`MAX_RESOLVER_ENTRIES`] (L7).
pub struct StaticResolver {
    map: RwLock<BTreeMap<MacAddr, MacAddr>>,
}

impl StaticResolver {
    pub fn new() -> Self {
        Self {
            map: RwLock::new(BTreeMap::new()),
        }
    }

    /// Insert a mapping. Returns `false` (no-op) if the map is at the
    /// L7 cap and this would be a new key.
    pub fn insert(&self, client: MacAddr, originator: MacAddr) -> bool {
        let mut m = self.map.write().expect("resolver poisoned");
        if m.len() >= MAX_RESOLVER_ENTRIES && !m.contains_key(&client) {
            return false;
        }
        m.insert(client, originator);
        true
    }
}

impl Default for StaticResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl SubstrateResolver for StaticResolver {
    fn resolve(&self, dst_client_mac: MacAddr) -> Option<MacAddr> {
        self.map
            .read()
            .expect("resolver poisoned")
            .get(&dst_client_mac)
            .copied()
    }

    fn invalidate(&self, client_mac: MacAddr) {
        self.map
            .write()
            .expect("resolver poisoned")
            .remove(&client_mac);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_resolver_returns_input() {
        let r = IdentityResolver;
        assert_eq!(r.resolve(MacAddr([9; 6])), Some(MacAddr([9; 6])));
    }

    #[test]
    fn static_resolver_maps_and_invalidates() {
        let r = StaticResolver::new();
        assert!(r.insert(MacAddr([1; 6]), MacAddr([0xA; 6])));
        assert_eq!(r.resolve(MacAddr([1; 6])), Some(MacAddr([0xA; 6])));
        r.invalidate(MacAddr([1; 6]));
        assert_eq!(r.resolve(MacAddr([1; 6])), None);
    }

    #[test]
    fn static_resolver_caps_entries() {
        let r = StaticResolver::new();
        for i in 0..MAX_RESOLVER_ENTRIES {
            let mac = MacAddr((i as u64).to_be_bytes()[2..8].try_into().unwrap());
            assert!(r.insert(mac, MacAddr([0; 6])));
        }
        // One past the cap with a new key is refused.
        assert!(!r.insert(MacAddr([0xFF; 6]), MacAddr([0; 6])));
        // But updating an existing key still works.
        let existing = MacAddr((0u64).to_be_bytes()[2..8].try_into().unwrap());
        assert!(r.insert(existing, MacAddr([1; 6])));
    }
}

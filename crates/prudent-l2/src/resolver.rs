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
//! - batman-adv: resolve via the translation table
//!   ([`BatmanTtResolver`]), roam-invalidated. The cache is refreshed
//!   from `batctl transglobal` on a periodic tick (a genl socket with
//!   event-driven roam invalidation is a later refinement). Correctness
//!   of TT convergence during a client roam is proven only on a real
//!   `bat0` — **Gate V4**.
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

/// Stats from one [`BatmanTtResolver::refresh_from_transglobal`] pass (L11 —
/// a refresh that silently drops entries is worse than a counted one).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TtRefreshStats {
    /// client→originator entries installed in the rebuilt cache.
    pub parsed: usize,
    /// data lines dropped because the cache is at [`MAX_RESOLVER_ENTRIES`].
    pub skipped_cap: usize,
    /// data lines (leading `*`) that did not yield a client + via MAC pair.
    pub skipped_malformed: usize,
}

/// batman-adv translation-table resolver (ADR-0084 §6, **Gate V4**).
///
/// Mirrors the global translation table (`batctl transglobal`) into a capped
/// client-MAC → owning-originator-MAC cache. [`resolve`] is a lock-read cache
/// hit on the egress hot path; the cache is repopulated out of band by the
/// daemon's periodic `batman_tt_refresh_loop` (which calls [`scrape`] +
/// [`refresh_from_transglobal`]). Roam handling is coarse: each refresh
/// rebuilds the cache wholesale from the current TT, so a client that roamed
/// to a new originator is re-pointed on the next tick and a vanished client
/// drops out; [`invalidate`] additionally evicts one entry on an explicit
/// roam signal. Convergence *timing* during a live roam is proven only on a
/// real `bat0` (Gate V4); the parse/cap logic here is host-testable.
///
/// [`resolve`]: SubstrateResolver::resolve
/// [`invalidate`]: SubstrateResolver::invalidate
/// [`scrape`]: BatmanTtResolver::scrape
/// [`refresh_from_transglobal`]: BatmanTtResolver::refresh_from_transglobal
pub struct BatmanTtResolver {
    cache: RwLock<BTreeMap<MacAddr, MacAddr>>,
}

impl BatmanTtResolver {
    pub fn new() -> Self {
        Self {
            cache: RwLock::new(BTreeMap::new()),
        }
    }

    /// Rebuild the cache from `batctl transglobal` output. **Pure** (no I/O)
    /// so the parser is unit-tested over captured fixtures; the live socket
    /// read is [`scrape`](Self::scrape).
    ///
    /// Each global-TT data line begins (after leading whitespace) with a `*`
    /// present-marker, then the client MAC, then variable columns (VID,
    /// `[flags]`, ttvn, `(crc)`), then the "Via" originator MAC. Rather than
    /// assume fixed columns — they vary by batctl version — we take `token[1]`
    /// as the client and the first *subsequent* token that parses as a MAC as
    /// the via originator (robust because none of the middle columns are
    /// MACs). L7: installation stops at [`MAX_RESOLVER_ENTRIES`]; over-cap
    /// lines are counted, not silently dropped.
    pub fn refresh_from_transglobal(&self, text: &str) -> TtRefreshStats {
        let mut stats = TtRefreshStats::default();
        let mut fresh: BTreeMap<MacAddr, MacAddr> = BTreeMap::new();
        for line in text.lines() {
            let mut toks = line.split_whitespace();
            // A global-TT data line's first token is the `*` present-marker.
            if toks.next() != Some("*") {
                continue; // header / legend / blank line
            }
            let Some(client) = toks.next().and_then(parse_mac) else {
                stats.skipped_malformed += 1;
                continue;
            };
            let Some(originator) = toks.filter_map(parse_mac).next() else {
                stats.skipped_malformed += 1;
                continue;
            };
            if fresh.len() >= MAX_RESOLVER_ENTRIES && !fresh.contains_key(&client) {
                stats.skipped_cap += 1;
                continue;
            }
            fresh.insert(client, originator);
        }
        stats.parsed = fresh.len();
        *self.cache.write().expect("resolver poisoned") = fresh;
        stats
    }

    /// Read the batman-adv global translation table by shelling out to
    /// `batctl meshif <mesh_iface> transglobal`. **Hardware-only** (Gate V4):
    /// exercised on a real `bat0`, not in CI. Kept a thin wrapper so all the
    /// testable logic lives in [`refresh_from_transglobal`](Self::refresh_from_transglobal).
    #[cfg(all(unix, not(madsim)))]
    pub fn scrape(mesh_iface: &str) -> std::io::Result<String> {
        let out = std::process::Command::new("batctl")
            .args(["meshif", mesh_iface, "transglobal"])
            .output()?;
        if !out.status.success() {
            return Err(std::io::Error::other(format!(
                "batctl transglobal exited with {}",
                out.status
            )));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }
}

impl Default for BatmanTtResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl SubstrateResolver for BatmanTtResolver {
    fn resolve(&self, dst_client_mac: MacAddr) -> Option<MacAddr> {
        self.cache
            .read()
            .expect("resolver poisoned")
            .get(&dst_client_mac)
            .copied()
    }

    fn invalidate(&self, client_mac: MacAddr) {
        self.cache
            .write()
            .expect("resolver poisoned")
            .remove(&client_mac);
    }
}

/// Parse a canonical `aa:bb:cc:dd:ee:ff` MAC. Returns `None` on any
/// deviation (wrong group count, non-two-digit group, non-hex).
fn parse_mac(s: &str) -> Option<MacAddr> {
    let mut bytes = [0u8; 6];
    let mut parts = s.split(':');
    for b in bytes.iter_mut() {
        let part = parts.next()?;
        if part.len() != 2 {
            return None;
        }
        *b = u8::from_str_radix(part, 16).ok()?;
    }
    if parts.next().is_some() {
        return None; // too many groups
    }
    Some(MacAddr(bytes))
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

    #[test]
    fn parse_mac_round_trips_and_rejects_deviations() {
        assert_eq!(
            parse_mac("0a:1b:2c:3d:4e:5f"),
            Some(MacAddr([0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f]))
        );
        assert_eq!(parse_mac("0a:1b:2c:3d:4e"), None); // too few groups
        assert_eq!(parse_mac("0a:1b:2c:3d:4e:5f:60"), None); // too many groups
        assert_eq!(parse_mac("a:1b:2c:3d:4e:5f"), None); // one-digit group
        assert_eq!(parse_mac("zz:1b:2c:3d:4e:5f"), None); // non-hex
        assert_eq!(parse_mac("(0x1234abcd)"), None); // a CRC column
    }

    /// A realistic `batctl transglobal` capture (client → via originator),
    /// with the two-line header/legend batctl prints. Two clients sit behind
    /// originator `be:...:01`, one behind `be:...:02`.
    const TRANSGLOBAL_FIXTURE: &str = "\
Globally announced TT entries received via the mesh aa:bb:cc:dd:ee:00
   Client             VID Flags Last ttvn     Via        old ttvn  (CRC       )
 * 0a:00:00:00:00:aa  -1 [....]   3  (245) be:ee:ee:ee:ee:01  (244) (0x12345678)
 * 0a:00:00:00:00:bb  -1 [.W..]   1  (245) be:ee:ee:ee:ee:01  (244) (0x12345678)
 * 0a:00:00:00:00:cc  -1 [....]   7  (250) be:ee:ee:ee:ee:02  (249) (0x9abcdef0)
";

    #[test]
    fn batman_resolver_parses_transglobal_and_resolves() {
        let r = BatmanTtResolver::new();
        let stats = r.refresh_from_transglobal(TRANSGLOBAL_FIXTURE);
        assert_eq!(stats.parsed, 3);
        assert_eq!(stats.skipped_cap, 0);
        assert_eq!(stats.skipped_malformed, 0);
        // Two distinct clients resolve to the same owning originator.
        let orig1 = MacAddr([0xbe, 0xee, 0xee, 0xee, 0xee, 0x01]);
        assert_eq!(r.resolve(MacAddr([0x0a, 0, 0, 0, 0, 0xaa])), Some(orig1));
        assert_eq!(r.resolve(MacAddr([0x0a, 0, 0, 0, 0, 0xbb])), Some(orig1));
        assert_eq!(
            r.resolve(MacAddr([0x0a, 0, 0, 0, 0, 0xcc])),
            Some(MacAddr([0xbe, 0xee, 0xee, 0xee, 0xee, 0x02]))
        );
        // An unknown client is a miss (caller falls back to node-to-node).
        assert_eq!(r.resolve(MacAddr([0x0a, 0, 0, 0, 0, 0xff])), None);
    }

    #[test]
    fn batman_resolver_refresh_replaces_and_invalidates() {
        let r = BatmanTtResolver::new();
        r.refresh_from_transglobal(TRANSGLOBAL_FIXTURE);
        let client = MacAddr([0x0a, 0, 0, 0, 0, 0xaa]);
        assert!(r.resolve(client).is_some());
        // A refresh with an empty TT clears the cache (a roam that removed
        // the entry). No stale mapping survives.
        let stats = r.refresh_from_transglobal("   Client  VID  Via\n");
        assert_eq!(stats.parsed, 0);
        assert_eq!(r.resolve(client), None);
        // Re-populate, then explicit invalidate evicts a single entry.
        r.refresh_from_transglobal(TRANSGLOBAL_FIXTURE);
        r.invalidate(client);
        assert_eq!(r.resolve(client), None);
        assert!(r.resolve(MacAddr([0x0a, 0, 0, 0, 0, 0xbb])).is_some());
    }

    #[test]
    fn batman_resolver_counts_malformed_data_lines() {
        // Leading `*` marks a data line, but these lack a resolvable pair.
        let text = "\
 * 0a:00:00:00:00:aa  -1 [....]  (245)\n\
 * not-a-mac          -1 [....]  (245) be:ee:ee:ee:ee:01\n\
 * 0a:00:00:00:00:bb  -1 [....]  (245) be:ee:ee:ee:ee:01\n";
        let r = BatmanTtResolver::new();
        let stats = r.refresh_from_transglobal(text);
        // Line 1: client but no via MAC → malformed. Line 2: bad client MAC →
        // malformed. Line 3: good.
        assert_eq!(stats.parsed, 1);
        assert_eq!(stats.skipped_malformed, 2);
        assert!(r.resolve(MacAddr([0x0a, 0, 0, 0, 0, 0xbb])).is_some());
    }
}

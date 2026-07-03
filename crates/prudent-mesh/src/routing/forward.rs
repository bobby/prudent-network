//! Greedy + snake forwarding decision per `MESH_ROUTING §3.5`
//! (Phase 2B.2, ADR-0043).
//!
//! Pure function: given a destination thumbprint + (optionally) its
//! tree coordinate + the local view of the peer table, return the
//! next-hop choice. No I/O, no state mutation — testable in
//! isolation.
//!
//! # Algorithm
//!
//! 1. **Local check.** If `dest_thumb == self_thumb`, return
//!    [`ForwardingDecision::Local`].
//! 2. **Direct neighbour.** If `dest_thumb` is in the **link
//!    neighbour set** (not the peer table — see below), return
//!    [`ForwardingDecision::Forward`].
//! 3. **Greedy step.** If `dest_coord` is known + has the same
//!    root as `self_coord` AND `self_coord` is not the
//!    non-root placeholder, pick the peer whose tree distance
//!    to `dest_coord` is strictly less than `self_coord`'s
//!    distance. Ties broken by smaller XOR-distance to
//!    `dest_thumb`, then by lex-min thumbprint.
//! 4. **Snake fallback.** If no peer offers a greedy improvement,
//!    pick the peer whose `node_pubkey_thumbprint` has the
//!    smallest XOR distance to `dest_thumb`. Ties broken by
//!    lex-min thumbprint.
//! 5. If the peer table is empty, return [`ForwardingDecision::Drop`].
//!
//! # `candidates` is the link-neighbour set
//!
//! `ForwardingInputs::candidates` is **every peer this node holds an
//! open transport link to**, NOT the full peer table. The next hop
//! must be reachable in one transport hop; consulting the full peer
//! table (which, once 2C+ anti-entropy reconciles multi-hop peer
//! state, includes peers we have no direct link to) would silently
//! mis-deliver a destination we *know about* but cannot *reach* in
//! one hop. The peer table is the *destination*-coordinate lookup
//! (passed via `dest_coord`), not the next-hop pool.
//!
//! The runner builds `candidates` by intersecting its `direct_peers`
//! set with the peer-table snapshot (so each candidate carries the
//! peer's most-recently-advertised `tree_coord`). Integration tests
//! pass an explicit slice.
//!
//! # `self_coord` placeholder
//!
//! Until the spanning-tree-build sub-phase lands, the runner sets
//! `self_tree_coord.path = []` for non-root self (i.e., when
//! `self_coord.root_pubkey_thumbprint != self_thumb`). Naively
//! running greedy with this placeholder admits peers whose
//! `path.len() < dest_coord.path.len()` regardless of subtree —
//! greedy collapses into "pick the peer closer to the root", which
//! is actively wrong. `pick_next_hop` detects the placeholder and
//! skips Step 3 entirely (snake fallback handles it correctly).

use prudent_core::address::{Ipv6Address, Ipv6Prefix};
use prudent_core::identity::PubkeyThumbprint;
use prudent_core::routing::TreeCoordinate;

use super::distance::{tree_distance, xor_distance};
use crate::peer::selection::PeerCandidate;

/// Where a packet should go next.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ForwardingDecision {
    /// The destination is this node; deliver locally.
    Local,
    /// Forward to the named peer.
    Forward(PubkeyThumbprint),
    /// ADR-0077: the destination is a non-member (internet) address and
    /// the next hop toward the chosen gateway is the named peer. Behaves
    /// like [`ForwardingDecision::Forward`] for the carrier, but the
    /// distinct variant lets the caller count gateway routing separately
    /// (`gateway_selected_total`).
    ToGateway(PubkeyThumbprint),
    /// ADR-0077: the destination is a non-member (internet) address and
    /// **this node is a gateway** — terminate the mesh path and hand the
    /// packet to the local kernel for NAT egress out the uplink. A
    /// gateway never returns `Forward`/`ToGateway` for a non-member
    /// destination (loop guard 1).
    Egress,
    /// M5 (scoped federation adverts): the destination is a non-member
    /// address inside a peer-advertised federated prefix, and the next
    /// hop toward the chosen federation carrier is the named peer.
    /// Behaves like [`ForwardingDecision::Forward`] on the wire; the
    /// distinct variant lets the caller count federation routing
    /// separately (`federation_selected_total`, L28).
    ToFederation(PubkeyThumbprint),
    /// M5: the destination is a non-member address inside one of **this
    /// node's own** federated prefixes — terminate the mesh path and
    /// hand the packet to the local kernel, whose route toward the
    /// federated interface (a peer Site's link, a Yggdrasil tun, …)
    /// carries it across the boundary. A carrier never returns a
    /// forward for a destination it covers (the federation mirror of
    /// ADR-0077 loop guard 1). Distinct from [`Egress`] so internet and
    /// federation egress are separately counted (L28).
    ///
    /// [`Egress`]: ForwardingDecision::Egress
    FederationEgress,
    /// No suitable next-hop (peer table empty, no gateway known for a
    /// non-member destination, or a federated destination whose only
    /// known carriers are unreachable). Caller decides whether to queue
    /// + retry or drop.
    Drop,
}

/// Inputs to the forwarding decision. Pure data; the function
/// takes a borrowed slice of candidates so the caller controls
/// the lifetime + snapshot scope.
pub struct ForwardingInputs<'a> {
    pub self_thumb: PubkeyThumbprint,
    pub self_coord: &'a TreeCoordinate,
    pub dest_thumb: PubkeyThumbprint,
    /// Destination's tree coordinate, if known. Looked up by the
    /// caller in the peer table (or in the future membership
    /// state). `None` forces snake-only routing.
    pub dest_coord: Option<&'a TreeCoordinate>,
    /// **Link neighbours only** — the peers this node currently
    /// holds an open transport link to, each carrying its
    /// most-recently-advertised `tree_coord`. Drives all three
    /// of Step 2 (direct), Step 3 (greedy), and Step 4 (snake).
    /// See the module-level "candidates is the link-neighbour set"
    /// docs for the rationale.
    pub candidates: &'a [PeerCandidate],
    /// ADR-0077: whether `dest_thumb`/`dest_coord` name a known mesh
    /// member. `true` keeps the ordinary greedy + snake member-routing
    /// path. `false` means the destination is a non-member (internet)
    /// address with no thumbprint — route toward a gateway instead
    /// (`dest_thumb`/`dest_coord` are then ignored).
    pub dest_is_member: bool,
    /// ADR-0077: whether **this node** is a gateway (holds a live
    /// uplink). When a non-member destination arrives and this is set,
    /// the decision is [`ForwardingDecision::Egress`] — never a forward
    /// (loop guard 1).
    pub self_is_gateway: bool,
    /// M5: the non-member destination's IPv6 address, when the caller
    /// has one (`dest_is_member = false` and the packet carries a real
    /// destination). Matched against candidates' `federated_prefixes`
    /// and [`Self::self_federated_prefixes`] to route a federated
    /// destination toward its carrier before falling back to the
    /// unscoped internet-gateway path. `None` skips federation routing
    /// (member routing never reads it).
    pub dest_address: Option<Ipv6Address>,
    /// M5: **this node's own** federated prefixes (host-supplied via
    /// the runner, same provenance as `self_is_gateway`). A non-member
    /// destination inside one resolves to
    /// [`ForwardingDecision::FederationEgress`] — never a forward (the
    /// federation mirror of loop guard 1).
    pub self_federated_prefixes: &'a [Ipv6Prefix],
    /// ADR-0077 mesh-local guard: this node's own mesh `fd[GID]::/48`.
    /// A non-member destination inside it is an in-mesh member we hold
    /// no route to (a multi-hop or currently-unreachable member) — it
    /// MUST [`ForwardingDecision::Drop`], never federate or egress,
    /// otherwise the in-mesh ULA leaks toward a federated/uplink
    /// interface and silently fails to deliver. This mirrors the
    /// data-plane `DirectPeersNextHopTable::lookup`'s `is_mesh_local`
    /// short-circuit (which bumps `mesh_no_route_drop`); the executable
    /// parity contract (`tests/federation_parity.rs`) asserts the two
    /// agree, so the guard must live here too. `None` disables it — the
    /// member-only thumbprint-keyed callers (the runner) never reach the
    /// non-member branch, so they pass `None`.
    pub self_mesh_prefix: Option<Ipv6Prefix>,
}

/// True when `self_coord` is the runner's non-root bootstrap
/// placeholder: `path == []` AND `root_pubkey_thumbprint !=
/// self_thumb`. In that state, `tree_distance(self_coord, dest_coord)`
/// reports `dest_coord.path.len()` regardless of subtree, which would
/// miscue greedy. The forwarding decision falls through to snake.
fn is_non_root_placeholder(self_thumb: PubkeyThumbprint, self_coord: &TreeCoordinate) -> bool {
    self_coord.path.is_empty() && self_coord.root_pubkey_thumbprint != self_thumb.0
}

/// ADR-0077: route a non-member (internet) destination toward a
/// gateway. A gateway terminates the path locally ([`Egress`]);
/// everyone else forwards toward the nearest advertised gateway by
/// reusing the ordinary greedy/snake recursion toward the gateway's
/// thumbprint. No gateway known → [`Drop`].
///
/// Loop-free by construction (ADR-0077 loop guard 1): a gateway never
/// returns a forward for a non-member destination, so two gateways
/// cannot ping-pong an internet packet.
///
/// [`Egress`]: ForwardingDecision::Egress
/// [`Drop`]: ForwardingDecision::Drop
fn route_to_gateway(inputs: &ForwardingInputs<'_>) -> ForwardingDecision {
    if inputs.self_is_gateway {
        return ForwardingDecision::Egress;
    }
    // Nearest advertised gateway by tree distance from self; ties
    // broken by lex-min thumbprint (deterministic, L18).
    let chosen = inputs
        .candidates
        .iter()
        .filter(|c| c.is_gateway)
        .min_by(|a, b| {
            let da = tree_distance(inputs.self_coord, &a.tree_coord).unwrap_or(usize::MAX);
            let db = tree_distance(inputs.self_coord, &b.tree_coord).unwrap_or(usize::MAX);
            da.cmp(&db).then_with(|| a.thumb.cmp(&b.thumb))
        });
    let Some(gw) = chosen else {
        return ForwardingDecision::Drop;
    };
    // Recurse ordinary member-routing toward the gateway's thumbprint.
    let toward = ForwardingInputs {
        self_thumb: inputs.self_thumb,
        self_coord: inputs.self_coord,
        dest_thumb: gw.thumb,
        dest_coord: Some(&gw.tree_coord),
        candidates: inputs.candidates,
        dest_is_member: true,
        self_is_gateway: false,
        dest_address: None,
        self_federated_prefixes: &[],
        self_mesh_prefix: None,
    };
    match pick_next_hop(&toward) {
        ForwardingDecision::Forward(t) => ForwardingDecision::ToGateway(t),
        // The gateway is a member that is not self, so member-routing
        // never returns Local here; Drop/other propagate as Drop.
        _ => ForwardingDecision::Drop,
    }
}

/// M5 / ADR-0082 (scoped federation adverts): federation routing,
/// **total over ULA space**.
///
/// Returns `None` exactly when the caller supplied no `dest_address`
/// or the destination is not an RFC 4193 ULA (`fc00::/7`) — a
/// globally-routable destination belongs to the internet-gateway path,
/// and the ULA bound guarantees no advertised federated prefix
/// (however broad — `::/0` is a valid canonical prefix) can capture
/// internet egress. For a ULA destination the decision is FINAL
/// (`Some(_)` always): routed federated, or dropped — a ULA is by
/// construction not internet-routable, so falling back to the gateway
/// path would leak it toward the uplink and silently fail to deliver.
///
/// Carrier choice is deterministic (L18): longest matching prefix
/// first (most specific claim), then nearest by tree distance from
/// self, then lex-min thumbprint. The production data-plane mirror is
/// `daemon::runtime::DirectPeersNextHopTable::federation_lookup` —
/// same semantics (ULA-bounded, LPM-first, never falls back); only the
/// final tie key differs by layer-available data (tree distance here,
/// lex-min address there — the same split as [`route_to_gateway`] vs
/// `direct_gateway_ipv6`, recorded in ADR-0082). The contract is
/// EXECUTABLE: `tests/federation_parity.rs` sweeps both
/// implementations over shared scenarios — if you change semantics
/// here, that test is where drift surfaces (issue #20).
///
/// Loop-free by the same construction as [`route_to_gateway`]: a node
/// whose own prefix covers the destination egresses locally
/// ([`ForwardingDecision::FederationEgress`]) and never forwards, so
/// two carriers of the same prefix cannot ping-pong a packet.
fn route_to_federation(inputs: &ForwardingInputs<'_>) -> Option<ForwardingDecision> {
    let dest = inputs.dest_address?;
    // ADR-0082 ULA bound: federation owns fc00::/7 and nothing else.
    if !dest.is_unique_local() {
        return None;
    }
    // Federation mirror of ADR-0077 loop guard 1: self covers the
    // destination → egress locally, never forward.
    if inputs
        .self_federated_prefixes
        .iter()
        .any(|p| p.contains(&dest))
    {
        return Some(ForwardingDecision::FederationEgress);
    }
    // Deterministic carrier choice: longest matching prefix, then
    // nearest by tree distance, then lex-min thumbprint.
    let chosen = inputs
        .candidates
        .iter()
        .filter_map(|c| {
            c.federated_prefixes
                .iter()
                .filter(|p| p.contains(&dest))
                .map(|p| p.prefix_len())
                .max()
                .map(|len| (c, len))
        })
        .min_by(|(a, a_len), (b, b_len)| {
            let da = tree_distance(inputs.self_coord, &a.tree_coord).unwrap_or(usize::MAX);
            let db = tree_distance(inputs.self_coord, &b.tree_coord).unwrap_or(usize::MAX);
            // Longest prefix wins → compare lengths in reverse.
            b_len
                .cmp(a_len)
                .then(da.cmp(&db))
                .then_with(|| a.thumb.cmp(&b.thumb))
        });
    // ADR-0082: a ULA with no coverage anywhere DROPS — it never falls
    // through to the internet-gateway path.
    let Some((carrier, _len)) = chosen else {
        return Some(ForwardingDecision::Drop);
    };
    // Recurse ordinary member-routing toward the carrier's thumbprint
    // (same shape as `route_to_gateway`).
    let toward = ForwardingInputs {
        self_thumb: inputs.self_thumb,
        self_coord: inputs.self_coord,
        dest_thumb: carrier.thumb,
        dest_coord: Some(&carrier.tree_coord),
        candidates: inputs.candidates,
        dest_is_member: true,
        self_is_gateway: false,
        dest_address: None,
        self_federated_prefixes: &[],
        self_mesh_prefix: None,
    };
    Some(match pick_next_hop(&toward) {
        ForwardingDecision::Forward(t) => ForwardingDecision::ToFederation(t),
        // The carrier is a member that is not self, so member-routing
        // never returns Local here; Drop/other propagate as Drop. A
        // known-but-unreachable carrier is a Drop, NOT a fall-through
        // to the internet gateway (see fn docs).
        _ => ForwardingDecision::Drop,
    })
}

/// Pure forwarding decision. See module docs for the algorithm.
pub fn pick_next_hop(inputs: &ForwardingInputs<'_>) -> ForwardingDecision {
    // ADR-0077 / M5: a non-member destination has no thumbprint to
    // route by. Federation first (longest-prefix-match: a federated
    // prefix is always more specific than the internet's implicit
    // `::/0`), then the unscoped internet-gateway path.
    if !inputs.dest_is_member {
        // ADR-0077 mesh-local guard, ahead of both federation and the
        // gateway path — the parity mirror of the data-plane
        // `is_mesh_local` short-circuit in `DirectPeersNextHopTable::
        // lookup`. A non-member destination inside this mesh's own
        // `fd[GID]::/48` is an in-mesh member we hold no route to; it
        // must Drop, never federate or egress (a config-legal broad self
        // prefix such as `fc00::/7` would otherwise capture it into
        // FederationEgress here while the data plane drops it). Without
        // this the two implementations diverge on an in-mesh ULA.
        if let (Some(prefix), Some(dest)) = (inputs.self_mesh_prefix, inputs.dest_address) {
            if prefix.contains(&dest) {
                return ForwardingDecision::Drop;
            }
        }
        if let Some(decision) = route_to_federation(inputs) {
            return decision;
        }
        return route_to_gateway(inputs);
    }

    // Step 1: local.
    if inputs.dest_thumb == inputs.self_thumb {
        return ForwardingDecision::Local;
    }

    // Step 2: direct neighbour. `candidates` is the link-neighbour
    // set (see module docs); membership here means we hold a
    // transport link to dest.
    if inputs
        .candidates
        .iter()
        .any(|c| c.thumb == inputs.dest_thumb)
    {
        return ForwardingDecision::Forward(inputs.dest_thumb);
    }

    if inputs.candidates.is_empty() {
        return ForwardingDecision::Drop;
    }

    // Step 3: greedy — skipped when self_coord is the non-root
    // bootstrap placeholder (would otherwise misdirect; see module
    // docs).
    if let Some(dest_coord) = inputs.dest_coord {
        if !is_non_root_placeholder(inputs.self_thumb, inputs.self_coord) {
            if let Some(self_d) = tree_distance(inputs.self_coord, dest_coord) {
                // Among peers, find those strictly closer than self.
                let greedy_pick = inputs
                    .candidates
                    .iter()
                    .filter_map(|c| {
                        tree_distance(&c.tree_coord, dest_coord).and_then(|d| {
                            if d < self_d {
                                Some((c, d))
                            } else {
                                None
                            }
                        })
                    })
                    .min_by(|a, b| {
                        // Primary: smaller tree distance.
                        a.1.cmp(&b.1)
                            // Secondary: smaller XOR distance to dest_thumb.
                            .then_with(|| {
                                xor_distance(&a.0.thumb, &inputs.dest_thumb)
                                    .cmp(&xor_distance(&b.0.thumb, &inputs.dest_thumb))
                            })
                            // Tertiary: lex-min thumbprint.
                            .then_with(|| a.0.thumb.cmp(&b.0.thumb))
                    });
                if let Some((c, _)) = greedy_pick {
                    return ForwardingDecision::Forward(c.thumb);
                }
            }
        }
    }

    // Step 4: snake fallback. Among all peers, pick the one with
    // the smallest XOR distance to `dest_thumb`.
    let snake_pick = inputs.candidates.iter().min_by(|a, b| {
        xor_distance(&a.thumb, &inputs.dest_thumb)
            .cmp(&xor_distance(&b.thumb, &inputs.dest_thumb))
            .then_with(|| a.thumb.cmp(&b.thumb))
    });
    match snake_pick {
        Some(c) => ForwardingDecision::Forward(c.thumb),
        None => ForwardingDecision::Drop,
    }
}

/// Policy-aware variant of [`pick_next_hop`] (Phase 2B.3, ADR-0044).
///
/// Same five-step algorithm; the difference is in Steps 3 (greedy)
/// and 4 (snake): instead of breaking ties with the hardcoded
/// `(XOR distance, lex-min thumb)` ordering, the algorithm collects
/// every candidate at the minimum tree-distance (greedy) or minimum
/// XOR-distance (snake) and passes that **tie set** through the
/// supplied [`crate::peer::SelectionPolicy`].
///
/// Semantics of policy failure modes:
///
/// - `SelectionFailure::NoCandidates` shouldn't happen because we
///   only invoke the policy with a non-empty tie set; if it does
///   (impl bug), we fall back to the deterministic `(XOR, lex)`
///   ordering inside the tie set.
/// - `SelectionFailure::AllFiltered` means the policy's per-tier /
///   per-link-quality predicate rejected every candidate. The
///   algorithm advances to the next step (greedy → snake; snake →
///   deterministic XOR/lex fallback over the full candidate set)
///   so a strict policy doesn't strand traffic when an
///   out-of-policy peer is still reachable.
///
/// Lexical-tiebreak-only policies (like
/// `crate::peer::SignalStrengthTopK`) stay deterministic.
/// Randomised policies (like `crate::peer::RandomReachable`) carry
/// their own seeded RNG — reproducible under the L18 madsim
/// multi-seed lane.
pub fn pick_next_hop_with_policy(
    inputs: &ForwardingInputs<'_>,
    policy: &dyn crate::peer::selection::SelectionPolicy,
) -> ForwardingDecision {
    // ADR-0077 / M5: non-member destinations take the federation-then-
    // gateway path. Neither selection is policy-tiebroken (longest-
    // prefix + nearest-by-tree-distance are deterministic); the
    // recursion toward the carrier/gateway thumbprint does run the
    // no-policy greedy/snake, which is sufficient for the one-hop
    // bench + the multi-hop sim.
    if !inputs.dest_is_member {
        if let Some(decision) = route_to_federation(inputs) {
            return decision;
        }
        return route_to_gateway(inputs);
    }
    // Steps 1, 2, drop-empty: same as the no-policy path (these are
    // structural decisions, not policy choices).
    if inputs.dest_thumb == inputs.self_thumb {
        return ForwardingDecision::Local;
    }
    if inputs
        .candidates
        .iter()
        .any(|c| c.thumb == inputs.dest_thumb)
    {
        return ForwardingDecision::Forward(inputs.dest_thumb);
    }
    if inputs.candidates.is_empty() {
        return ForwardingDecision::Drop;
    }

    // Step 3 with policy tiebreak: collect every peer strictly
    // closer than self (by tree distance), find the minimum
    // distance, and hand the min-distance tie set to the policy.
    if let Some(dest_coord) = inputs.dest_coord {
        if !is_non_root_placeholder(inputs.self_thumb, inputs.self_coord) {
            if let Some(self_d) = tree_distance(inputs.self_coord, dest_coord) {
                let mut closer: Vec<(&PeerCandidate, usize)> = inputs
                    .candidates
                    .iter()
                    .filter_map(|c| {
                        tree_distance(&c.tree_coord, dest_coord).and_then(|d| {
                            if d < self_d {
                                Some((c, d))
                            } else {
                                None
                            }
                        })
                    })
                    .collect();
                if !closer.is_empty() {
                    let min_d = closer.iter().map(|(_, d)| *d).min().expect("non-empty");
                    closer.retain(|(_, d)| *d == min_d);
                    let tie_set: Vec<PeerCandidate> =
                        closer.iter().map(|(c, _)| (*c).clone()).collect();
                    match policy.pick_next_hop(&tie_set, inputs.dest_thumb) {
                        Ok(t) => return ForwardingDecision::Forward(t),
                        Err(crate::peer::selection::SelectionFailure::AllFiltered) => {
                            // Policy rejected every candidate at this
                            // distance; advance to snake rather than
                            // strand traffic.
                        }
                        Err(crate::peer::selection::SelectionFailure::NoCandidates) => {
                            // Impl bug — fall back to deterministic
                            // pick within the same tie set.
                            if let Some((c, _)) = tie_set
                                .iter()
                                .map(|c| (c, xor_distance(&c.thumb, &inputs.dest_thumb)))
                                .min_by(|a, b| {
                                    a.1.cmp(&b.1).then_with(|| a.0.thumb.cmp(&b.0.thumb))
                                })
                            {
                                return ForwardingDecision::Forward(c.thumb);
                            }
                        }
                    }
                }
            }
        }
    }

    // Step 4 with policy tiebreak: find the minimum XOR distance,
    // collect the tie set, run policy. On AllFiltered, fall back
    // to the full deterministic `pick_next_hop` over the same
    // candidate set so an out-of-policy peer still routes a packet.
    let min_xor = inputs
        .candidates
        .iter()
        .map(|c| xor_distance(&c.thumb, &inputs.dest_thumb))
        .min()
        .expect("non-empty");
    let tie_set: Vec<PeerCandidate> = inputs
        .candidates
        .iter()
        .filter(|c| xor_distance(&c.thumb, &inputs.dest_thumb) == min_xor)
        .cloned()
        .collect();
    match policy.pick_next_hop(&tie_set, inputs.dest_thumb) {
        Ok(t) => ForwardingDecision::Forward(t),
        Err(_) => {
            // Deterministic fallback: lex-min thumb within the tie
            // set. Guarantees the packet still moves toward dest by
            // XOR distance even if the policy rejected everyone.
            let pick = tie_set
                .iter()
                .min_by_key(|c| c.thumb)
                .expect("tie_set is non-empty");
            ForwardingDecision::Forward(pick.thumb)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peer::selection::PeerTier;

    fn coord(root: [u8; 32], path: Vec<u16>) -> TreeCoordinate {
        TreeCoordinate {
            root_pubkey_thumbprint: root,
            root_sequence: 1,
            path,
        }
    }

    fn cand(thumb: [u8; 32], tc: TreeCoordinate) -> PeerCandidate {
        PeerCandidate {
            thumb: PubkeyThumbprint(thumb),
            tree_coord: tc,
            tier: PeerTier::Single,
            signal_strength: None,
            last_seen_ms: 0,
            is_gateway: false,
            federated_prefixes: Vec::new(),
        }
    }

    #[test]
    fn local_when_dest_is_self() {
        let r = [0xAA; 32];
        let self_c = coord(r, vec![1, 2]);
        let inputs = ForwardingInputs {
            self_thumb: PubkeyThumbprint([0x11; 32]),
            self_coord: &self_c,
            dest_thumb: PubkeyThumbprint([0x11; 32]),
            dest_coord: None,
            candidates: &[],
            dest_is_member: true,
            self_is_gateway: false,
            dest_address: None,
            self_federated_prefixes: &[],
            self_mesh_prefix: None,
        };
        assert_eq!(pick_next_hop(&inputs), ForwardingDecision::Local);
    }

    #[test]
    fn direct_neighbour_short_circuits() {
        let r = [0xAA; 32];
        let self_c = coord(r, vec![1, 2]);
        let dest_thumb = PubkeyThumbprint([0x22; 32]);
        // `candidates` IS the link-neighbour set (post-fix module
        // contract); dest in candidates means dest is reachable in
        // one hop.
        let cs = [cand([0x22; 32], coord(r, vec![1, 3]))];
        let inputs = ForwardingInputs {
            self_thumb: PubkeyThumbprint([0x11; 32]),
            self_coord: &self_c,
            dest_thumb,
            dest_coord: Some(&coord(r, vec![1, 3])),
            candidates: &cs,
            dest_is_member: true,
            self_is_gateway: false,
            dest_address: None,
            self_federated_prefixes: &[],
            self_mesh_prefix: None,
        };
        assert_eq!(
            pick_next_hop(&inputs),
            ForwardingDecision::Forward(dest_thumb)
        );
    }

    #[test]
    fn drops_when_peer_table_empty_and_not_self() {
        let r = [0xAA; 32];
        let self_c = coord(r, vec![1]);
        let inputs = ForwardingInputs {
            self_thumb: PubkeyThumbprint([0x11; 32]),
            self_coord: &self_c,
            dest_thumb: PubkeyThumbprint([0x22; 32]),
            dest_coord: Some(&coord(r, vec![2])),
            candidates: &[],
            dest_is_member: true,
            self_is_gateway: false,
            dest_address: None,
            self_federated_prefixes: &[],
            self_mesh_prefix: None,
        };
        assert_eq!(pick_next_hop(&inputs), ForwardingDecision::Drop);
    }

    #[test]
    fn greedy_picks_closer_subtree() {
        // Greedy is enabled only when self is root in this test
        // (path = [] AND root_thumb = self_thumb). For non-root
        // self we'd hit the placeholder guard.
        let self_thumb_bytes = [0x11; 32];
        let r = self_thumb_bytes;
        // self IS root (path=[], root=self_thumb).
        let self_c = coord(r, vec![]);
        let dest_c = coord(r, vec![2, 5, 9]);
        // self_d = 0 + 3 = 3.
        // Peer A at [2]: dist = 0 + 2 = 2 (closer).
        // Peer B at [1, 2]: dist = 1 + 3 = 4 (not closer).
        let a = cand([0xAA; 32], coord(r, vec![2]));
        let b = cand([0xBB; 32], coord(r, vec![1, 2]));
        let cs = [b, a.clone()];
        let inputs = ForwardingInputs {
            self_thumb: PubkeyThumbprint(self_thumb_bytes),
            self_coord: &self_c,
            dest_thumb: PubkeyThumbprint([0x99; 32]),
            dest_coord: Some(&dest_c),
            candidates: &cs,
            dest_is_member: true,
            self_is_gateway: false,
            dest_address: None,
            self_federated_prefixes: &[],
            self_mesh_prefix: None,
        };
        assert_eq!(pick_next_hop(&inputs), ForwardingDecision::Forward(a.thumb));
    }

    #[test]
    fn snake_fires_when_no_peer_strictly_closer() {
        let self_thumb_bytes = [0x10; 32];
        let r = self_thumb_bytes;
        let self_c = coord(r, vec![]); // self is root
        let dest_c = coord(r, vec![2]); // dest at depth 1; self_d = 1
        let p1 = cand([0x50; 32], coord(r, vec![3])); // dist = 0+1=1 — but not < 1
        let p2 = cand([0xC0; 32], coord(r, vec![4]));
        let cs = [p1.clone(), p2.clone()];
        let inputs = ForwardingInputs {
            self_thumb: PubkeyThumbprint(self_thumb_bytes),
            self_coord: &self_c,
            dest_thumb: PubkeyThumbprint([0xC1; 32]),
            dest_coord: Some(&dest_c),
            candidates: &cs,
            dest_is_member: true,
            self_is_gateway: false,
            dest_address: None,
            self_federated_prefixes: &[],
            self_mesh_prefix: None,
        };
        // Snake: dest_thumb 0xC1, peers 0x50 and 0xC0. XOR(0xC1, 0xC0)=0x01, XOR(0xC1, 0x50)=0x91 — pick p2.
        assert_eq!(
            pick_next_hop(&inputs),
            ForwardingDecision::Forward(p2.thumb)
        );
    }

    #[test]
    fn snake_only_when_dest_coord_unknown() {
        let r = [0xAA; 32];
        let self_c = coord(r, vec![1]);
        let near = cand([0x91; 32], coord(r, vec![2]));
        let far = cand([0x10; 32], coord(r, vec![3]));
        let cs = [far, near.clone()];
        let inputs = ForwardingInputs {
            self_thumb: PubkeyThumbprint([0x99; 32]),
            self_coord: &self_c,
            dest_thumb: PubkeyThumbprint([0x90; 32]),
            dest_coord: None, // unknown — skip greedy
            candidates: &cs,
            dest_is_member: true,
            self_is_gateway: false,
            dest_address: None,
            self_federated_prefixes: &[],
            self_mesh_prefix: None,
        };
        // XOR(0x90, 0x91)=0x01, XOR(0x90, 0x10)=0x80 — near wins.
        assert_eq!(
            pick_next_hop(&inputs),
            ForwardingDecision::Forward(near.thumb)
        );
    }

    #[test]
    fn cross_root_dest_coord_falls_back_to_snake() {
        let self_r = [0xAA; 32];
        let other_r = [0xBB; 32];
        let self_c = coord(self_r, vec![1]);
        let dest_c = coord(other_r, vec![5]); // different root
        let peer = cand([0x91; 32], coord(self_r, vec![1, 2]));
        let cs = [peer.clone()];
        let inputs = ForwardingInputs {
            self_thumb: PubkeyThumbprint([0x99; 32]),
            self_coord: &self_c,
            dest_thumb: PubkeyThumbprint([0x90; 32]),
            dest_coord: Some(&dest_c),
            candidates: &cs,
            dest_is_member: true,
            self_is_gateway: false,
            dest_address: None,
            self_federated_prefixes: &[],
            self_mesh_prefix: None,
        };
        // Greedy fails (different root → tree_distance None);
        // snake delivers to the only peer.
        assert_eq!(
            pick_next_hop(&inputs),
            ForwardingDecision::Forward(peer.thumb)
        );
    }

    #[test]
    fn snake_tie_break_by_lex_min_thumbprint() {
        let r = [0xAA; 32];
        let self_c = coord(r, vec![1]);
        // dest=0x80, peers 0x00 and 0xFF have XOR distances 0x80 and 0x7F.
        // 0xFF is closer (XOR=0x7F < 0x80) → wins.
        let p1 = cand([0x00; 32], coord(r, vec![2]));
        let p2 = cand([0xFF; 32], coord(r, vec![3]));
        let cs = [p1.clone(), p2.clone()];
        let inputs = ForwardingInputs {
            self_thumb: PubkeyThumbprint([0x55; 32]),
            self_coord: &self_c,
            dest_thumb: PubkeyThumbprint([0x80; 32]),
            dest_coord: None,
            candidates: &cs,
            dest_is_member: true,
            self_is_gateway: false,
            dest_address: None,
            self_federated_prefixes: &[],
            self_mesh_prefix: None,
        };
        assert_eq!(
            pick_next_hop(&inputs),
            ForwardingDecision::Forward(p2.thumb)
        );
    }

    /// Regression: when dest_thumb is NOT in the link-neighbour
    /// `candidates` slice (only in the runner's multi-hop peer-table
    /// view, which the runner now filters out before calling), Step
    /// 2 MUST NOT short-circuit. The decision falls through to
    /// greedy/snake against the actual link-neighbours.
    ///
    /// This is the input-shape regression that goes with the runner-
    /// side filter: pre-fix, the runner passed the full peer-table
    /// snapshot as `candidates`, and Step 2 returned `Forward(dest)`
    /// with no transport link. Post-fix, `candidates` is the
    /// link-neighbour set, so dest-in-candidates means dest IS
    /// directly reachable.
    #[test]
    fn dest_not_in_link_neighbours_does_not_short_circuit_step_2() {
        let r = [0xAA; 32];
        let self_c = coord(r, vec![1]);
        let dest_thumb = PubkeyThumbprint([0x22; 32]);
        // Single candidate is a different peer — dest is NOT
        // among the link-neighbours. Snake should pick the
        // available link-neighbour, not "forward to dest" directly.
        let only_neighbour = cand([0x44; 32], coord(r, vec![2, 1]));
        let cs = [only_neighbour.clone()];
        let inputs = ForwardingInputs {
            self_thumb: PubkeyThumbprint([0x11; 32]),
            self_coord: &self_c,
            dest_thumb,
            dest_coord: Some(&coord(r, vec![1, 3])),
            candidates: &cs,
            dest_is_member: true,
            self_is_gateway: false,
            dest_address: None,
            self_federated_prefixes: &[],
            self_mesh_prefix: None,
        };
        let decision = pick_next_hop(&inputs);
        assert_ne!(
            decision,
            ForwardingDecision::Forward(dest_thumb),
            "must not forward to a peer we have no transport link to",
        );
        assert_eq!(
            decision,
            ForwardingDecision::Forward(only_neighbour.thumb),
            "should forward via the available link-neighbour",
        );
    }

    /// Regression: non-root self with the bootstrap placeholder
    /// (`path = []` AND `root != self`) must NOT run greedy with a
    /// degenerate self-distance, which would admit any peer whose
    /// `path.len() < dest_coord.path.len()` regardless of subtree.
    /// Falls through to snake.
    #[test]
    fn non_root_placeholder_skips_greedy_falls_through_to_snake() {
        let other_root = [0xAA; 32];
        let self_thumb = PubkeyThumbprint([0x11; 32]);
        // Placeholder: root = other_root, path = [].
        let self_c = coord(other_root, vec![]);
        let dest_thumb = PubkeyThumbprint([0x99; 32]);
        let dest_c = coord(other_root, vec![2, 5, 9]);
        // Peer A: deeper than dest_c (greedy would pick this if
        // enabled — `tree_distance(self=[], A=[2])` = 1 vs.
        // `self_d = 3`, so A < self_d). The placeholder guard
        // suppresses greedy; snake picks by XOR-distance to
        // dest_thumb instead.
        let a = cand([0xAA; 32], coord(other_root, vec![2]));
        let b = cand([0x98; 32], coord(other_root, vec![7])); // close XOR to dest=0x99
        let cs = [a, b.clone()];
        let inputs = ForwardingInputs {
            self_thumb,
            self_coord: &self_c,
            dest_thumb,
            dest_coord: Some(&dest_c),
            candidates: &cs,
            dest_is_member: true,
            self_is_gateway: false,
            dest_address: None,
            self_federated_prefixes: &[],
            self_mesh_prefix: None,
        };
        // Snake picks `b` (XOR(0x99, 0x98)=0x01 < XOR(0x99, 0xAA)=0x33).
        assert_eq!(pick_next_hop(&inputs), ForwardingDecision::Forward(b.thumb));
    }

    // --- gateway routing (ADR-0077) -------------------------------------

    fn gw_cand(thumb: [u8; 32], tc: TreeCoordinate) -> PeerCandidate {
        PeerCandidate {
            is_gateway: true,
            ..cand(thumb, tc)
        }
    }

    #[test]
    fn non_member_dest_with_self_gateway_egresses() {
        // ADR-0077 loop guard 1: a gateway terminates a non-member
        // destination locally, never forwarding it.
        let r = [0xAA; 32];
        let self_c = coord(r, vec![]);
        let cs = [gw_cand([0x22; 32], coord(r, vec![1]))];
        let inputs = ForwardingInputs {
            self_thumb: PubkeyThumbprint([0x11; 32]),
            self_coord: &self_c,
            dest_thumb: PubkeyThumbprint([0; 32]),
            dest_coord: None,
            candidates: &cs,
            dest_is_member: false,
            self_is_gateway: true,
            dest_address: None,
            self_federated_prefixes: &[],
            self_mesh_prefix: None,
        };
        assert_eq!(pick_next_hop(&inputs), ForwardingDecision::Egress);
    }

    #[test]
    fn non_member_dest_routes_toward_direct_gateway() {
        // A non-gateway client forwards a non-member dest toward the
        // gateway, which here is a direct neighbour → ToGateway(gw).
        let r = [0xAA; 32];
        let self_c = coord(r, vec![]); // self is root
        let gw = gw_cand([0x22; 32], coord(r, vec![1]));
        let cs = [gw.clone()];
        let inputs = ForwardingInputs {
            self_thumb: PubkeyThumbprint([0x11; 32]),
            self_coord: &self_c,
            dest_thumb: PubkeyThumbprint([0; 32]),
            dest_coord: None,
            candidates: &cs,
            dest_is_member: false,
            self_is_gateway: false,
            dest_address: None,
            self_federated_prefixes: &[],
            self_mesh_prefix: None,
        };
        assert_eq!(
            pick_next_hop(&inputs),
            ForwardingDecision::ToGateway(gw.thumb)
        );
    }

    #[test]
    fn non_member_dest_with_no_gateway_drops() {
        let r = [0xAA; 32];
        let self_c = coord(r, vec![]);
        // A non-gateway neighbour — no egress path.
        let cs = [cand([0x22; 32], coord(r, vec![1]))];
        let inputs = ForwardingInputs {
            self_thumb: PubkeyThumbprint([0x11; 32]),
            self_coord: &self_c,
            dest_thumb: PubkeyThumbprint([0; 32]),
            dest_coord: None,
            candidates: &cs,
            dest_is_member: false,
            self_is_gateway: false,
            dest_address: None,
            self_federated_prefixes: &[],
            self_mesh_prefix: None,
        };
        assert_eq!(pick_next_hop(&inputs), ForwardingDecision::Drop);
    }

    #[test]
    fn nearest_gateway_selected_by_tree_distance() {
        // Two gateways; the nearer one (by tree distance from self) is
        // chosen. self is root [], gw_near at [1] (dist 1), gw_far at
        // [2,3,4] (dist 3). Both direct neighbours → ToGateway carries
        // the chosen gateway's own thumb.
        let r = [0x11; 32];
        let self_c = coord(r, vec![]); // self is root
        let gw_near = gw_cand([0x30; 32], coord(r, vec![1]));
        let gw_far = gw_cand([0x40; 32], coord(r, vec![2, 3, 4]));
        let cs = [gw_far, gw_near.clone()];
        let inputs = ForwardingInputs {
            self_thumb: PubkeyThumbprint(r),
            self_coord: &self_c,
            dest_thumb: PubkeyThumbprint([0; 32]),
            dest_coord: None,
            candidates: &cs,
            dest_is_member: false,
            self_is_gateway: false,
            dest_address: None,
            self_federated_prefixes: &[],
            self_mesh_prefix: None,
        };
        assert_eq!(
            pick_next_hop(&inputs),
            ForwardingDecision::ToGateway(gw_near.thumb)
        );
    }

    // --- federation routing (M5, scoped federation adverts) --------------

    fn pfx(bytes: [u8; 16], len: u8) -> Ipv6Prefix {
        Ipv6Prefix::new(bytes, len).expect("canonical prefix")
    }

    fn fed_cand(thumb: [u8; 32], tc: TreeCoordinate, prefixes: Vec<Ipv6Prefix>) -> PeerCandidate {
        PeerCandidate {
            federated_prefixes: prefixes,
            ..cand(thumb, tc)
        }
    }

    /// A peer-Site ULA destination inside fd99:aabb::/32.
    fn fed_dest() -> Ipv6Address {
        Ipv6Address([
            0xfd, 0x99, 0xaa, 0xbb, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
        ])
    }

    fn fed_dest_prefix32() -> Ipv6Prefix {
        pfx(
            [0xfd, 0x99, 0xaa, 0xbb, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            32,
        )
    }

    /// M5 loop guard (the federation mirror of ADR-0077 loop guard 1) +
    /// longest-prefix-match precedence: a node whose OWN federated
    /// prefix covers the destination egresses locally — even when it is
    /// also an internet gateway (the federated /32 is more specific
    /// than the internet's implicit ::/0) and even when a peer carrier
    /// also advertises the prefix (self-coverage never forwards).
    #[test]
    fn non_member_dest_in_self_federated_prefix_federation_egresses() {
        let r = [0xAA; 32];
        let self_c = coord(r, vec![]);
        let self_pfx = [fed_dest_prefix32()];
        // A peer carrier for the same prefix AND a peer gateway — both
        // must lose to self-coverage.
        let carrier = fed_cand([0x22; 32], coord(r, vec![1]), vec![fed_dest_prefix32()]);
        let gw = gw_cand([0x33; 32], coord(r, vec![2]));
        let cs = [carrier, gw];
        let inputs = ForwardingInputs {
            self_thumb: PubkeyThumbprint([0x11; 32]),
            self_coord: &self_c,
            dest_thumb: PubkeyThumbprint([0; 32]),
            dest_coord: None,
            candidates: &cs,
            dest_is_member: false,
            self_is_gateway: true, // internet gateway too — federation still wins
            dest_address: Some(fed_dest()),
            self_federated_prefixes: &self_pfx,
            self_mesh_prefix: None,
        };
        assert_eq!(pick_next_hop(&inputs), ForwardingDecision::FederationEgress);
    }

    /// A client routes a federated destination toward the advertising
    /// carrier (direct neighbour → `ToFederation(carrier)`), and the
    /// federation match beats a present internet gateway (LPM: the /32
    /// is more specific than ::/0).
    #[test]
    fn non_member_dest_routes_toward_federation_carrier_not_gateway() {
        let r = [0xAA; 32];
        let self_c = coord(r, vec![]);
        let carrier = fed_cand([0x22; 32], coord(r, vec![1]), vec![fed_dest_prefix32()]);
        let gw = gw_cand([0x33; 32], coord(r, vec![2]));
        let cs = [carrier.clone(), gw];
        let inputs = ForwardingInputs {
            self_thumb: PubkeyThumbprint([0x11; 32]),
            self_coord: &self_c,
            dest_thumb: PubkeyThumbprint([0; 32]),
            dest_coord: None,
            candidates: &cs,
            dest_is_member: false,
            self_is_gateway: false,
            dest_address: Some(fed_dest()),
            self_federated_prefixes: &[],
            self_mesh_prefix: None,
        };
        assert_eq!(
            pick_next_hop(&inputs),
            ForwardingDecision::ToFederation(carrier.thumb)
        );
    }

    /// Carrier choice is longest-prefix-first: a farther carrier with a
    /// more specific matching prefix beats a nearer carrier with a
    /// broader one (standard LPM route semantics, deterministic L18).
    #[test]
    fn federation_longest_prefix_beats_nearer_broader_carrier() {
        let r = [0xAA; 32];
        let self_c = coord(r, vec![]);
        // Specific /32 carrier, deeper in the tree (distance 3).
        let specific = fed_cand(
            [0x22; 32],
            coord(r, vec![2, 3, 4]),
            vec![fed_dest_prefix32()],
        );
        // Broad /8 carrier (covers all of fd00::/8), one hop away.
        let broad = fed_cand(
            [0x33; 32],
            coord(r, vec![1]),
            vec![pfx([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 8)],
        );
        let cs = [broad, specific.clone()];
        let inputs = ForwardingInputs {
            self_thumb: PubkeyThumbprint([0x11; 32]),
            self_coord: &self_c,
            dest_thumb: PubkeyThumbprint([0; 32]),
            dest_coord: None,
            candidates: &cs,
            dest_is_member: false,
            self_is_gateway: false,
            dest_address: Some(fed_dest()),
            self_federated_prefixes: &[],
            self_mesh_prefix: None,
        };
        // Both are direct neighbours; the /32 carrier wins despite the
        // larger tree distance.
        assert_eq!(
            pick_next_hop(&inputs),
            ForwardingDecision::ToFederation(specific.thumb)
        );
    }

    /// A non-member destination outside every federated prefix falls
    /// through to the ordinary internet-gateway path unchanged.
    #[test]
    fn non_federated_dest_falls_through_to_gateway_path() {
        let r = [0xAA; 32];
        let self_c = coord(r, vec![]);
        // Carrier for an unrelated prefix + a gateway.
        let carrier = fed_cand(
            [0x22; 32],
            coord(r, vec![1]),
            vec![pfx(
                [0xfd, 0x11, 0x22, 0x33, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                32,
            )],
        );
        let gw = gw_cand([0x33; 32], coord(r, vec![2]));
        let cs = [carrier, gw.clone()];
        let internet_dest = Ipv6Address([
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
        ]);
        let inputs = ForwardingInputs {
            self_thumb: PubkeyThumbprint([0x11; 32]),
            self_coord: &self_c,
            dest_thumb: PubkeyThumbprint([0; 32]),
            dest_coord: None,
            candidates: &cs,
            dest_is_member: false,
            self_is_gateway: false,
            dest_address: Some(internet_dest),
            self_federated_prefixes: &[],
            self_mesh_prefix: None,
        };
        assert_eq!(
            pick_next_hop(&inputs),
            ForwardingDecision::ToGateway(gw.thumb)
        );
    }

    /// ADR-0082: a ULA destination with NO federated coverage anywhere
    /// drops — it never routes toward the internet gateway (neither
    /// `ToGateway` toward a peer gateway nor `Egress` on a gateway
    /// self), because a ULA is not internet-routable and would leak.
    #[test]
    fn unrouted_ula_dest_drops_never_routes_to_gateway() {
        let r = [0xAA; 32];
        let self_c = coord(r, vec![]);
        let gw = gw_cand([0x33; 32], coord(r, vec![1]));
        let cs = [gw];
        for self_is_gateway in [false, true] {
            let inputs = ForwardingInputs {
                self_thumb: PubkeyThumbprint([0x11; 32]),
                self_coord: &self_c,
                dest_thumb: PubkeyThumbprint([0; 32]),
                dest_coord: None,
                candidates: &cs,
                dest_is_member: false,
                self_is_gateway,
                dest_address: Some(fed_dest()), // ULA, nobody covers it
                self_federated_prefixes: &[],
                self_mesh_prefix: None,
            };
            assert_eq!(
                pick_next_hop(&inputs),
                ForwardingDecision::Drop,
                "self_is_gateway={self_is_gateway}"
            );
        }
    }

    /// ADR-0082 breadth bound (the routing-core mirror of the daemon
    /// regression test): a candidate advertising `::/0` — a valid
    /// canonical prefix — must NOT capture a globally-routable
    /// destination; federation is bounded to ULA space, so the internet
    /// destination takes the ordinary gateway path.
    #[test]
    fn broad_federated_advert_cannot_capture_global_dest() {
        let r = [0xAA; 32];
        let self_c = coord(r, vec![]);
        let default_route = pfx([0u8; 16], 0); // ::/0
        let hijacker = fed_cand([0x22; 32], coord(r, vec![1]), vec![default_route]);
        let gw = gw_cand([0x33; 32], coord(r, vec![2]));
        let cs = [hijacker, gw.clone()];
        let internet_dest = Ipv6Address([
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
        ]);
        let inputs = ForwardingInputs {
            self_thumb: PubkeyThumbprint([0x11; 32]),
            self_coord: &self_c,
            dest_thumb: PubkeyThumbprint([0; 32]),
            dest_coord: None,
            candidates: &cs,
            dest_is_member: false,
            self_is_gateway: false,
            dest_address: Some(internet_dest),
            self_federated_prefixes: &[],
            self_mesh_prefix: None,
        };
        assert_eq!(
            pick_next_hop(&inputs),
            ForwardingDecision::ToGateway(gw.thumb)
        );
    }

    /// No `dest_address` → federation routing is skipped entirely (the
    /// caller had no address to prefix-match); the gateway path decides.
    #[test]
    fn no_dest_address_skips_federation_routing() {
        let r = [0xAA; 32];
        let self_c = coord(r, vec![]);
        let self_pfx = [fed_dest_prefix32()];
        let inputs = ForwardingInputs {
            self_thumb: PubkeyThumbprint([0x11; 32]),
            self_coord: &self_c,
            dest_thumb: PubkeyThumbprint([0; 32]),
            dest_coord: None,
            candidates: &[],
            dest_is_member: false,
            self_is_gateway: true,
            dest_address: None, // no address — self prefixes can't match
            self_federated_prefixes: &self_pfx,
            self_mesh_prefix: None,
        };
        assert_eq!(pick_next_hop(&inputs), ForwardingDecision::Egress);
    }

    /// The policy-tiebroken entry point takes the same
    /// federation-before-gateway path for a non-member destination.
    #[test]
    fn policy_path_also_routes_federation_first() {
        let r = [0xAA; 32];
        let self_c = coord(r, vec![]);
        let carrier = fed_cand([0x22; 32], coord(r, vec![1]), vec![fed_dest_prefix32()]);
        let gw = gw_cand([0x33; 32], coord(r, vec![2]));
        let cs = [carrier.clone(), gw];
        let inputs = ForwardingInputs {
            self_thumb: PubkeyThumbprint([0x11; 32]),
            self_coord: &self_c,
            dest_thumb: PubkeyThumbprint([0; 32]),
            dest_coord: None,
            candidates: &cs,
            dest_is_member: false,
            self_is_gateway: false,
            dest_address: Some(fed_dest()),
            self_federated_prefixes: &[],
            self_mesh_prefix: None,
        };
        let policy = crate::peer::selection::SignalStrengthTopK::new(1);
        assert_eq!(
            pick_next_hop_with_policy(&inputs, &policy),
            ForwardingDecision::ToFederation(carrier.thumb)
        );
    }

    // --- pick_next_hop_with_policy (Phase 2B.3 / ADR-0044) ---------------

    use crate::peer::selection::{RandomReachable, SignalStrengthTopK};

    /// Adapter so we can pass the deterministic-policy impls
    /// directly. The trait is object-safe (no generics, no
    /// associated types).
    fn run_with<P: crate::peer::selection::SelectionPolicy>(
        inputs: &ForwardingInputs<'_>,
        policy: &P,
    ) -> ForwardingDecision {
        pick_next_hop_with_policy(inputs, policy)
    }

    #[test]
    fn policy_path_passes_through_local_and_direct() {
        // Steps 1+2 should bypass the policy entirely.
        let r = [0xAA; 32];
        let self_c = coord(r, vec![]);
        let dest_thumb = PubkeyThumbprint([0x22; 32]);
        let cs = [cand([0x22; 32], coord(r, vec![1]))];
        let inputs = ForwardingInputs {
            self_thumb: PubkeyThumbprint([0x22; 32]),
            self_coord: &self_c,
            dest_thumb,
            dest_coord: None,
            candidates: &cs,
            dest_is_member: true,
            self_is_gateway: false,
            dest_address: None,
            self_federated_prefixes: &[],
            self_mesh_prefix: None,
        };
        let policy = SignalStrengthTopK::new(1);
        assert_eq!(run_with(&inputs, &policy), ForwardingDecision::Local);

        let inputs = ForwardingInputs {
            self_thumb: PubkeyThumbprint([0x10; 32]),
            self_coord: &self_c,
            dest_thumb,
            dest_coord: None,
            candidates: &cs,
            dest_is_member: true,
            self_is_gateway: false,
            dest_address: None,
            self_federated_prefixes: &[],
            self_mesh_prefix: None,
        };
        assert_eq!(
            run_with(&inputs, &policy),
            ForwardingDecision::Forward(dest_thumb),
        );
    }

    #[test]
    fn policy_breaks_greedy_tie_via_signal_strength() {
        // Two peers at IDENTICAL tree distance to dest; the policy
        // chooses by signal strength. Without the policy, the
        // deterministic tiebreak would be (XOR, lex-min thumb).
        //
        // (XOR ties don't exist for distinct thumbprints — equal
        // XOR-distance over 32 bytes forces equal thumbs — so the
        // realistic tie case is greedy, where multiple peers can
        // sit at the same tree-distance from `dest_coord`.)
        let self_thumb_bytes = [0xAA; 32];
        let r = self_thumb_bytes; // self is root → path = []
        let self_c = coord(r, vec![]);
        let dest_thumb = PubkeyThumbprint([0xCC; 32]);
        let dest_c = coord(r, vec![5, 5, 5]); // depth 3
                                              // Three peers all at depth 1: each has tree_distance = 3 to dest.
        let p_low_sig = PeerCandidate {
            thumb: PubkeyThumbprint([0x10; 32]),
            tree_coord: coord(r, vec![1]),
            tier: PeerTier::Single,
            signal_strength: Some(50),
            last_seen_ms: 0,
            is_gateway: false,
            federated_prefixes: Vec::new(),
        };
        let p_mid_sig = PeerCandidate {
            thumb: PubkeyThumbprint([0x20; 32]),
            tree_coord: coord(r, vec![2]),
            tier: PeerTier::Single,
            signal_strength: Some(100),
            last_seen_ms: 0,
            is_gateway: false,
            federated_prefixes: Vec::new(),
        };
        let p_high_sig = PeerCandidate {
            thumb: PubkeyThumbprint([0x30; 32]),
            tree_coord: coord(r, vec![3]),
            tier: PeerTier::Single,
            signal_strength: Some(200),
            last_seen_ms: 0,
            is_gateway: false,
            federated_prefixes: Vec::new(),
        };
        // Explanatory shape — the real test runs against `inputs2`
        // below, which uses depth-1 peers + a dest with first port
        // matching the peers' port (so peer_d < self_d).
        let _cs_unused = [p_low_sig.clone(), p_mid_sig.clone(), p_high_sig.clone()];
        let _dest_c_unused = dest_c;
        // Sanity: self_d = 3 (path=[] to path=[5,5,5]); all peers at
        // depth 1 have distance 3 too — wait, that means none are
        // STRICTLY closer. The greedy step requires `< self_d`.
        //
        // Fix: bring dest deeper so self_d > peer_d. dest at depth 4:
        // self_d = 4; peers at depth 1 → peer_d = 1 + 3 = 4 still.
        // Actually with self at root (path=[]) and a peer at [p],
        // dist(self, peer) = 1 + 0 = 1 (the path differs at index 0).
        // Then dist(peer, dest) = (1 + 3) - 0 = 4 if peer's first
        // port doesn't match dest's. Hmm — re-derive.
        //
        // tree_distance(a,b) = (a.path - common) + (b.path - common).
        // self=[], peer=[1], dest=[5,5,5]:
        //   self<->peer: common=0; (0-0)+(1-0) = 1
        //   self<->dest: common=0; (0-0)+(3-0) = 3
        //   peer<->dest: common=0 (peer[0]=1, dest[0]=5); (1-0)+(3-0) = 4
        // So peer is FURTHER than self from dest → not eligible for greedy.
        //
        // To force a tie at minimum distance < self_d, we need peers
        // whose path[0] == dest.path[0]. Use dest=[1,1,1] (depth 3,
        // self_d=3) and peers at [1]: peer_d=(1-1)+(3-1)=2 < 3.
        let dest_c2 = coord(r, vec![1, 1, 1]);
        let inputs2 = ForwardingInputs {
            self_thumb: PubkeyThumbprint(self_thumb_bytes),
            self_coord: &self_c,
            dest_thumb,
            dest_coord: Some(&dest_c2),
            candidates: &[
                PeerCandidate {
                    tree_coord: coord(r, vec![1]),
                    ..p_low_sig.clone()
                },
                PeerCandidate {
                    tree_coord: coord(r, vec![1]),
                    ..p_mid_sig.clone()
                },
                PeerCandidate {
                    tree_coord: coord(r, vec![1]),
                    ..p_high_sig.clone()
                },
            ],
            dest_is_member: true,
            self_is_gateway: false,
            dest_address: None,
            self_federated_prefixes: &[],
            self_mesh_prefix: None,
        };
        // self_d = 3; all three peers at distance (1-1)+(3-1) = 2 → tie.
        // Without policy: (XOR to 0xCC, then lex-min thumb).
        //   XOR(0x10, 0xCC) = 0xDC (then 32-byte 0xCC)
        //   XOR(0x20, 0xCC) = 0xEC
        //   XOR(0x30, 0xCC) = 0xFC
        // p_low has the smallest XOR distance → wins without policy.
        assert_eq!(
            pick_next_hop(&inputs2),
            ForwardingDecision::Forward(p_low_sig.thumb),
        );
        // With SignalStrengthTopK(1): top-1 by signal = p_high_sig.
        let policy = SignalStrengthTopK::new(1);
        assert_eq!(
            run_with(&inputs2, &policy),
            ForwardingDecision::Forward(p_high_sig.thumb),
        );
    }

    #[test]
    fn policy_all_filtered_falls_through_to_deterministic_snake() {
        // Single candidate with NO signal strength → SignalStrengthTopK
        // rejects (AllFiltered). The wrapper must fall back to the
        // deterministic XOR-lex pick rather than dropping.
        let r = [0xAA; 32];
        let self_c = coord(r, vec![]);
        let dest_thumb = PubkeyThumbprint([0x80; 32]);
        let p = cand([0x70; 32], coord(r, vec![2])); // signal_strength = None
        let cs = [p.clone()];
        let inputs = ForwardingInputs {
            self_thumb: PubkeyThumbprint([0x05; 32]),
            self_coord: &self_c,
            dest_thumb,
            dest_coord: None,
            candidates: &cs,
            dest_is_member: true,
            self_is_gateway: false,
            dest_address: None,
            self_federated_prefixes: &[],
            self_mesh_prefix: None,
        };
        let policy = SignalStrengthTopK::new(1);
        // AllFiltered → fallback to lex-min thumb in the tie set
        // (single-element tie set = the peer itself).
        assert_eq!(
            run_with(&inputs, &policy),
            ForwardingDecision::Forward(p.thumb),
        );
    }

    #[test]
    fn random_reachable_under_policy_is_deterministic_with_seed() {
        // Two seeded RandomReachable policies with the same seed
        // must produce identical forwarding decisions over the same
        // input sequence (L18).
        let r = [0xAA; 32];
        let self_c = coord(r, vec![]);
        let dest_thumb = PubkeyThumbprint([0x80; 32]);
        let p_a = PeerCandidate {
            thumb: PubkeyThumbprint([0x70; 32]),
            tree_coord: coord(r, vec![2]),
            tier: PeerTier::Single,
            signal_strength: None,
            last_seen_ms: 1_000,
            is_gateway: false,
            federated_prefixes: Vec::new(),
        };
        let p_b = PeerCandidate {
            thumb: PubkeyThumbprint([0x90; 32]),
            tree_coord: coord(r, vec![3]),
            tier: PeerTier::Single,
            signal_strength: None,
            last_seen_ms: 1_000,
            is_gateway: false,
            federated_prefixes: Vec::new(),
        };
        let cs = [p_a, p_b];
        let inputs = ForwardingInputs {
            self_thumb: PubkeyThumbprint([0x05; 32]),
            self_coord: &self_c,
            dest_thumb,
            dest_coord: None,
            candidates: &cs,
            dest_is_member: true,
            self_is_gateway: false,
            dest_address: None,
            self_federated_prefixes: &[],
            self_mesh_prefix: None,
        };
        let clock = std::sync::Arc::new(prudent_core::clock::FixedClock::new(1_000));
        let policy_1 = RandomReachable::from_seed([0x42; 32], clock.clone(), u64::MAX);
        let policy_2 = RandomReachable::from_seed([0x42; 32], clock, u64::MAX);
        let d1 = run_with(&inputs, &policy_1);
        let d2 = run_with(&inputs, &policy_2);
        assert_eq!(d1, d2);
    }
}

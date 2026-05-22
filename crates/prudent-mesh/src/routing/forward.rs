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
    /// No suitable next-hop (peer table empty). Caller decides
    /// whether to queue + retry or drop.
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
}

/// True when `self_coord` is the runner's non-root bootstrap
/// placeholder: `path == []` AND `root_pubkey_thumbprint !=
/// self_thumb`. In that state, `tree_distance(self_coord, dest_coord)`
/// reports `dest_coord.path.len()` regardless of subtree, which would
/// miscue greedy. The forwarding decision falls through to snake.
fn is_non_root_placeholder(self_thumb: PubkeyThumbprint, self_coord: &TreeCoordinate) -> bool {
    self_coord.path.is_empty() && self_coord.root_pubkey_thumbprint != self_thumb.0
}

/// Pure forwarding decision. See module docs for the algorithm.
pub fn pick_next_hop(inputs: &ForwardingInputs<'_>) -> ForwardingDecision {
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
        };
        // Snake picks `b` (XOR(0x99, 0x98)=0x01 < XOR(0x99, 0xAA)=0x33).
        assert_eq!(pick_next_hop(&inputs), ForwardingDecision::Forward(b.thumb));
    }
}

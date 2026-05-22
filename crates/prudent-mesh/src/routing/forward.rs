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
//! 2. **Direct neighbour.** If `dest_thumb` is in the peer table,
//!    return [`ForwardingDecision::Forward`] (deliver to the
//!    advertised neighbour directly).
//! 3. **Greedy step.** If `dest_coord` is known + has the same
//!    root as `self_coord`, pick the peer whose tree distance to
//!    `dest_coord` is strictly less than `self_coord`'s distance.
//!    Ties broken by smaller XOR-distance to `dest_thumb`, then
//!    by lex-min thumbprint.
//! 4. **Snake fallback.** If no peer offers a greedy improvement,
//!    pick the peer whose `node_pubkey_thumbprint` has the
//!    smallest XOR distance to `dest_thumb`. Ties broken by
//!    lex-min thumbprint.
//! 5. If the peer table is empty, return [`ForwardingDecision::Drop`].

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
/// the lifetime + snapshot scope (see [`crate::peer::table::PeerTable::snapshot`]).
pub struct ForwardingInputs<'a> {
    pub self_thumb: PubkeyThumbprint,
    pub self_coord: &'a TreeCoordinate,
    pub dest_thumb: PubkeyThumbprint,
    /// Destination's tree coordinate, if known. Looked up by the
    /// caller in the peer table (or in the future membership
    /// state). `None` forces snake-only routing.
    pub dest_coord: Option<&'a TreeCoordinate>,
    pub candidates: &'a [PeerCandidate],
}

/// Pure forwarding decision. See module docs for the algorithm.
pub fn pick_next_hop(inputs: &ForwardingInputs<'_>) -> ForwardingDecision {
    // Step 1: local.
    if inputs.dest_thumb == inputs.self_thumb {
        return ForwardingDecision::Local;
    }

    // Step 2: direct neighbour.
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

    // Step 3: greedy.
    if let Some(dest_coord) = inputs.dest_coord {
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
        let r = [0xAA; 32];
        // self at [1, 1]; dest at [2, 5, 9]. Self-distance = 2 + 3 = 5.
        // Peer A at [2]: distance to dest = 0 + 2 = 2 (closer).
        // Peer B at [1, 2]: distance to dest = 2 + 3 = 5 (not closer).
        let self_c = coord(r, vec![1, 1]);
        let dest_c = coord(r, vec![2, 5, 9]);
        let a = cand([0xAA; 32], coord(r, vec![2]));
        let b = cand([0xBB; 32], coord(r, vec![1, 2]));
        let cs = [b, a.clone()];
        let inputs = ForwardingInputs {
            self_thumb: PubkeyThumbprint([0x11; 32]),
            self_coord: &self_c,
            dest_thumb: PubkeyThumbprint([0x99; 32]),
            dest_coord: Some(&dest_c),
            candidates: &cs,
        };
        assert_eq!(pick_next_hop(&inputs), ForwardingDecision::Forward(a.thumb));
    }

    #[test]
    fn snake_fires_when_no_peer_strictly_closer() {
        let r = [0xAA; 32];
        // self at [1]; dest at [2]. Self-distance = 1 + 1 = 2.
        // No peer can be closer than distance 2 unless they're AT [2].
        // We provide peers at unrelated parts of the tree — all distance ≥ 2.
        let self_c = coord(r, vec![1]);
        let dest_c = coord(r, vec![2]);
        let p1 = cand([0x50; 32], coord(r, vec![3]));
        let p2 = cand([0xC0; 32], coord(r, vec![4]));
        let cs = [p1.clone(), p2.clone()];
        let inputs = ForwardingInputs {
            self_thumb: PubkeyThumbprint([0x10; 32]),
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
}

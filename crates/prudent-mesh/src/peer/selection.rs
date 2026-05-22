//! Tier-aware peer-selection policy (L14 day-one).
//!
//! Lesson L14:
//!
//! > Different link classes want different selection strategies. The
//! > trait shape (RoundRobin / RandomReachable / SignalStrengthTopK)
//! > should be in early; retrofitting per-tier policies after the fact
//! > is painful.
//!
//! Phase 2B.1 ships the trait + the [`PeerTier`] enum + a
//! [`RoundRobin`] reference impl. The non-default impls
//! ([`SelectionPolicy`]-conforming `RandomReachable` and
//! `SignalStrengthTopK`) land in Phase 2B.3 with the forwarding
//! engine.
//!
//! Prudent is single-tier per `CLAUDE.md` "What Prudent does not do",
//! so the [`PeerTier`] enum currently has one variant — but the enum
//! lives in the API today so future tier additions are an additive
//! change (new variant), not a refactor of every consumer (which is
//! exactly what L14 warns against).
//!
//! # Relationship to `pick_next_hop`
//!
//! Phase 2B.2's [`super::super::routing::forward::pick_next_hop`] is
//! the deterministic forwarding decision (`MESH_ROUTING §3.5`):
//! greedy step (closer tree distance), snake fallback (XOR distance),
//! deterministic tiebreaks. The greedy / snake metrics are NOT
//! tier-aware — every peer is treated identically.
//!
//! `SelectionPolicy` is the **tier-aware tie-break filter** that
//! 2B.3 will layer on top: when greedy or snake produces multiple
//! candidates at equal distance, the active policy chooses among
//! them (`RoundRobin` / `RandomReachable` / `SignalStrengthTopK`
//! per L14). The trait is intentionally separate from `pick_next_hop`
//! today because the forwarding algorithm is policy-independent;
//! 2B.3 introduces the integration point inside the greedy + snake
//! candidate-filter steps. Not orphaned — held for 2B.3 integration.

use core::sync::atomic::{AtomicUsize, Ordering};

use prudent_core::identity::PubkeyThumbprint;
use prudent_core::routing::TreeCoordinate;

/// Connectivity tier of a peer link. Single-tier in v1 per
/// `CLAUDE.md` "What Prudent does not do"; the enum is the L14
/// day-one shape so future tier additions are an additive change.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum PeerTier {
    /// The only tier in v1. Future tier additions (e.g.,
    /// `RadioHaLow`, `Lora`, `Cellular`) are an additive change.
    Single,
}

/// A peer candidate the forwarding engine considers when picking a
/// next-hop. Constructed from the local view of the peer table by
/// the routing runtime.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PeerCandidate {
    pub thumb: PubkeyThumbprint,
    pub tree_coord: TreeCoordinate,
    pub tier: PeerTier,
    /// Radio link signal strength on a 0..=255 scale; `None` for
    /// non-radio links. Consumed by the future
    /// `SignalStrengthTopK` policy.
    pub signal_strength: Option<u8>,
    /// Epoch ms of the last advertisement received from this peer.
    /// Consumed by the future `RandomReachable` policy + by the
    /// election state machine's staleness checks.
    pub last_seen_ms: u64,
}

/// Discriminated reason a [`SelectionPolicy`] returned no peer (L11).
/// 2B.3's production impls (`RandomReachable`, `SignalStrengthTopK`)
/// surface each path explicitly so operator dashboards can
/// distinguish "no candidates" from "all candidates filtered out by
/// the tier/health predicate".
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SelectionFailure {
    /// The caller passed an empty candidate slice.
    NoCandidates,
    /// Candidates existed but the policy filtered all of them out
    /// (e.g. wrong tier, below signal-strength threshold, or — for
    /// the future greedy-engaged path — no peer was strictly closer
    /// to the target than `self`).
    AllFiltered,
}

/// Strategy by which the forwarding engine picks a next-hop from the
/// available peer candidates. Implementations of this trait are
/// pluggable per `MESH_ROUTING §3.5` greedy step, with the snake
/// fallback layered separately.
///
/// Phase 2B.1 ships [`RoundRobin`] as a single reference impl that
/// exercises the trait without committing to forwarding semantics.
/// The production impls land in 2B.3.
pub trait SelectionPolicy: core::fmt::Debug + Send + Sync + 'static {
    /// Pick the next-hop thumbprint for a packet destined to
    /// `target`. Returns `Err(SelectionFailure)` when no candidate
    /// is suitable; the forwarding engine engages the snake fallback
    /// per `MESH_ROUTING §3.5`.
    fn pick_next_hop(
        &self,
        candidates: &[PeerCandidate],
        target: PubkeyThumbprint,
    ) -> Result<PubkeyThumbprint, SelectionFailure>;
}

/// Reference impl: pick the next peer in round-robin order. Not
/// useful for greedy / snake forwarding directly — exists so the
/// runtime can wire a working `SelectionPolicy` in 2B.1 and the
/// trait isn't validated by the production impls alone. (Sylvan's
/// `7d4900c` introduced this pattern; the trait-first approach is
/// what L14 distils.)
#[derive(Debug, Default)]
pub struct RoundRobin {
    cursor: AtomicUsize,
}

impl RoundRobin {
    pub fn new() -> Self {
        Self::default()
    }
}

impl SelectionPolicy for RoundRobin {
    fn pick_next_hop(
        &self,
        candidates: &[PeerCandidate],
        _target: PubkeyThumbprint,
    ) -> Result<PubkeyThumbprint, SelectionFailure> {
        if candidates.is_empty() {
            return Err(SelectionFailure::NoCandidates);
        }
        let idx = self.cursor.fetch_add(1, Ordering::Relaxed) % candidates.len();
        Ok(candidates[idx].thumb)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prudent_core::routing::TreeCoordinate;

    fn candidate(thumb: [u8; 32]) -> PeerCandidate {
        PeerCandidate {
            thumb: PubkeyThumbprint(thumb),
            tree_coord: TreeCoordinate {
                root_pubkey_thumbprint: [0xAA; 32],
                root_sequence: 1,
                path: vec![],
            },
            tier: PeerTier::Single,
            signal_strength: None,
            last_seen_ms: 0,
        }
    }

    #[test]
    fn round_robin_cycles_through_candidates() {
        let rr = RoundRobin::new();
        let cs = [
            candidate([0x01; 32]),
            candidate([0x02; 32]),
            candidate([0x03; 32]),
        ];
        let target = PubkeyThumbprint([0xFF; 32]);
        let picks: Vec<_> = (0..6)
            .map(|_| rr.pick_next_hop(&cs, target).unwrap())
            .collect();
        assert_eq!(picks[0], cs[0].thumb);
        assert_eq!(picks[1], cs[1].thumb);
        assert_eq!(picks[2], cs[2].thumb);
        assert_eq!(picks[3], cs[0].thumb);
        assert_eq!(picks[4], cs[1].thumb);
        assert_eq!(picks[5], cs[2].thumb);
    }

    #[test]
    fn round_robin_returns_no_candidates_on_empty() {
        let rr = RoundRobin::new();
        assert_eq!(
            rr.pick_next_hop(&[], PubkeyThumbprint([0; 32])),
            Err(SelectionFailure::NoCandidates),
        );
    }

    #[test]
    fn peer_tier_is_a_pluggable_enum_not_a_phantom() {
        // L14 anchor — adding a new variant tomorrow is an additive
        // change; consumers match exhaustively (this test enforces
        // the public-API shape).
        match PeerTier::Single {
            PeerTier::Single => {}
        }
    }
}

//! Tier-aware peer-selection policy (L14).
//!
//! Lesson L14:
//!
//! > Different link classes want different selection strategies. The
//! > trait shape (RoundRobin / RandomReachable / SignalStrengthTopK)
//! > should be in early; retrofitting per-tier policies after the fact
//! > is painful.
//!
//! Phase 2B.1 shipped the trait + the [`PeerTier`] enum + the
//! [`RoundRobin`] reference impl. Phase 2B.3 (ADR-0044) adds the two
//! production impls — [`RandomReachable`] (caller-seeded RNG,
//! freshness-window filter) and [`SignalStrengthTopK`] (link-quality
//! filter + lex-min thumb tiebreak) — plus
//! [`super::super::routing::forward::pick_next_hop_with_policy`],
//! which layers any [`SelectionPolicy`] over the deterministic
//! greedy + snake baseline.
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
//! `SelectionPolicy` is the **tier-aware tie-break filter** layered
//! on top of the deterministic greedy + snake baseline: when greedy
//! or snake produces multiple candidates at equal tree-distance or
//! equal XOR-distance, the active policy chooses among them. See
//! [`super::super::routing::forward::pick_next_hop_with_policy`]
//! for the integration semantics.
//!
//! All three impls obey lesson L26 (non-deterministic library inputs
//! are caller-supplied). [`RoundRobin`] uses an `AtomicUsize` cursor
//! (deterministic given construction order). [`RandomReachable`]
//! holds a caller-seeded `ChaCha20Rng` inside a `Mutex`; the seed
//! comes from the caller's `NonceMaterial`-style pattern. The
//! `Mutex` is necessary because the `SelectionPolicy::pick_next_hop`
//! trait method takes `&self`, and `ChaCha20Rng::next_u32` needs
//! `&mut self`.

use core::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use prudent_core::identity::PubkeyThumbprint;
use prudent_core::routing::TreeCoordinate;
use rand_chacha::rand_core::{Rng as _, SeedableRng};
use rand_chacha::ChaCha20Rng;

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
    /// ADR-0077: the peer advertises it can egress non-member
    /// (internet) destinations. Read by `pick_gateway_next_hop` when
    /// routing a packet whose destination is not a mesh member.
    pub is_gateway: bool,
    /// M5 (scoped federation adverts): the peer-network prefixes this
    /// peer advertises it can reach across a federation boundary.
    /// Empty = no federated reach. Read by `route_to_federation` when
    /// a non-member destination falls inside one of the prefixes —
    /// a scoped egress claim, distinct from the unscoped internet
    /// `is_gateway`. Bounded by the advert decode cap
    /// (`MAX_FEDERATED_PREFIXES`, L7).
    pub federated_prefixes: Vec<prudent_core::address::Ipv6Prefix>,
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

// --- RandomReachable (Phase 2B.3, ADR-0044) ---------------------------------

/// Default freshness window for [`RandomReachable`]: a peer whose
/// most recent `PeerAdvertisement` is more than this many ms in the
/// past is considered unreachable. 90s ≈ 3 advertisement intervals
/// at the spec's 30s ± 5s cadence — drops a peer after missing
/// roughly three consecutive adverts, conservative enough to avoid
/// false negatives on a flaky link.
pub const DEFAULT_REACHABLE_WINDOW_MS: u64 = 90_000;

/// L14 production impl: filter candidates by recency (`last_seen_ms`
/// within a configurable freshness window) then pick uniformly at
/// random from the survivors. Suitable for situations where every
/// surviving candidate is operationally equivalent and the runtime
/// wants load distribution.
///
/// **L26.** The RNG is a caller-seeded `ChaCha20Rng` held under a
/// `Mutex` (the trait method takes `&self`; `next_u32` needs
/// `&mut`). Tests + the madsim lane seed deterministically;
/// production callers pre-derive a seed from any session
/// entropy source they trust (typically `getrandom` at admission-
/// layer boundary) and pass it to [`RandomReachable::from_seed`].
///
/// The "now" timestamp is sourced from the caller's
/// [`prudent_core::clock::Clock`] — same posture as the runner.
pub struct RandomReachable {
    rng: Mutex<ChaCha20Rng>,
    clock: std::sync::Arc<dyn prudent_core::clock::Clock>,
    window_ms: u64,
}

impl core::fmt::Debug for RandomReachable {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RandomReachable")
            .field("window_ms", &self.window_ms)
            .field("clock", &self.clock)
            .finish_non_exhaustive()
    }
}

impl RandomReachable {
    /// Construct from a 32-byte seed (caller supplies — L26). The
    /// seed is fed verbatim to `ChaCha20Rng::from_seed`.
    pub fn from_seed(
        seed: [u8; 32],
        clock: std::sync::Arc<dyn prudent_core::clock::Clock>,
        window_ms: u64,
    ) -> Self {
        Self {
            rng: Mutex::new(ChaCha20Rng::from_seed(seed)),
            clock,
            window_ms,
        }
    }

    /// Convenience constructor using [`DEFAULT_REACHABLE_WINDOW_MS`].
    pub fn with_default_window(
        seed: [u8; 32],
        clock: std::sync::Arc<dyn prudent_core::clock::Clock>,
    ) -> Self {
        Self::from_seed(seed, clock, DEFAULT_REACHABLE_WINDOW_MS)
    }
}

impl SelectionPolicy for RandomReachable {
    fn pick_next_hop(
        &self,
        candidates: &[PeerCandidate],
        _target: PubkeyThumbprint,
    ) -> Result<PubkeyThumbprint, SelectionFailure> {
        if candidates.is_empty() {
            return Err(SelectionFailure::NoCandidates);
        }
        let now = self.clock.now_ms();
        let mut reachable: Vec<&PeerCandidate> = candidates
            .iter()
            .filter(|c| now.saturating_sub(c.last_seen_ms) <= self.window_ms)
            .collect();
        if reachable.is_empty() {
            return Err(SelectionFailure::AllFiltered);
        }
        // Sort by thumb so RNG indexing is deterministic given the
        // same seed + same surviving set. (BTreeMap/HashSet iteration
        // order on the caller's side is otherwise an input we don't
        // own — sorting here makes the impl reproducible under
        // madsim multi-seed runs.)
        reachable.sort_by_key(|c| c.thumb);
        let idx = (self
            .rng
            .lock()
            .expect("RandomReachable rng mutex poisoned")
            .next_u32() as usize)
            % reachable.len();
        Ok(reachable[idx].thumb)
    }
}

// --- SignalStrengthTopK (Phase 2B.3, ADR-0044) ------------------------------

/// Default `k` for [`SignalStrengthTopK`]: keep the 3 best
/// signal-strength candidates, tiebreak by lex-min thumb.
pub const DEFAULT_SIGNAL_STRENGTH_K: usize = 3;

/// L14 production impl: filter candidates to those with a recorded
/// signal strength (`Some(_)`), keep the top-`k` by strength
/// (descending), break ties by lex-min `PubkeyThumbprint` (L9 —
/// full-32-byte comparison, no truncation). Used for radio links
/// where signal strength is a real predictor of one-hop delivery
/// success.
///
/// Stateless + deterministic — no RNG needed.
#[derive(Clone, Debug)]
pub struct SignalStrengthTopK {
    k: usize,
}

impl SignalStrengthTopK {
    pub fn new(k: usize) -> Self {
        // `k = 0` would always return AllFiltered; clamp to 1 so
        // callers who pass `0` get the "single-best-link" semantics
        // they probably meant.
        Self { k: k.max(1) }
    }
}

impl Default for SignalStrengthTopK {
    fn default() -> Self {
        Self::new(DEFAULT_SIGNAL_STRENGTH_K)
    }
}

impl SelectionPolicy for SignalStrengthTopK {
    fn pick_next_hop(
        &self,
        candidates: &[PeerCandidate],
        _target: PubkeyThumbprint,
    ) -> Result<PubkeyThumbprint, SelectionFailure> {
        if candidates.is_empty() {
            return Err(SelectionFailure::NoCandidates);
        }
        let mut signaled: Vec<&PeerCandidate> = candidates
            .iter()
            .filter(|c| c.signal_strength.is_some())
            .collect();
        if signaled.is_empty() {
            return Err(SelectionFailure::AllFiltered);
        }
        // Sort by signal strength descending; secondary by lex-min
        // thumbprint so the "top-K" set is deterministic across runs.
        signaled.sort_by(|a, b| {
            b.signal_strength
                .cmp(&a.signal_strength)
                .then_with(|| a.thumb.cmp(&b.thumb))
        });
        let top_k = &signaled[..self.k.min(signaled.len())];
        // Within the top-K, pick lex-min thumb (deterministic).
        let pick = top_k
            .iter()
            .min_by_key(|c| c.thumb)
            .expect("top_k is non-empty");
        Ok(pick.thumb)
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
            is_gateway: false,
            federated_prefixes: Vec::new(),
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

    // --- RandomReachable -------------------------------------------------

    fn cand_with(thumb: [u8; 32], last_seen: u64, signal: Option<u8>) -> PeerCandidate {
        PeerCandidate {
            thumb: PubkeyThumbprint(thumb),
            tree_coord: TreeCoordinate {
                root_pubkey_thumbprint: [0xAA; 32],
                root_sequence: 1,
                path: vec![],
            },
            tier: PeerTier::Single,
            signal_strength: signal,
            last_seen_ms: last_seen,
            is_gateway: false,
            federated_prefixes: Vec::new(),
        }
    }

    #[test]
    fn random_reachable_filters_stale() {
        let clock = std::sync::Arc::new(prudent_core::clock::FixedClock::new(1_000_000));
        let policy = RandomReachable::from_seed([0xAB; 32], clock.clone(), 10_000);
        // Two candidates: fresh + stale. Fresh wins regardless of seed.
        let fresh = cand_with([0x10; 32], 1_000_000 - 5_000, None);
        let stale = cand_with([0x20; 32], 1_000_000 - 60_000, None);
        let cs = [fresh.clone(), stale];
        let pick = policy
            .pick_next_hop(&cs, PubkeyThumbprint([0xFF; 32]))
            .expect("pick");
        assert_eq!(pick, fresh.thumb);
    }

    #[test]
    fn random_reachable_all_filtered_when_everyone_stale() {
        let clock = std::sync::Arc::new(prudent_core::clock::FixedClock::new(10_000_000));
        let policy = RandomReachable::from_seed([0xCD; 32], clock, 10_000);
        let stale_a = cand_with([0x10; 32], 0, None);
        let stale_b = cand_with([0x20; 32], 0, None);
        let cs = [stale_a, stale_b];
        assert_eq!(
            policy.pick_next_hop(&cs, PubkeyThumbprint([0; 32])),
            Err(SelectionFailure::AllFiltered),
        );
    }

    #[test]
    fn random_reachable_empty_returns_no_candidates() {
        let clock = std::sync::Arc::new(prudent_core::clock::FixedClock::new(0));
        let policy = RandomReachable::from_seed([0; 32], clock, 1_000);
        assert_eq!(
            policy.pick_next_hop(&[], PubkeyThumbprint([0; 32])),
            Err(SelectionFailure::NoCandidates),
        );
    }

    #[test]
    fn random_reachable_is_deterministic_under_same_seed() {
        // L18/L26: two policies seeded identically must produce the
        // same pick sequence over identical inputs. Madsim multi-seed
        // lane relies on this.
        let clock = std::sync::Arc::new(prudent_core::clock::FixedClock::new(0));
        let p1 = RandomReachable::from_seed([0x42; 32], clock.clone(), u64::MAX);
        let p2 = RandomReachable::from_seed([0x42; 32], clock, u64::MAX);
        let cs: Vec<_> = (0u8..8).map(|i| cand_with([i; 32], 0, None)).collect();
        let target = PubkeyThumbprint([0xFF; 32]);
        let picks_1: Vec<_> = (0..16)
            .map(|_| p1.pick_next_hop(&cs, target).unwrap())
            .collect();
        let picks_2: Vec<_> = (0..16)
            .map(|_| p2.pick_next_hop(&cs, target).unwrap())
            .collect();
        assert_eq!(picks_1, picks_2);
    }

    #[test]
    fn random_reachable_spreads_across_candidates_over_time() {
        let clock = std::sync::Arc::new(prudent_core::clock::FixedClock::new(0));
        let policy = RandomReachable::from_seed([0x42; 32], clock, u64::MAX);
        let cs: Vec<_> = (0u8..4).map(|i| cand_with([i; 32], 0, None)).collect();
        let target = PubkeyThumbprint([0xFF; 32]);
        // Over 128 picks, every candidate should be selected at
        // least once (probability of any single candidate being
        // missed over 128 fair picks across 4 options ≈ (3/4)^128 ≈
        // 2e-16; safe under a seeded RNG too).
        let mut seen: std::collections::BTreeSet<PubkeyThumbprint> = Default::default();
        for _ in 0..128 {
            seen.insert(policy.pick_next_hop(&cs, target).unwrap());
        }
        assert_eq!(seen.len(), 4);
    }

    // --- SignalStrengthTopK ----------------------------------------------

    #[test]
    fn signal_strength_top_k_picks_lex_min_in_top_k() {
        let policy = SignalStrengthTopK::new(2);
        // Strengths: a=200, b=200, c=100, d=200.
        // Top-2 = {a, b, d} all tied at strength 200; lex-min thumb wins.
        let a = cand_with([0x10; 32], 0, Some(200));
        let b = cand_with([0x05; 32], 0, Some(200));
        let c = cand_with([0xAA; 32], 0, Some(100));
        let d = cand_with([0x55; 32], 0, Some(200));
        let cs = [a, b.clone(), c, d];
        // top-K with k=2 keeps the 2 highest-signal candidates ordered
        // by (signal desc, thumb asc). At strength 200 with lex order,
        // top 2 = [b, d]; lex-min of {b, d} = b.
        let pick = policy
            .pick_next_hop(&cs, PubkeyThumbprint([0xFF; 32]))
            .unwrap();
        assert_eq!(pick, b.thumb);
    }

    #[test]
    fn signal_strength_top_k_filters_out_unsignaled() {
        let policy = SignalStrengthTopK::new(3);
        let no_signal = cand_with([0x10; 32], 0, None);
        let cs = [no_signal];
        assert_eq!(
            policy.pick_next_hop(&cs, PubkeyThumbprint([0; 32])),
            Err(SelectionFailure::AllFiltered),
        );
    }

    #[test]
    fn signal_strength_top_k_empty_returns_no_candidates() {
        let policy = SignalStrengthTopK::default();
        assert_eq!(
            policy.pick_next_hop(&[], PubkeyThumbprint([0; 32])),
            Err(SelectionFailure::NoCandidates),
        );
    }

    #[test]
    fn signal_strength_top_k_k_zero_clamps_to_one() {
        // `k=0` would otherwise always return AllFiltered (empty
        // top-K slice). The constructor clamps to 1 so callers who
        // pass `0` get the "single-best-link" behaviour.
        let policy = SignalStrengthTopK::new(0);
        let a = cand_with([0x10; 32], 0, Some(255));
        let b = cand_with([0x05; 32], 0, Some(100));
        let pick = policy
            .pick_next_hop(&[a.clone(), b], PubkeyThumbprint([0xFF; 32]))
            .unwrap();
        // Best signal is `a`; clamped k=1 picks the unique top.
        assert_eq!(pick, a.thumb);
    }
}

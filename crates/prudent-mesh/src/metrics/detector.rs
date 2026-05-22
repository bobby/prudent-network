//! Root-grinding detector (Phase 2B.4, ADR-0045) per `MESH_ROUTING §6.4`:
//!
//! > A malicious peer could trigger repeated root re-elections by
//! > suppressing `RootAnnouncement` propagation... A re-election
//! > is suppressed if one occurred in the last 60 seconds
//! > (hysteresis)... Re-elections are logged for operator review;
//! > **>10 re-elections in an hour triggers an alert.**
//!
//! Detection, not prevention — the prevention path is the
//! per-claimed-root accept-and-flood rate limiter from ADR-0042
//! §"Per-root accept-and-flood rate-limit". This module observes
//! every accepted re-election (regardless of whether it was minted
//! locally or arrived from a peer) and surfaces an operator alert
//! when the per-root-thumbprint count crosses the threshold.
//!
//! # Per-root window vs. global window
//!
//! The spec says "10 re-elections in an hour"; the natural
//! parsing is **per claimed root thumbprint**: a healthy mesh
//! re-elects multiple distinct roots during partition healing, and
//! a global "10/hour total" threshold would false-positive on
//! healthy churn. Per-root keys the alert to the same identity
//! the prevention layer rate-limits.
//!
//! The detector is a `BTreeMap<PubkeyThumbprint,
//! BoundedRingBuffer<u64>>` keyed by claimed root thumbprint;
//! each entry holds the timestamps (epoch ms) of the most recent
//! re-election observations within the hour-long window. On
//! observation:
//!
//! 1. Append `now_ms` to the buffer.
//! 2. Drop timestamps older than `ROOT_GRINDING_WINDOW_MS`.
//! 3. If `buffer.len() > MAX_REELECTIONS_PER_HOUR`, fire an alert.
//!
//! The alert path is idempotent across the hour: once
//! `>MAX_REELECTIONS_PER_HOUR` fires for a root, additional
//! observations within the same hour re-fire (so persistent
//! grinding stays visible to operator dashboards). Operators tune
//! their alert pipeline to dedupe; the detector intentionally does
//! not.
//!
//! # L7 cap on the map
//!
//! Bounded at [`MAX_TRACKED_ROOTS`] = 256 to mirror the
//! ADR-0042 rate-limiter's posture. On overflow, the root with
//! the oldest most-recent observation is evicted (it's the least
//! actively-grinding). Self-thumb is never evicted so the
//! detector cannot lose visibility into local re-election storms.

use std::collections::{BTreeMap, VecDeque};

use prudent_core::identity::PubkeyThumbprint;

/// Per `MESH_ROUTING §6.4`: alert threshold for re-elections per
/// hour per claimed root thumbprint.
pub const MAX_REELECTIONS_PER_HOUR: usize = 10;

/// Sliding-window length: 1 hour, matching `MESH_ROUTING §6.4`.
pub const ROOT_GRINDING_WINDOW_MS: u64 = 60 * 60 * 1_000;

/// L7 cap on the per-root detector map.
pub const MAX_TRACKED_ROOTS: usize = 256;

/// Sliding-window detector. Construct with a `self_thumb` so the
/// L7-eviction policy can pin the local node's entry.
#[derive(Debug)]
pub struct RootGrindingDetector {
    self_thumb: PubkeyThumbprint,
    entries: BTreeMap<PubkeyThumbprint, VecDeque<u64>>,
}

impl RootGrindingDetector {
    pub fn new(self_thumb: PubkeyThumbprint) -> Self {
        Self {
            self_thumb,
            entries: BTreeMap::new(),
        }
    }

    /// Record a re-election observation for `root` at `now_ms`.
    /// Returns `true` if the window now holds more than
    /// [`MAX_REELECTIONS_PER_HOUR`] observations for this root (the
    /// operator-alert condition); the caller emits the alert log +
    /// increments the metric. Idempotent across the hour: the
    /// caller is expected to dedupe in its alert pipeline.
    pub fn observe(&mut self, root: PubkeyThumbprint, now_ms: u64) -> bool {
        let buf = self.entries.entry(root).or_default();
        buf.push_back(now_ms);
        // Drop observations older than the window. The buffer is
        // append-only-ordered, so we drop from the front until
        // the head is within the window.
        let cutoff = now_ms.saturating_sub(ROOT_GRINDING_WINDOW_MS);
        while buf.front().is_some_and(|&t| t < cutoff) {
            buf.pop_front();
        }
        let over_threshold = buf.len() > MAX_REELECTIONS_PER_HOUR;
        // L7 cap on the map. On overflow, evict the root with the
        // oldest most-recent observation (least active). Never
        // evict self_thumb.
        while self.entries.len() > MAX_TRACKED_ROOTS {
            let victim = self
                .entries
                .iter()
                .filter(|(t, _)| **t != self.self_thumb)
                .min_by_key(|(_, buf)| buf.back().copied().unwrap_or(0))
                .map(|(t, _)| *t);
            match victim {
                Some(v) => {
                    self.entries.remove(&v);
                }
                None => break, // only self remains
            }
        }
        over_threshold
    }

    /// Current observation count within the hour-long window for
    /// `root`. Useful for tests + dashboards.
    pub fn count_in_window(&self, root: PubkeyThumbprint, now_ms: u64) -> usize {
        let cutoff = now_ms.saturating_sub(ROOT_GRINDING_WINDOW_MS);
        self.entries
            .get(&root)
            .map(|buf| buf.iter().filter(|&&t| t >= cutoff).count())
            .unwrap_or(0)
    }

    /// Number of distinct claimed roots currently tracked.
    pub fn tracked_root_count(&self) -> usize {
        self.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root(b: u8) -> PubkeyThumbprint {
        PubkeyThumbprint([b; 32])
    }

    #[test]
    fn under_threshold_does_not_fire() {
        let mut d = RootGrindingDetector::new(root(0x00));
        let r = root(0x10);
        // 10 observations is the boundary (MAX_REELECTIONS_PER_HOUR);
        // alert only fires on the 11th.
        for i in 0..MAX_REELECTIONS_PER_HOUR {
            let alert = d.observe(r, 1_000 + i as u64 * 100);
            assert!(!alert, "alert fired at observation {i}");
        }
    }

    #[test]
    fn over_threshold_fires() {
        let mut d = RootGrindingDetector::new(root(0x00));
        let r = root(0x10);
        for i in 0..MAX_REELECTIONS_PER_HOUR {
            d.observe(r, 1_000 + i as u64 * 100);
        }
        // The 11th observation crosses the threshold.
        let alert = d.observe(r, 1_000 + MAX_REELECTIONS_PER_HOUR as u64 * 100);
        assert!(alert, "alert should fire on the 11th observation");
    }

    #[test]
    fn window_expires_keep_below_threshold() {
        // Observations outside the 1-hour window must NOT count.
        let mut d = RootGrindingDetector::new(root(0x00));
        let r = root(0x10);
        // Stuff 100 observations far in the past.
        for i in 0..100 {
            d.observe(r, i);
        }
        // Now jump forward past the window.
        let alert = d.observe(r, ROOT_GRINDING_WINDOW_MS + 5_000);
        assert!(!alert, "stale observations must not trigger an alert");
        // Window count post-jump should be 1 (just this last obs).
        assert_eq!(d.count_in_window(r, ROOT_GRINDING_WINDOW_MS + 5_000), 1);
    }

    #[test]
    fn per_root_isolation() {
        let mut d = RootGrindingDetector::new(root(0x00));
        let r_a = root(0x10);
        let r_b = root(0x20);
        // 11 observations on r_a triggers an alert.
        for i in 0..=MAX_REELECTIONS_PER_HOUR {
            d.observe(r_a, 1_000 + i as u64 * 100);
        }
        // r_b should not be over threshold.
        assert!(!d.observe(r_b, 1_000));
        assert_eq!(d.count_in_window(r_b, 1_000), 1);
        assert!(
            d.count_in_window(r_a, 1_000 + (MAX_REELECTIONS_PER_HOUR as u64 + 1) * 100)
                > MAX_REELECTIONS_PER_HOUR
        );
    }

    #[test]
    fn never_evicts_self_thumb_under_pressure() {
        let self_t = root(0xFF);
        let mut d = RootGrindingDetector::new(self_t);
        // Pin self with one observation.
        d.observe(self_t, 1_000);
        // Pile in MAX+50 other roots.
        for i in 0..(MAX_TRACKED_ROOTS + 50) {
            let mut t = [0u8; 32];
            t[0] = (i & 0xFF) as u8;
            t[1] = ((i >> 8) & 0xFF) as u8;
            // Ensure none collide with self.
            t[31] = 0xEE;
            d.observe(PubkeyThumbprint(t), 2_000 + i as u64);
        }
        // Map size respects the cap.
        assert!(d.tracked_root_count() <= MAX_TRACKED_ROOTS);
        // Self is still tracked.
        assert_eq!(
            d.count_in_window(self_t, 2_000 + MAX_TRACKED_ROOTS as u64),
            1
        );
    }

    #[test]
    fn persistent_grinding_keeps_firing_within_hour() {
        // ADR-0045: the detector intentionally does NOT dedupe;
        // once over-threshold, additional observations keep the
        // alert "active". Operator dashboards dedupe.
        let mut d = RootGrindingDetector::new(root(0x00));
        let r = root(0x10);
        // Cross threshold.
        for i in 0..=MAX_REELECTIONS_PER_HOUR {
            d.observe(r, 1_000 + i as u64 * 100);
        }
        // Three more observations within the same hour — each
        // re-fires the alert.
        let t1 = 1_000 + (MAX_REELECTIONS_PER_HOUR as u64 + 2) * 100;
        let t2 = t1 + 100;
        let t3 = t2 + 100;
        assert!(d.observe(r, t1));
        assert!(d.observe(r, t2));
        assert!(d.observe(r, t3));
    }
}

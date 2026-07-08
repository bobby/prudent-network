//! prudent-l2d operator counters — one dedicated counter per drop /
//! failure reason (L28; the meshd `production_*` naming). A differential
//! or "operator detects via X not incrementing" is NOT a primary
//! failure signal; every distinct reason gets its own `*_total`.

use std::sync::atomic::{AtomicU64, Ordering};

/// The prudent-l2 data-path counter set. All `AtomicU64`; render to the
/// Prometheus text format in the daemon's stats surface.
#[derive(Debug, Default)]
pub struct L2Counters {
    /// Frames dropped: AEAD authentication failed (tamper / wrong key).
    pub frame_auth_failed: AtomicU64,
    /// Frames dropped: ethertype was not the prudent-l2 data ethertype.
    pub unknown_ethertype_dropped: AtomicU64,
    /// Group frames dropped: epoch ahead of what we hold (envelope not
    /// yet arrived) — never plaintext fallback.
    pub epoch_ahead_dropped: AtomicU64,
    /// Group frames dropped: epoch behind the grace window.
    pub epoch_behind_dropped: AtomicU64,
    /// Frames dropped: replayed / too-old counter.
    pub replay_dropped: AtomicU64,
    /// Frames dropped: a reserved flag bit was set (MBZ).
    pub flags_mbz_dropped: AtomicU64,
    /// Control frames dropped: unknown leading-byte tag.
    pub unknown_ctrl_tag_dropped: AtomicU64,
    /// Encrypt refused: per-key counter would wrap.
    pub counter_wrap_refused: AtomicU64,
    /// Frames dropped: no pairwise SA / no resolvable originator.
    pub no_sa_dropped: AtomicU64,
    /// Pairwise SA rekeys performed.
    pub sa_rekey: AtomicU64,
    /// Pairwise SA teardowns (revocation + rekey).
    pub sa_teardown: AtomicU64,
    /// Epoch bumps the ADR-0083 floor suppressed.
    pub epoch_bump_suppressed: AtomicU64,
    /// Frames successfully sealed (egress).
    pub frames_sealed: AtomicU64,
    /// Frames successfully opened (ingress).
    pub frames_opened: AtomicU64,
    /// Sealed frames dropped: the write to the substrate device failed.
    pub substrate_write_failed: AtomicU64,
    /// Opened frames dropped: the re-inject write to the client bridge failed.
    pub bridge_write_failed: AtomicU64,
}

impl L2Counters {
    pub fn new() -> Self {
        Self::default()
    }

    /// Render the Prometheus text exposition for all counters.
    pub fn render_prometheus(&self) -> String {
        let mut s = String::new();
        macro_rules! row {
            ($field:ident, $help:literal) => {{
                let name = concat!("production_l2_", stringify!($field), "_total");
                s.push_str(&format!("# HELP {name} {}\n", $help));
                s.push_str(&format!("# TYPE {name} counter\n"));
                s.push_str(&format!("{name} {}\n", self.$field.load(Ordering::Relaxed)));
            }};
        }
        row!(
            frame_auth_failed,
            "frames dropped on AEAD authentication failure"
        );
        row!(
            unknown_ethertype_dropped,
            "frames dropped for a non-prudent-l2 ethertype"
        );
        row!(
            epoch_ahead_dropped,
            "group frames dropped: epoch ahead of local state"
        );
        row!(
            epoch_behind_dropped,
            "group frames dropped: epoch behind the grace window"
        );
        row!(replay_dropped, "frames dropped by the replay window");
        row!(flags_mbz_dropped, "frames dropped: reserved flag bit set");
        row!(
            unknown_ctrl_tag_dropped,
            "control frames dropped: unknown tag"
        );
        row!(
            counter_wrap_refused,
            "encrypts refused: per-key counter wrap"
        );
        row!(
            no_sa_dropped,
            "frames dropped: no pairwise SA / unresolved originator"
        );
        row!(sa_rekey, "pairwise SA rekeys performed");
        row!(sa_teardown, "pairwise SA teardowns");
        row!(
            epoch_bump_suppressed,
            "epoch bumps suppressed by the debounce floor"
        );
        row!(frames_sealed, "frames successfully sealed (egress)");
        row!(frames_opened, "frames successfully opened (ingress)");
        row!(
            substrate_write_failed,
            "sealed frames dropped: substrate device write failed"
        );
        row!(
            bridge_write_failed,
            "opened frames dropped: client bridge write failed"
        );
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_lists_every_counter_once() {
        let c = L2Counters::new();
        c.frame_auth_failed.fetch_add(3, Ordering::Relaxed);
        let text = c.render_prometheus();
        assert!(text.contains("production_l2_frame_auth_failed_total 3"));
        assert!(text.contains("production_l2_replay_dropped_total 0"));
        // 16 counters × 3 lines (HELP/TYPE/value).
        assert_eq!(
            text.lines()
                .filter(|l| l.starts_with("production_"))
                .count(),
            16
        );
    }
}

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
    /// Client-behind-node unicast frames whose dst client MAC the substrate
    /// resolver mapped to a *different* owning originator MAC (ADR-0084 §6,
    /// Gate V4). A positive signal that the batman-adv TT resolver is doing
    /// work; node-to-node frames (dst == originator) do not bump it (L11).
    pub tt_resolved: AtomicU64,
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

    // ---- Control plane (ADR-0084 §3; the `control` module) -------------
    /// Control frames dropped: the envelope or its body failed to decode.
    pub ctrl_decode_failed: AtomicU64,
    /// Control frames dropped: the claimed sender thumbprint is not in the
    /// member directory (unknown / unadmitted originator).
    pub ctrl_unknown_sender: AtomicU64,
    /// Control frames dropped: the hybrid signature failed to verify
    /// against the sender's directory keys (L4 dual-verify).
    pub ctrl_auth_failed: AtomicU64,
    /// Control frames dropped: the claimed MAC does not match the MAC
    /// deterministically derived from the sender's thumbprint (ADR-0084 §3
    /// identity↔MAC binding).
    pub ctrl_mac_mismatch: AtomicU64,
    /// Boot-nonce announcements dropped: `issued_at_ms` was not strictly
    /// greater than the last accepted from this sender (replay / reorder).
    pub ctrl_replay_dropped: AtomicU64,
    /// Epoch envelopes dropped: the signing distributor is not the group's
    /// authorized distributor (single-distributor rule).
    pub ctrl_unauthorized_distributor: AtomicU64,
    /// Boot nonces successfully learned from a verified announcement.
    pub boot_nonce_learned: AtomicU64,
    /// Group-DEK epochs successfully installed from a verified envelope.
    pub epoch_installed: AtomicU64,
    /// Epoch envelopes dropped: `(generation, epoch)` was not strictly
    /// greater than local state (stale / already-applied).
    pub epoch_stale_dropped: AtomicU64,
    /// Epoch envelopes dropped: the KEM/AEAD open of the wrapped DEK failed.
    pub epoch_open_failed: AtomicU64,
    /// Pairwise responses emitted (responder answered a verified init).
    pub pairwise_resp_emitted: AtomicU64,
    /// Pairwise SAs established (either side reached the Established state).
    pub pairwise_established: AtomicU64,
    /// Pairwise inits emitted (initiator opened an exchange for a unicast
    /// destination that had no established SA).
    pub pairwise_init_sent: AtomicU64,
    /// Pairwise init/resp dropped: the hybrid signature verified, but the
    /// KEM decapsulation or AEAD open of the handshake failed. Distinct
    /// from `ctrl_auth_failed` (a signature/identity failure) so a KEM
    /// mismatch does not read as a spoofing attempt (L28).
    pub pairwise_crypto_failed: AtomicU64,
    /// Pairwise inits dropped: the hybrid signature verified, but the
    /// `issued_at_ms` was strictly older than the last init accepted from
    /// that initiator — a replay of a captured valid init (ADR-0084 §3).
    /// Distinct from `pairwise_crypto_failed` (a KEM/AEAD failure) and from
    /// `ctrl_auth_failed` (a signature/identity failure) so a bounded
    /// rekey-DoS replay reads as exactly that, not a spoof or a crypto fault
    /// (L28). An exact-duplicate init (`== last`, e.g. a link-layer
    /// broadcast dup) is a benign no-op and is *not* counted here.
    pub pairwise_init_replay_dropped: AtomicU64,
    /// Group-epoch recipients skipped this tick: `subject_keys` did not
    /// form a valid hybrid-KEM public key, so no envelope could be sealed
    /// for them. A current-state gauge (stored, not accumulated): nonzero
    /// means that many admitted members are un-keyable and are silently
    /// missing from group traffic until their directory entry is fixed
    /// (L11 — the otherwise-invisible half-partition).
    pub ctrl_recipient_malformed: AtomicU64,

    // ---- Live admission feed (#50; the `admission_feed_loop`) -----------
    /// Members in the live directory after the most recent admission-feed
    /// swap. A current-state gauge (stored, not accumulated): the live
    /// non-revoked, non-expired admitted set the control plane verifies
    /// against.
    pub admission_members_active: AtomicU64,
    /// Members evicted across admission-feed swaps: present in the prior
    /// directory but absent from the freshly-polled active set (revoked or
    /// expired). The revocation-propagation payoff made visible (L11/L28) —
    /// an evicted member's control frames now drop as `ctrl_unknown_sender`
    /// and it is dropped from the distributor's epoch recipients.
    pub admission_members_evicted: AtomicU64,
    /// Roster members the [`RevocationPoller`] refused to register at boot
    /// (member/issuer cap exceeded). An unregistered member is never polled
    /// for revocation, so a later revocation of it would go unenforced — a
    /// silent-drop path made loud (L28).
    ///
    /// [`RevocationPoller`]: prudent_admission::agents::RevocationPoller
    pub admission_register_failed: AtomicU64,
    /// Active members skipped during an admission-feed directory rebuild:
    /// `subject_keys` did not form a valid thumbprint, so the member could
    /// not be indexed. Should never fire (the roster loader length-checks
    /// every key), so a nonzero value is a corruption/plumbing signal (L11).
    pub admission_member_key_invalid: AtomicU64,
    /// Admission poll ticks that failed (unreadable/corrupt status snapshot,
    /// registration cap). The `poller_drive_loop` keeps the last-good
    /// snapshot and continues, so revocation propagation silently stalls
    /// until the snapshot is healthy again — this dedicated counter makes
    /// that stall a loud, alertable signal rather than an absence-of-change
    /// the operator can only infer from `admission_members_active` failing to
    /// move (L28 — no "detect via X not incrementing").
    pub admission_poll_failed: AtomicU64,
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
        // A current-state gauge (stored, can rise *and fall*). It carries no
        // `_total` suffix (reserved for monotonic counters) and is typed
        // `gauge`, so a member drop reads as a decline instead of a spurious
        // counter reset that `rate()`/`increase()` would spike on.
        macro_rules! gauge {
            ($field:ident, $help:literal) => {{
                let name = concat!("production_l2_", stringify!($field));
                s.push_str(&format!("# HELP {name} {}\n", $help));
                s.push_str(&format!("# TYPE {name} gauge\n"));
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
        row!(
            ctrl_decode_failed,
            "control frames dropped: envelope/body decode failed"
        );
        row!(
            ctrl_unknown_sender,
            "control frames dropped: sender not in the member directory"
        );
        row!(
            ctrl_auth_failed,
            "control frames dropped: hybrid signature verification failed"
        );
        row!(
            ctrl_mac_mismatch,
            "control frames dropped: claimed MAC != thumbprint-derived MAC"
        );
        row!(
            ctrl_replay_dropped,
            "boot-nonce announcements dropped: non-monotonic issued_at"
        );
        row!(
            ctrl_unauthorized_distributor,
            "epoch envelopes dropped: signer is not the authorized distributor"
        );
        row!(
            boot_nonce_learned,
            "boot nonces learned from verified announcements"
        );
        row!(
            epoch_installed,
            "group-DEK epochs installed from verified envelopes"
        );
        row!(
            epoch_stale_dropped,
            "epoch envelopes dropped: non-increasing (generation, epoch)"
        );
        row!(
            epoch_open_failed,
            "epoch envelopes dropped: DEK KEM/AEAD open failed"
        );
        row!(pairwise_resp_emitted, "pairwise responses emitted");
        row!(pairwise_established, "pairwise SAs established");
        row!(
            pairwise_init_sent,
            "pairwise inits emitted for a unicast destination without an SA"
        );
        row!(
            pairwise_crypto_failed,
            "pairwise init/resp dropped: KEM/AEAD open failed after a valid signature"
        );
        row!(
            pairwise_init_replay_dropped,
            "pairwise inits dropped: issued_at older than the last accepted (replay)"
        );
        row!(
            tt_resolved,
            "client-behind-node unicast frames resolved to an owning originator (batman TT)"
        );
        gauge!(
            ctrl_recipient_malformed,
            "group-epoch recipients skipped: subject_keys not a valid hybrid-KEM key"
        );
        gauge!(
            admission_members_active,
            "members in the live directory after the latest admission-feed swap"
        );
        row!(
            admission_members_evicted,
            "members evicted across admission-feed swaps (revoked or expired)"
        );
        row!(
            admission_register_failed,
            "roster members the RevocationPoller refused to register (cap exceeded)"
        );
        row!(
            admission_member_key_invalid,
            "active members skipped on directory rebuild: subject_keys not a valid thumbprint"
        );
        row!(
            admission_poll_failed,
            "admission poll ticks that failed (revocation propagation stalled on last-good snapshot)"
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
        assert!(text.contains("production_l2_ctrl_auth_failed_total 0"));
        assert!(text.contains("production_l2_pairwise_established_total 0"));
        assert!(text.contains("production_l2_pairwise_init_sent_total 0"));
        assert!(text.contains("production_l2_pairwise_crypto_failed_total 0"));
        assert!(text.contains("production_l2_pairwise_init_replay_dropped_total 0"));
        assert!(text.contains("production_l2_tt_resolved_total 0"));
        // The two current-state gauges carry no `_total` suffix and are typed
        // `gauge`, not `counter` (a member drop must read as a decline, not a
        // counter reset).
        assert!(text.contains("production_l2_ctrl_recipient_malformed 0"));
        assert!(text.contains("production_l2_admission_members_active 0"));
        assert!(text.contains("# TYPE production_l2_admission_members_active gauge"));
        assert!(!text.contains("production_l2_admission_members_active_total"));
        assert!(text.contains("production_l2_admission_members_evicted_total 0"));
        assert!(text.contains("production_l2_admission_register_failed_total 0"));
        assert!(text.contains("production_l2_admission_member_key_invalid_total 0"));
        assert!(text.contains("production_l2_admission_poll_failed_total 0"));
        // 38 metrics × 3 lines (HELP/TYPE/value).
        assert_eq!(
            text.lines()
                .filter(|l| l.starts_with("production_"))
                .count(),
            38
        );
    }
}

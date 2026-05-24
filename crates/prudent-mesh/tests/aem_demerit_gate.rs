//! Phase 2D.6 — cuckoo-demerit gate.
//!
//! Verifies that [`ReconciliationEngine`] emits [`AemOutput::DisconnectPeer`]
//! for a simulated black-hole peer within the 5-minute virtual-time
//! budget specified in `MESH_ROUTING.md §6.4` (ADR-0055).
//!
//! The demerit pipeline:
//! 1. Caller observes >50 unreachable replies in a 60-second window.
//! 2. Engine counts this as one sustained-demerit window.
//! 3. After 5 consecutive windows, engine emits `DisconnectPeer`.
//!
//! 4 intervals × 60 s = 240 s < 5 min virtual time. The 5th window
//! triggers DisconnectPeer.

use prudent_core::identity::PubkeyThumbprint;
use prudent_mesh::aem::{AemInput, AemOutput, ReconciliationEngine, SUSTAINED_DEMERIT_WINDOWS};

#[test]
fn sustained_demerit_disconnects_within_five_minutes() {
    let me = PubkeyThumbprint([0xAAu8; 32]);
    let attacker = PubkeyThumbprint([0xBBu8; 32]);
    let mut engine = ReconciliationEngine::new(me);

    // Track the attacker so the engine has state for it.
    let out = engine.step(
        AemInput::PeerAdvertisementNewThumb {
            peer: attacker,
            jitter_ms: 200,
        },
        0,
    );
    assert!(
        matches!(out, AemOutput::InitiateExpedited { .. }),
        "first contact should schedule expedited cycle"
    );

    let window = 60_000u64; // 60 seconds per observation window.
    let base = 1_000u64; // start after the initial track.

    // First SUSTAINED_DEMERIT_WINDOWS - 1 observations: DemeritPeer.
    for i in 0..(SUSTAINED_DEMERIT_WINDOWS - 1) {
        let now = base + (i as u64) * window;
        let out = engine.step(
            AemInput::PeerDemerit {
                peer: attacker,
                unreachable_replies_in_window: 75, // above DEMERIT_ABSOLUTE_THRESHOLD (50).
            },
            now,
        );
        assert_eq!(
            out,
            AemOutput::DemeritPeer { peer: attacker },
            "window {} should demerit, not disconnect",
            i + 1
        );
    }

    // 5th observation (SUSTAINED_DEMERIT_WINDOWS total): DisconnectPeer.
    let final_window = SUSTAINED_DEMERIT_WINDOWS - 1;
    let now = base + (final_window as u64) * window;
    let out = engine.step(
        AemInput::PeerDemerit {
            peer: attacker,
            unreachable_replies_in_window: 75,
        },
        now,
    );
    assert_eq!(
        out,
        AemOutput::DisconnectPeer { peer: attacker },
        "5th sustained window should trigger disconnect"
    );

    // Virtual elapsed time from first demerit (base) to disconnect.
    let elapsed_ms = now - base;
    assert_eq!(
        elapsed_ms,
        (SUSTAINED_DEMERIT_WINDOWS - 1) as u64 * window,
        "disconnect must occur within 5 minutes virtual time"
    );
    assert!(
        elapsed_ms <= 5 * 60_000,
        "disconnect must be within 5 min virtual time"
    );
}

#[test]
fn below_threshold_resets_sustained_counter() {
    let me = PubkeyThumbprint([0xAAu8; 32]);
    let peer = PubkeyThumbprint([0xCCu8; 32]);
    let mut engine = ReconciliationEngine::new(me);

    let _ = engine.step(
        AemInput::PeerAdvertisementNewThumb {
            peer,
            jitter_ms: 200,
        },
        0,
    );

    // 4 above-threshold windows — peer is demerited but not disconnected.
    for i in 0..4 {
        let out = engine.step(
            AemInput::PeerDemerit {
                peer,
                unreachable_replies_in_window: 75,
            },
            1_000 + i as u64 * 60_000,
        );
        assert_eq!(out, AemOutput::DemeritPeer { peer });
    }

    // 5th window is below threshold — counter resets.
    let out = engine.step(
        AemInput::PeerDemerit {
            peer,
            unreachable_replies_in_window: 10, // below threshold.
        },
        1_000 + 4 * 60_000,
    );
    assert_eq!(out, AemOutput::NoChange);

    // Now another 5 above-threshold windows are needed.
    for i in 0..4 {
        let out = engine.step(
            AemInput::PeerDemerit {
                peer,
                unreachable_replies_in_window: 75,
            },
            1_000 + (5 + i) as u64 * 60_000,
        );
        assert_eq!(out, AemOutput::DemeritPeer { peer });
    }

    let out = engine.step(
        AemInput::PeerDemerit {
            peer,
            unreachable_replies_in_window: 75,
        },
        1_000 + 9 * 60_000,
    );
    assert_eq!(out, AemOutput::DisconnectPeer { peer });
}

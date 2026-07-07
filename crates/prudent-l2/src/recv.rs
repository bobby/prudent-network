//! The canonical prudent-l2 receive sequence: **authenticate first,
//! update the replay window only on success** (ADR-0084 §2/§9.4).
//!
//! Ordering is load-bearing. If the replay window were advanced before
//! AEAD authentication, a forged or corrupted frame carrying an unseen
//! counter would burn that counter slot — the genuine frame with the
//! same counter, arriving later, would then be dropped as a replay even
//! though the forgery never decrypted. Authenticating first means only
//! frames that actually came from the key holder can consume a counter.
//!
//! This is the reference flow the `prudent-l2d` ingress path mirrors;
//! keeping it in a tested library function (not a per-daemon
//! open-code) is what prevents the ordering from being reintroduced.

use prudent_admission::agents::l2_shim::keys::TrafficKey;

use crate::frame::codec::DataFrameRef;
use crate::frame::open;
use crate::replay::ReplayWindow;

/// Outcome of [`open_and_accept`].
#[derive(Debug)]
pub enum ReceiveOutcome {
    /// The frame authenticated and passed the replay window.
    Delivered {
        inner_ethertype: u16,
        payload: Vec<u8>,
    },
    /// AEAD authentication failed (tampered / forged / wrong key). The
    /// replay window is **untouched**.
    AuthFailed,
    /// The frame authenticated but its counter was already seen (or
    /// fell before the window) — a genuine replay.
    Replayed,
}

/// Open a decoded data frame under `key`, then — only if it
/// authenticates — check + record its counter in `replay`.
///
/// A frame that fails authentication never touches `replay`, so a
/// forgery cannot evict a genuine counter.
pub fn open_and_accept(
    key: &TrafficKey,
    frame: &DataFrameRef<'_>,
    replay: &mut ReplayWindow,
) -> ReceiveOutcome {
    match open(key, frame.dst, frame.src, &frame.header, frame.ciphertext) {
        Ok((inner_ethertype, payload)) => {
            if replay.check_and_set(frame.header.counter) {
                ReceiveOutcome::Delivered {
                    inner_ethertype,
                    payload,
                }
            } else {
                ReceiveOutcome::Replayed
            }
        }
        Err(_) => ReceiveOutcome::AuthFailed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prudent_admission::agents::l2_shim::keys::group_traffic_key;
    use prudent_core::l2::{MacAddr, L2_ETHERTYPE_DATA};

    use crate::frame::codec::{decode_data_frame, encode_data_frame, FLAG_GROUP_KEYED};
    use crate::frame::seal;

    fn key() -> TrafficKey {
        group_traffic_key(&[0x11; 32], MacAddr([1; 6]), &[0xA0; 8]).unwrap()
    }

    /// Build a full Ethernet frame from a payload under `key`.
    fn frame_bytes(
        k: &TrafficKey,
        dst: MacAddr,
        src: MacAddr,
        counter: u64,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut ct = Vec::new();
        let header = seal(
            k,
            dst,
            src,
            0,
            counter,
            FLAG_GROUP_KEYED,
            L2_ETHERTYPE_DATA,
            payload,
            &mut ct,
        )
        .unwrap();
        let mut frame = Vec::new();
        encode_data_frame(dst, src, &header, &ct, &mut frame).unwrap();
        frame
    }

    #[test]
    fn delivers_authenticated_fresh_frame() {
        let k = key();
        let dst = MacAddr([0xDD; 6]);
        let src = MacAddr([0x55; 6]);
        let bytes = frame_bytes(&k, dst, src, 1, b"hello");
        let f = decode_data_frame(&bytes).unwrap();
        let mut replay = ReplayWindow::new();
        match open_and_accept(&k, &f, &mut replay) {
            ReceiveOutcome::Delivered { payload, .. } => assert_eq!(payload, b"hello"),
            other => panic!("expected delivery, got {other:?}"),
        }
        // Genuine replay of the same frame is caught.
        assert!(matches!(
            open_and_accept(&k, &f, &mut replay),
            ReceiveOutcome::Replayed
        ));
    }

    #[test]
    fn forged_frame_does_not_evict_the_genuine_counter() {
        // THE finding-2 regression: a forged frame carrying counter 7
        // must NOT consume that counter — the genuine frame with counter
        // 7 that arrives later must still be delivered.
        let k = key();
        let dst = MacAddr([0xDD; 6]);
        let src = MacAddr([0x55; 6]);
        let mut replay = ReplayWindow::new();

        // Forged frame: counter 7, but the ciphertext is corrupted so it
        // fails AEAD auth.
        let mut forged = frame_bytes(&k, dst, src, 7, b"genuine");
        let ct_start = 14 + crate::frame::codec::SHIM_HEADER_LEN;
        forged[ct_start] ^= 0x01;
        let ff = decode_data_frame(&forged).unwrap();
        assert!(matches!(
            open_and_accept(&k, &ff, &mut replay),
            ReceiveOutcome::AuthFailed
        ));

        // Genuine frame, same counter 7 — must still be delivered
        // (the forgery didn't burn the slot).
        let genuine = frame_bytes(&k, dst, src, 7, b"genuine");
        let gf = decode_data_frame(&genuine).unwrap();
        match open_and_accept(&k, &gf, &mut replay) {
            ReceiveOutcome::Delivered { payload, .. } => assert_eq!(payload, b"genuine"),
            other => panic!(
                "genuine frame must deliver after a forgery on the same counter, got {other:?}"
            ),
        }
    }
}

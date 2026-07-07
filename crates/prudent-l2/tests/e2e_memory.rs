//! In-memory end-to-end for the prudent-l2 data path (ADR-0084 Gate V6
//! baseline, minus the hardware). Two endpoints over a `MemoryL2Device`
//! pair exercise:
//!
//! - a pairwise SA established via the control-plane handshake, then a
//!   unicast frame sealed → written → read → opened round-trip;
//! - a group frame under an injected epoch DEK + boot nonce;
//! - the drop counters: a bit-flipped frame (auth failure), an
//!   0x0800 (IPv4) ethertype frame (unknown ethertype), and a replayed
//!   counter (replay window).
//!
//! Dual-mode (`#[cfg_attr(madsim, madsim::test)]`) so the async device
//! surface runs under both the tokio and madsim lanes.

use std::sync::atomic::Ordering;
use std::sync::Arc;

use prudent_admission::agents::l2_shim::keys::{group_traffic_key, TrafficKey};
use prudent_admission::agents::l2_shim::pairwise::{PairwiseSaManager, StaticKemSecret};
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes};
use prudent_core::l2::{MacAddr, L2_ETHERTYPE_DATA};
use prudent_l2::counters::L2Counters;
use prudent_l2::device::memory::MemoryL2Device;
use prudent_l2::device::L2Device;
use prudent_l2::error::L2FrameError;
use prudent_l2::frame::codec::{decode_data_frame, encode_data_frame, FLAG_GROUP_KEYED};
use prudent_l2::frame::seal;
use prudent_l2::recv::{open_and_accept, ReceiveOutcome};
use prudent_l2::replay::ReplayWindow;

/// Seal a payload under `key` and write the full Ethernet frame to `dev`.
#[allow(clippy::too_many_arguments)]
async fn send(
    dev: &Arc<MemoryL2Device>,
    key: &TrafficKey,
    dst: MacAddr,
    src: MacAddr,
    epoch: u16,
    counter: u64,
    flags: u8,
    payload: &[u8],
    counters: &L2Counters,
) {
    let mut ct = Vec::new();
    let header = seal(
        key,
        dst,
        src,
        epoch,
        counter,
        flags,
        L2_ETHERTYPE_DATA,
        payload,
        &mut ct,
    )
    .expect("seal");
    counters.frames_sealed.fetch_add(1, Ordering::Relaxed);
    let mut frame = Vec::new();
    encode_data_frame(dst, src, &header, &ct, &mut frame).expect("encode");
    dev.write_frame(&frame).await.expect("write");
}

/// Receive one frame, decode + open it under `key`, applying the drop
/// counters. Returns the decrypted payload on success.
async fn recv_and_open(
    dev: &Arc<MemoryL2Device>,
    key: &TrafficKey,
    counters: &L2Counters,
    replay: &mut ReplayWindow,
) -> Result<Vec<u8>, L2FrameError> {
    let mut buf = [0u8; 2048];
    let n = dev.read_frame(&mut buf).await.expect("read");
    let f = match decode_data_frame(&buf[..n]) {
        Ok(f) => f,
        Err(e @ L2FrameError::UnknownEthertype { .. }) => {
            counters
                .unknown_ethertype_dropped
                .fetch_add(1, Ordering::Relaxed);
            return Err(e);
        }
        Err(e) => return Err(e),
    };
    // Authenticate first, then record the replay counter (finding 2): a
    // forged frame must never touch the replay window. `open_and_accept`
    // is the library flow the daemon ingress mirrors.
    match open_and_accept(key, &f, replay) {
        ReceiveOutcome::Delivered { payload, .. } => {
            counters.frames_opened.fetch_add(1, Ordering::Relaxed);
            Ok(payload)
        }
        ReceiveOutcome::Replayed => {
            counters.replay_dropped.fetch_add(1, Ordering::Relaxed);
            Err(L2FrameError::AuthFailed)
        }
        ReceiveOutcome::AuthFailed => {
            counters.frame_auth_failed.fetch_add(1, Ordering::Relaxed);
            Err(L2FrameError::AuthFailed)
        }
    }
}

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test)]
async fn pairwise_handshake_then_unicast_frame() {
    // Establish a pairwise SA between A (initiator) and B (responder).
    let (a_ks, a_sks, a_kb) = {
        let (ks, sks) = derive_keyset_from_seed([0x0A; 32]);
        let kb: KeySetBytes = (&ks).into();
        (ks, sks, kb)
    };
    let (b_ks, _b_sks, _b_kb) = {
        let (ks, sks) = derive_keyset_from_seed([0x0B; 32]);
        let kb: KeySetBytes = (&ks).into();
        (ks, sks, kb)
    };
    let mac_a = MacAddr([0x0A; 6]);
    let mac_b = MacAddr([0x0B; 6]);

    let mut a = PairwiseSaManager::new();
    let mut b = PairwiseSaManager::new();
    let init = a.initiate(
        a_ks.thumbprint(),
        mac_a,
        b_ks.thumbprint(),
        1_000,
        1,
        [0x11; 96],
        [0x1D; 16],
    );
    let mut a_static_pub = Vec::new();
    a_static_pub.extend_from_slice(&a_kb.x25519);
    a_static_pub.extend_from_slice(&a_kb.mlkem);
    let resp = b
        .handle_init(
            b_ks.thumbprint(),
            mac_b,
            &init,
            &a_static_pub,
            1_100,
            1,
            (&[0x20; 32], &[0x21; 32]),
            (&[0x22; 32], &[0x23; 32]),
        )
        .expect("responder");
    let a_x = a_sks.x25519.to_bytes();
    a.handle_resp(
        b_ks.thumbprint(),
        &resp,
        &StaticKemSecret {
            x25519_scalar: &a_x,
            mlkem_dk: &a_sks.mlkem,
        },
        1_200,
    )
    .expect("initiator completes");

    // A sends a unicast frame to B under A's tx key (== B's rx key).
    let (dev_a, dev_b) = MemoryL2Device::pair(mac_a, mac_b);
    let counters = L2Counters::new();
    let a_tx = &a.session_keys(&b_ks.thumbprint()).unwrap().tx;
    let b_rx = &b.session_keys(&a_ks.thumbprint()).unwrap().rx;

    send(
        &dev_a,
        a_tx,
        mac_b,
        mac_a,
        0,
        1,
        0,
        b"blue force position",
        &counters,
    )
    .await;
    let mut replay = ReplayWindow::new();
    let pt = recv_and_open(&dev_b, b_rx, &counters, &mut replay)
        .await
        .expect("open");
    assert_eq!(pt, b"blue force position");
    assert_eq!(counters.frames_opened.load(Ordering::Relaxed), 1);
}

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test)]
async fn group_frame_under_epoch_dek() {
    let mac_a = MacAddr([0x1A; 6]);
    let mac_b = MacAddr([0x1B; 6]);
    let (dev_a, dev_b) = MemoryL2Device::pair(mac_a, mac_b);
    let counters = L2Counters::new();

    // Both sides derive the per-sender group traffic key from the same
    // DEK + sender MAC + boot nonce (the sender is A).
    let dek = [0x9A; 32];
    let boot = [0xCD; 8];
    let key = group_traffic_key(&dek, mac_a, &boot).unwrap();

    send(
        &dev_a,
        &key,
        mac_b,
        mac_a,
        5,
        1,
        FLAG_GROUP_KEYED,
        b"CoT to 239.2.3.1",
        &counters,
    )
    .await;
    let mut replay = ReplayWindow::new();
    let pt = recv_and_open(&dev_b, &key, &counters, &mut replay)
        .await
        .expect("open");
    assert_eq!(pt, b"CoT to 239.2.3.1");
}

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test)]
async fn auth_failure_is_counted() {
    let mac_a = MacAddr([0x2A; 6]);
    let mac_b = MacAddr([0x2B; 6]);
    let (dev_a, dev_b) = MemoryL2Device::pair(mac_a, mac_b);
    let counters = L2Counters::new();
    let key = group_traffic_key(&[0x11; 32], mac_a, &[0; 8]).unwrap();

    // Seal, then corrupt the ciphertext byte inside the frame before send.
    let mut ct = Vec::new();
    let header = seal(
        &key,
        mac_b,
        mac_a,
        0,
        1,
        FLAG_GROUP_KEYED,
        L2_ETHERTYPE_DATA,
        b"x",
        &mut ct,
    )
    .unwrap();
    ct[0] ^= 0x01;
    let mut frame = Vec::new();
    encode_data_frame(mac_b, mac_a, &header, &ct, &mut frame).unwrap();
    dev_a.write_frame(&frame).await.unwrap();

    let mut replay = ReplayWindow::new();
    let err = recv_and_open(&dev_b, &key, &counters, &mut replay)
        .await
        .unwrap_err();
    assert!(matches!(err, L2FrameError::AuthFailed));
    assert_eq!(counters.frame_auth_failed.load(Ordering::Relaxed), 1);
}

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test)]
async fn unknown_ethertype_is_counted() {
    let mac_a = MacAddr([0x3A; 6]);
    let mac_b = MacAddr([0x3B; 6]);
    let (dev_a, dev_b) = MemoryL2Device::pair(mac_a, mac_b);
    let counters = L2Counters::new();

    // A bare IPv4 (0x0800) Ethernet frame — not ours.
    let mut frame = Vec::new();
    frame.extend_from_slice(&mac_b.0);
    frame.extend_from_slice(&mac_a.0);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    frame.extend_from_slice(&[0xAB; 40]);
    dev_a.write_frame(&frame).await.unwrap();

    let key = group_traffic_key(&[0; 32], mac_a, &[0; 8]).unwrap();
    let mut replay = ReplayWindow::new();
    let err = recv_and_open(&dev_b, &key, &counters, &mut replay)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        L2FrameError::UnknownEthertype { ethertype: 0x0800 }
    ));
    assert_eq!(
        counters.unknown_ethertype_dropped.load(Ordering::Relaxed),
        1
    );
}

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test)]
async fn replayed_counter_is_counted() {
    let mac_a = MacAddr([0x4A; 6]);
    let mac_b = MacAddr([0x4B; 6]);
    let (dev_a, dev_b) = MemoryL2Device::pair(mac_a, mac_b);
    let counters = L2Counters::new();
    let key = group_traffic_key(&[0x22; 32], mac_a, &[0; 8]).unwrap();
    let mut replay = ReplayWindow::new();

    // Send the same counter twice.
    send(
        &dev_a,
        &key,
        mac_b,
        mac_a,
        0,
        7,
        FLAG_GROUP_KEYED,
        b"once",
        &counters,
    )
    .await;
    send(
        &dev_a,
        &key,
        mac_b,
        mac_a,
        0,
        7,
        FLAG_GROUP_KEYED,
        b"once",
        &counters,
    )
    .await;

    assert!(recv_and_open(&dev_b, &key, &counters, &mut replay)
        .await
        .is_ok());
    let err = recv_and_open(&dev_b, &key, &counters, &mut replay)
        .await
        .unwrap_err();
    assert!(matches!(err, L2FrameError::AuthFailed)); // replay → dropped before open
    assert_eq!(counters.replay_dropped.load(Ordering::Relaxed), 1);
}

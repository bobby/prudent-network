//! The `prudent-l2d` datapath loops (Gate V2, ADR-0084 §1).
//!
//! Two device-generic async loops the daemon spawns per node:
//!
//! - [`egress_loop`]: read plaintext Ethernet frames off the client
//!   bridge, seal them (group frames under the current epoch DEK), and
//!   write the sealed frames to the substrate (which the OS bridges into
//!   `bat0`).
//! - [`ingress_loop`]: read sealed frames off the substrate, open them via
//!   [`crate::pipeline::ingress`], and re-inject the recovered plaintext on
//!   the client bridge.
//!
//! Both are generic over [`L2Device`] so the same code runs over the
//! in-memory device (tests, this module) and the real [`KernelL2Device`]
//! the daemon opens. Robustness (mirroring the meshd forwarder): a
//! per-frame drop or write failure bumps its dedicated counter and the
//! loop continues; only a fatal device **read** error — or shutdown —
//! tears a loop down.
//!
//! Scope: this is the **data path**. Unicast egress needs a pairwise SA
//! (frame-driven establishment) and cross-node group traffic needs the
//! control plane (epoch-envelope apply + boot-nonce learning) — both land
//! in the control-plane wiring. Here, unicast egress is a counted drop and
//! ingress lookup state is supplied by the caller.
//!
//! [`KernelL2Device`]: crate::device::KernelL2Device

#![cfg(all(unix, not(madsim)))]

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use tokio::sync::broadcast;
use zeroize::Zeroizing;

use prudent_admission::agents::l2_shim::keys::group_traffic_key;
use prudent_admission::agents::l2_shim::L2ShimAgent;
use prudent_core::clock::Clock;
use prudent_core::identity::PubkeyThumbprint;
use prudent_core::l2::{MacAddr, L2_ETHERTYPE_CTRL};

use crate::control::{apply_control_frame, ControlLearn, ControlOutcome, MemberDirectory};
use crate::counters::L2Counters;
use crate::device::L2Device;
use crate::frame::codec::FLAG_GROUP_KEYED;
use crate::frame::control::{decode_control_frame, CTRL_PREFIX_LEN, MAX_CONTROL_ENVELOPE};
use crate::pipeline::{self, BROADCAST_MAC};
use crate::replay::ReplayWindow;

/// Read buffer size — a full Ethernet frame plus slack.
const READ_BUF: usize = 65_535;

/// The substrate TAP's MTU must accept a full control frame: a hybrid-signed
/// `PairwiseResp` (two 1120-byte KEM ciphertexts + a ~2.5 KiB ML-DSA-44
/// signature) is ~5 KiB — far over the 1500-byte client data MTU. The daemon
/// writes these to the substrate TAP, which the OS bridges into `bat0` where
/// batman-adv fragments them onto the physical medium (the fragmentation the
/// config comment anticipates). Sized to the frame codec's cap so any valid
/// control frame fits (mirrors the mesh "control frames exceed MTU" lesson,
/// resolved there by moving control off the QUIC datagram path).
pub const SUBSTRATE_MTU: u16 = (CTRL_PREFIX_LEN + MAX_CONTROL_ENVELOPE) as u16;

/// Pairwise-SA generation stamp for frame-driven establishment until the
/// live admission generation drives it (the distributor-tick / admission
/// follow-up). A constant is safe here: the generation only gates the
/// proactive rekey sweep (`PairwiseSaManager::tick`), which the daemon does
/// not yet run.
const CONTROL_GENERATION: u64 = 1;

/// Ingress lookup state the receive path needs beyond the key managers:
/// per-sender boot nonces + the MAC→thumbprint directory (learned from the
/// control plane) and the per-`(src, epoch)` replay windows. In the
/// data-only slice the caller populates boots/directory up front; the
/// control-plane wiring will mutate them as announcements arrive.
#[derive(Default)]
pub struct IngressState {
    /// Per-sender boot nonces (for the group per-sender traffic key).
    pub boots: BTreeMap<MacAddr, [u8; 8]>,
    /// Originator MAC → thumbprint (for pairwise SA lookup).
    pub mac_to_thumb: BTreeMap<MacAddr, PubkeyThumbprint>,
    /// Per-`(src, epoch)` sliding replay windows.
    pub replay: BTreeMap<(MacAddr, u16), ReplayWindow>,
    /// Per-sender last accepted boot-nonce `issued_at_ms` (the control
    /// plane's anti-replay state; fed to [`ControlLearn`]).
    pub last_boot: BTreeMap<PubkeyThumbprint, u64>,
}

/// Whether a destination MAC is group-addressed (broadcast, or any
/// multicast — the I/G bit set) vs a unicast originator.
fn is_group_dst(dst: MacAddr) -> bool {
    dst == BROADCAST_MAC || (dst.0[0] & 0x01) != 0
}

/// Egress: bridge (plaintext) → substrate (sealed). See module docs.
pub async fn egress_loop<B, S>(
    bridge: Arc<B>,
    substrate: Arc<S>,
    agent: Arc<L2ShimAgent>,
    counters: Arc<L2Counters>,
    my_mac: MacAddr,
    mut shutdown: broadcast::Receiver<()>,
) where
    B: L2Device,
    S: L2Device,
{
    let mut buf = vec![0u8; READ_BUF];
    // Per-epoch monotonic AEAD counter (per-key nonce space, WireGuard-
    // style) for this node's own group traffic.
    let mut group_counter: BTreeMap<u16, u64> = BTreeMap::new();
    loop {
        let n = tokio::select! {
            biased;
            _ = shutdown.recv() => return,
            r = bridge.read_frame(&mut buf) => match r {
                Ok(n) => n,
                Err(e) => {
                    tracing::error!(error = %e, "bridge read failed; egress loop exiting");
                    return;
                }
            }
        };
        let frame = &buf[..n];
        if frame.len() < 14 {
            continue; // not a well-formed Ethernet frame
        }
        let dst = MacAddr([frame[0], frame[1], frame[2], frame[3], frame[4], frame[5]]);
        let inner_ethertype = u16::from_be_bytes([frame[12], frame[13]]);
        let payload = frame[14..].to_vec();

        if !is_group_dst(dst) {
            // Unicast needs a pairwise SA (frame-driven establishment,
            // control plane) — deferred; count + drop.
            counters.no_sa_dropped.fetch_add(1, Ordering::Relaxed);
            continue;
        }

        // Seal under the current epoch DEK + this node's boot nonce.
        let (epoch, key) = agent.with_datapath(|epoch_mgr, _sa, boot| {
            let epoch = epoch_mgr.current_epoch();
            let dek = Zeroizing::new(epoch_mgr.current_dek_copy());
            (epoch, group_traffic_key(&dek, my_mac, boot))
        });
        let key = match key {
            Ok(k) => k,
            Err(e) => {
                tracing::warn!(error = %e, "group traffic key derivation failed; dropping");
                continue;
            }
        };
        let counter = {
            let c = group_counter.entry(epoch).or_insert(0);
            let v = *c;
            *c = c.wrapping_add(1);
            v
        };
        match pipeline::egress_seal(
            &key,
            dst,
            my_mac,
            epoch,
            counter,
            FLAG_GROUP_KEYED,
            inner_ethertype,
            &payload,
            &counters,
        ) {
            Ok(sealed) => {
                if let Err(e) = substrate.write_frame(&sealed).await {
                    counters
                        .substrate_write_failed
                        .fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(error = %e, "substrate write failed; dropping sealed frame");
                }
            }
            Err(_) => {
                counters
                    .counter_wrap_refused
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// Ingress: substrate → bridge. Splits on the Ethernet ethertype:
///
/// - **CONTROL** ([`L2_ETHERTYPE_CTRL`], 0x88B6): verify + apply via
///   [`apply_control_frame`] against the member `dir` (learn boot nonces,
///   install epoch DEKs, answer a pairwise init). A
///   [`ControlOutcome::Reply`] (a signed pairwise resp) is written straight
///   back to the substrate.
/// - **DATA**: open via [`pipeline::ingress`] and re-inject the plaintext on
///   the client bridge (unchanged).
#[allow(clippy::too_many_arguments)]
pub async fn ingress_loop<S, B>(
    substrate: Arc<S>,
    bridge: Arc<B>,
    agent: Arc<L2ShimAgent>,
    mut state: IngressState,
    dir: Arc<MemberDirectory>,
    authorized_distributor: PubkeyThumbprint,
    clock: Arc<dyn Clock>,
    counters: Arc<L2Counters>,
    my_mac: MacAddr,
    mut shutdown: broadcast::Receiver<()>,
) where
    S: L2Device,
    B: L2Device,
{
    let mut buf = vec![0u8; READ_BUF];
    loop {
        let n = tokio::select! {
            biased;
            _ = shutdown.recv() => return,
            r = substrate.read_frame(&mut buf) => match r {
                Ok(n) => n,
                Err(e) => {
                    tracing::error!(error = %e, "substrate read failed; ingress loop exiting");
                    return;
                }
            }
        };
        let now = clock.now_ms();
        let frame = &buf[..n];

        // Control-frame branch: verify against the directory + drive the
        // control-plane state machines.
        if frame.len() >= 14 && u16::from_be_bytes([frame[12], frame[13]]) == L2_ETHERTYPE_CTRL {
            let cf = match decode_control_frame(frame) {
                Ok(cf) => cf,
                Err(_) => {
                    counters.ctrl_decode_failed.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
            };
            let outcome = apply_control_frame(
                &agent,
                &dir,
                ControlLearn {
                    boots: &mut state.boots,
                    mac_to_thumb: &mut state.mac_to_thumb,
                    last_boot_issued: &mut state.last_boot,
                },
                &authorized_distributor,
                &counters,
                my_mac,
                cf.tag,
                cf.envelope,
                now,
                CONTROL_GENERATION,
            );
            if let ControlOutcome::Reply(reply) = outcome {
                if let Err(e) = substrate.write_frame(&reply).await {
                    counters
                        .substrate_write_failed
                        .fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(error = %e, "substrate write of pairwise resp failed");
                }
            }
            continue;
        }

        // Data-frame branch: the pipeline selects the key from the agent's
        // managers + the learned lookup state, opens, and bumps per-reason
        // drop counters.
        let delivered = agent.with_datapath(|epoch, sa, _boot| {
            pipeline::ingress(
                epoch,
                sa,
                &state.boots,
                &state.mac_to_thumb,
                &mut state.replay,
                &counters,
                my_mac,
                frame,
                now,
            )
        });
        if let Some(d) = delivered {
            if let Err(e) = bridge.write_frame(&d.to_bridge_frame()).await {
                counters.bridge_write_failed.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(error = %e, "bridge write failed; dropping opened frame");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::time::Duration;

    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    use prudent_admission::agents::l2_shim::{L2ShimAgent, L2ShimAgentConfig};
    use prudent_core::clock::FixedClock;
    use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes};

    use crate::device::memory::MemoryL2Device;

    /// A group frame egressed by a node round-trips back through its own
    /// ingress: seal on egress → substrate → open on ingress → the exact
    /// plaintext Ethernet frame is re-injected on the bridge. Exercises
    /// both loops + the pipeline + a real `L2ShimAgent` over the in-memory
    /// device (no kernel, no privilege).
    #[tokio::test]
    async fn group_frame_round_trips_through_both_loops() {
        let my_mac = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        let (ks, sks) = derive_keyset_from_seed([0x7A; 32]);
        let kb: KeySetBytes = (&ks).into();
        let cfg = L2ShimAgentConfig::new([0x00; 16], my_mac, true);
        let agent = Arc::new(
            L2ShimAgent::new(cfg, &kb, sks, Box::new(ChaCha20Rng::from_seed([0xA1; 32])))
                .expect("agent"),
        );
        let counters = Arc::new(L2Counters::new());
        let clock: Arc<dyn Clock> = Arc::new(FixedClock::new(1_700_000_000_000));
        let boot = agent.with_datapath(|_e, _s, b| *b);

        // Wire: bridge-in → egress → substrate → ingress → bridge-out.
        let (bi_w, bi_r) = MemoryL2Device::pair(my_mac, my_mac);
        let (s_w, s_r) = MemoryL2Device::pair(my_mac, my_mac);
        let (bo_w, bo_r) = MemoryL2Device::pair(my_mac, my_mac);

        let (sd_tx, _) = broadcast::channel::<()>(4);
        let eg = tokio::spawn(egress_loop(
            bi_r,
            s_w,
            agent.clone(),
            counters.clone(),
            my_mac,
            sd_tx.subscribe(),
        ));
        // Ingress must know this sender's boot nonce to derive the group key.
        let mut ingress_state = IngressState::default();
        ingress_state.boots.insert(my_mac, boot);
        // This round-trip carries only DATA frames, so an empty directory +
        // placeholder distributor exercise the data branch of the split.
        let dir = Arc::new(MemberDirectory::new());
        let ing = tokio::spawn(ingress_loop(
            s_r,
            bo_w,
            agent.clone(),
            ingress_state,
            dir,
            PubkeyThumbprint([0u8; 32]),
            clock,
            counters.clone(),
            my_mac,
            sd_tx.subscribe(),
        ));

        // Inject a broadcast plaintext frame: dst ‖ src ‖ ethertype ‖ payload.
        let mut plaintext = Vec::new();
        plaintext.extend_from_slice(&BROADCAST_MAC.0);
        plaintext.extend_from_slice(&my_mac.0);
        plaintext.extend_from_slice(&0x0800u16.to_be_bytes());
        plaintext.extend_from_slice(b"hello mesh");
        bi_w.write_frame(&plaintext).await.expect("inject");

        // The reconstructed plaintext must arrive on the bridge output.
        let mut buf = [0u8; 2048];
        let n = tokio::time::timeout(Duration::from_secs(5), bo_r.read_frame(&mut buf))
            .await
            .expect("round-trip timed out")
            .expect("bridge read");
        assert_eq!(&buf[..n], &plaintext[..], "the exact frame round-trips");
        assert_eq!(counters.frames_sealed.load(Ordering::Relaxed), 1);
        assert_eq!(counters.frames_opened.load(Ordering::Relaxed), 1);
        assert_eq!(counters.frame_auth_failed.load(Ordering::Relaxed), 0);

        let _ = sd_tx.send(());
        let _ = eg.await;
        let _ = ing.await;
    }

    /// Unicast egress is a counted drop until pairwise establishment lands.
    #[tokio::test]
    async fn unicast_egress_is_counted_pending_establishment() {
        let my_mac = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
        let peer = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x03]);
        let (ks, sks) = derive_keyset_from_seed([0x7B; 32]);
        let kb: KeySetBytes = (&ks).into();
        let cfg = L2ShimAgentConfig::new([0x00; 16], my_mac, true);
        let agent = Arc::new(
            L2ShimAgent::new(cfg, &kb, sks, Box::new(ChaCha20Rng::from_seed([0xB2; 32])))
                .expect("agent"),
        );
        let counters = Arc::new(L2Counters::new());

        let (bi_w, bi_r) = MemoryL2Device::pair(my_mac, my_mac);
        let (s_w, _s_r) = MemoryL2Device::pair(my_mac, my_mac);
        let (sd_tx, _) = broadcast::channel::<()>(4);
        let eg = tokio::spawn(egress_loop(
            bi_r,
            s_w,
            agent,
            counters.clone(),
            my_mac,
            sd_tx.subscribe(),
        ));

        // Unicast dst (I/G bit clear) → no SA yet → counted drop.
        let mut frame = Vec::new();
        frame.extend_from_slice(&peer.0);
        frame.extend_from_slice(&my_mac.0);
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        frame.extend_from_slice(b"unicast");
        bi_w.write_frame(&frame).await.unwrap();

        // Give the loop a beat to process, then assert the drop counter.
        for _ in 0..50 {
            if counters.no_sa_dropped.load(Ordering::Relaxed) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(counters.no_sa_dropped.load(Ordering::Relaxed), 1);
        assert_eq!(counters.frames_sealed.load(Ordering::Relaxed), 0);
        let _ = sd_tx.send(());
        let _ = eg.await;
    }

    /// The ingress loop's ethertype split: a peer's boot-nonce control frame
    /// is verified + learned, and a peer's pairwise init is answered with a
    /// resp written back onto the substrate — both observable over the
    /// in-memory device without a kernel.
    #[tokio::test]
    async fn ingress_dispatches_control_frames() {
        use std::collections::HashSet;

        use prudent_admission::agents::common::AgentState;
        use prudent_core::l2::{
            CTRL_TAG_BOOT_NONCE, CTRL_TAG_PAIRWISE_INIT, CTRL_TAG_PAIRWISE_RESP,
        };

        use crate::control::local_mac_from_thumbprint;
        use crate::frame::control::{decode_control_frame, encode_control_frame};

        fn empty_state(now_ms: u64, generation: u64) -> AgentState {
            AgentState::new_synthetic(Vec::new(), now_ms, HashSet::new(), generation).unwrap()
        }

        let group = [0x11; 16];
        // Node B is the daemon under test; node A is a directory peer.
        let (b_ks, b_sks) = derive_keyset_from_seed([0xB0; 32]);
        let b_kb: KeySetBytes = (&b_ks).into();
        let b_thumb = b_ks.thumbprint();
        let b_mac = local_mac_from_thumbprint(&b_thumb);
        let b_agent = Arc::new(
            L2ShimAgent::new(
                L2ShimAgentConfig::new(group, b_mac, false),
                &b_kb,
                b_sks,
                Box::new(ChaCha20Rng::from_seed([0xBB; 32])),
            )
            .unwrap(),
        );

        let (a_ks, a_sks) = derive_keyset_from_seed([0xA0; 32]);
        let a_kb: KeySetBytes = (&a_ks).into();
        let a_thumb = a_ks.thumbprint();
        let a_mac = local_mac_from_thumbprint(&a_thumb);
        let a_agent = L2ShimAgent::new(
            L2ShimAgentConfig::new(group, a_mac, false),
            &a_kb,
            a_sks,
            Box::new(ChaCha20Rng::from_seed([0xAA; 32])),
        )
        .unwrap();

        let mut dir = MemberDirectory::new();
        dir.insert(a_kb.clone()).unwrap();
        dir.insert(b_kb.clone()).unwrap();
        let dir = Arc::new(dir);

        let counters = Arc::new(L2Counters::new());
        let clock: Arc<dyn Clock> = Arc::new(FixedClock::new(1_700_000_000_000));

        // Substrate: the loop holds `s_in`; the test drives/reads `s_ext`.
        // Control frames are ~5 KiB, so the substrate uses SUBSTRATE_MTU.
        let (s_ext, s_in) = MemoryL2Device::pair_with_mtu(b_mac, b_mac, SUBSTRATE_MTU as usize);
        let (bo_w, _bo_r) = MemoryL2Device::pair(b_mac, b_mac);

        let mut istate = IngressState::default();
        istate
            .boots
            .insert(b_mac, b_agent.with_datapath(|_e, _s, bt| *bt));
        istate.mac_to_thumb.insert(b_mac, b_thumb);

        let (sd_tx, _) = broadcast::channel::<()>(4);
        let ing = tokio::spawn(ingress_loop(
            s_in,
            bo_w,
            b_agent.clone(),
            istate,
            dir,
            b_thumb, // authorized_distributor (no epoch frames in this test)
            clock,
            counters.clone(),
            b_mac,
            sd_tx.subscribe(),
        ));

        // 1. A announces its boot nonce → B verifies + learns it.
        let a_boot_env = a_agent
            .apply(&empty_state(1_700_000_000_000, 1))
            .unwrap()
            .boot_nonce_announcement
            .unwrap();
        let mut boot_frame = Vec::new();
        encode_control_frame(
            BROADCAST_MAC,
            a_mac,
            CTRL_TAG_BOOT_NONCE,
            &a_boot_env,
            &mut boot_frame,
        )
        .unwrap();
        s_ext.write_frame(&boot_frame).await.unwrap();
        for _ in 0..100 {
            if counters.boot_nonce_learned.load(Ordering::Relaxed) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(counters.boot_nonce_learned.load(Ordering::Relaxed), 1);

        // 2. A initiates a pairwise SA → B answers with a resp on the substrate.
        let init_env = a_agent
            .initiate_pairwise(b_thumb, 1_700_000_000_100, 1)
            .unwrap();
        let mut init_frame = Vec::new();
        encode_control_frame(
            b_mac,
            a_mac,
            CTRL_TAG_PAIRWISE_INIT,
            &init_env,
            &mut init_frame,
        )
        .unwrap();
        s_ext.write_frame(&init_frame).await.unwrap();

        let mut buf = vec![0u8; 8192];
        let n = tokio::time::timeout(Duration::from_secs(5), s_ext.read_frame(&mut buf))
            .await
            .expect("resp write-back timed out")
            .expect("read resp");
        let cf = decode_control_frame(&buf[..n]).unwrap();
        assert_eq!(cf.tag, CTRL_TAG_PAIRWISE_RESP);
        assert_eq!(cf.dst, a_mac, "resp is addressed back to the initiator");
        assert_eq!(counters.pairwise_resp_emitted.load(Ordering::Relaxed), 1);
        assert_eq!(counters.pairwise_established.load(Ordering::Relaxed), 1);

        let _ = sd_tx.send(());
        let _ = ing.await;
    }

    /// Privileged smoke test for the `spawn_datapath` device-open path:
    /// derive the originator MAC from a real thumbprint, open the two kernel
    /// TAPs (bridge + substrate) with that identity MAC exactly as the
    /// daemon does, spawn the egress loop over the **real** `KernelL2Device`
    /// (not the in-memory device), then confirm the shutdown broadcast
    /// cancels the loop cleanly while it is blocked on a real TAP read.
    ///
    /// This is the piece the unprivileged `MemoryL2Device` tests can't
    /// cover: the identity→MAC binding, the two-TAP open, and that
    /// `egress_loop::<KernelL2Device, _>` monomorphizes and its biased-
    /// select cancellation is safe against `tun-rs`' async `recv`. Opening a
    /// TAP needs `CAP_NET_ADMIN`, so it's `#[ignore]` — run on a privileged
    /// Linux host: `cargo test -p prudent-l2 --features daemon -- --ignored`.
    /// The full plaintext→seal→bridged-`bat0` round-trip is Gate V6.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "requires CAP_NET_ADMIN to open TAPs"]
    async fn two_taps_open_with_identity_mac_and_loop_cancels() {
        use crate::control::local_mac_from_thumbprint;
        use crate::device::KernelL2Device;

        let (ks, sks) = derive_keyset_from_seed([0x9C; 32]);
        let kb: KeySetBytes = (&ks).into();
        let thumb = kb.thumbprint().expect("thumbprint");
        let my_mac = local_mac_from_thumbprint(&thumb);
        // The derived MAC must be locally-administered unicast.
        assert!(!is_group_dst(my_mac));

        let cfg = L2ShimAgentConfig::new([0xAB; 16], my_mac, true);
        let agent = Arc::new(
            L2ShimAgent::new(cfg, &kb, sks, Box::new(ChaCha20Rng::from_seed([0x1C; 32])))
                .expect("agent"),
        );
        let counters = Arc::new(L2Counters::new());

        let bridge = Arc::new(
            KernelL2Device::open("prdt-brdg0", my_mac, 1500).expect("open bridge TAP (privilege)"),
        );
        let substrate = Arc::new(
            KernelL2Device::open("prdt-sub0", my_mac, 1500)
                .expect("open substrate TAP (privilege)"),
        );
        assert_eq!(bridge.mac(), my_mac, "bridge TAP carries the identity MAC");
        assert_eq!(substrate.mac(), my_mac);
        assert_eq!(bridge.mtu(), 1500);

        // Spawn the egress loop over the real devices; with no frames
        // injected it blocks on the bridge TAP read. The shutdown broadcast
        // must cancel it cleanly (the join completes) — the cancellation-
        // safety check MemoryL2Device can't give.
        let (sd_tx, _) = broadcast::channel::<()>(4);
        let eg = tokio::spawn(egress_loop(
            Arc::clone(&bridge),
            Arc::clone(&substrate),
            Arc::clone(&agent),
            Arc::clone(&counters),
            my_mac,
            sd_tx.subscribe(),
        ));
        tokio::time::sleep(Duration::from_millis(50)).await;
        let _ = sd_tx.send(());
        tokio::time::timeout(Duration::from_secs(5), eg)
            .await
            .expect("egress loop cancels cleanly on shutdown")
            .expect("egress task joins");
    }
}

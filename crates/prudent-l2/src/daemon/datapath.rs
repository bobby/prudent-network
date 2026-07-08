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
use prudent_core::l2::MacAddr;

use crate::counters::L2Counters;
use crate::device::L2Device;
use crate::frame::codec::FLAG_GROUP_KEYED;
use crate::pipeline::{self, BROADCAST_MAC};
use crate::replay::ReplayWindow;

/// Read buffer size — a full Ethernet frame plus slack.
const READ_BUF: usize = 65_535;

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
}

/// Whether a destination MAC is group-addressed (broadcast, or any
/// multicast — the I/G bit set) vs a unicast originator.
fn is_group_dst(dst: MacAddr) -> bool {
    dst == BROADCAST_MAC || (dst.0[0] & 0x01) != 0
}

/// Derive this node's stable originator MAC from its pubkey thumbprint.
///
/// The MAC is directory-bound to the L15 identity (ADR-0084 §3):
/// batman-adv routes on originator MACs, resolved back to the VC-bound
/// keys, so the MAC must be a deterministic function of the identity —
/// never randomly generated. The first six thumbprint bytes are taken and
/// the first octet is forced to a **locally-administered unicast** address
/// (set bit `0x02`, clear the I/G multicast bit `0x01`) so it never
/// collides with an OUI-assigned burned-in address and is never mistaken
/// for a group address by [`is_group_dst`].
pub(crate) fn local_mac_from_thumbprint(tp: &PubkeyThumbprint) -> MacAddr {
    let b = tp.as_bytes();
    let mut mac = [b[0], b[1], b[2], b[3], b[4], b[5]];
    mac[0] = (mac[0] | 0x02) & 0xfe;
    MacAddr(mac)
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

/// Ingress: substrate (sealed) → bridge (plaintext). See module docs.
#[allow(clippy::too_many_arguments)]
pub async fn ingress_loop<S, B>(
    substrate: Arc<S>,
    bridge: Arc<B>,
    agent: Arc<L2ShimAgent>,
    mut state: IngressState,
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
        // The pipeline selects the key from the agent's managers + the
        // supplied lookup state, opens, and bumps per-reason drop counters.
        let delivered = agent.with_datapath(|epoch, sa, _boot| {
            pipeline::ingress(
                epoch,
                sa,
                &state.boots,
                &state.mac_to_thumb,
                &mut state.replay,
                &counters,
                my_mac,
                &buf[..n],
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

    /// The derived originator MAC is a deterministic function of the
    /// thumbprint, locally-administered (bit 0x02 set), and unicast (the
    /// I/G multicast bit 0x01 clear) — so it is never treated as a group
    /// destination and never collides with a burned-in OUI address.
    #[test]
    fn local_mac_is_deterministic_locally_administered_unicast() {
        // A thumbprint whose first octet has both target bits the "wrong"
        // way (0x02 clear, 0x01 set) exercises the force to LAA + unicast.
        let mut raw = [0x11u8; 32];
        raw[0] = 0x01; // I/G set, LAA clear
        let tp = PubkeyThumbprint(raw);
        let mac = local_mac_from_thumbprint(&tp);
        assert_eq!(mac.0[0] & 0x02, 0x02, "locally-administered bit set");
        assert_eq!(mac.0[0] & 0x01, 0x00, "unicast (I/G clear)");
        assert!(!is_group_dst(mac), "must not be a group destination");
        // Deterministic + drawn from the thumbprint tail.
        assert_eq!(local_mac_from_thumbprint(&tp), mac);
        assert_eq!(&mac.0[1..], &raw[1..6]);
        assert_eq!(mac.0[0], 0x02);
    }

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
        let ing = tokio::spawn(ingress_loop(
            s_r,
            bo_w,
            agent.clone(),
            ingress_state,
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

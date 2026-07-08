//! Multi-node prudent-l2 datapath simulation (ADR-0084 — Gate V2, step 1).
//!
//! `e2e_memory.rs` runs the real `seal`/`open`/`recv` path but only over a
//! clean crossed *pair* (`MemoryL2Device::pair`): one lossless link, no
//! reorder, no partition, and no third node. The Gate Q1 sim
//! (`prudent-interop`) covers epoch semantics but at the *manager* level,
//! never through `recv.rs`. This harness closes the gap: N nodes on a
//! simulated **flat L2 broadcast domain** (batman-adv `bat0`) run the
//! actual `seal → write_frame` / `read_frame → decode → open_and_accept`
//! path under packet loss, reorder, and partition.
//!
//! It also doubles as the software half of **Gate V2**: `SimLink`
//! implements the exact async [`L2Device`] trait the kernel TAP/TC device
//! will implement (the daemon currently hard-stops at "kernel L2 bridge …
//! is Gate V2/V4 — not yet wired"). Getting the sim device right — and
//! the device-agnostic recv loop it drives — de-risks that wiring: the
//! kernel device becomes a third impl of a proven trait.
//!
//! Dual-lane (`#[cfg_attr(madsim, madsim::test)]`), so the whole thing
//! runs under the deterministic madsim replay lane (multi-seed +
//! determinism self-check, ADR-0009). Fault decisions come from a
//! fixed-seed `ChaCha20Rng` (L26 — no internal randomness) and the logical
//! clock is a `FixedClock`; the madsim seed varies only the scheduling
//! interleaving of the concurrent send/recv tasks.
//!
//! L19: the fabric is a single struct with one inbound queue per node and
//! O(neighbors) work per frame — no per-fixture parallel indexes.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use rand_chacha::rand_core::{SeedableRng, TryRng};
use rand_chacha::ChaCha20Rng;
use tokio::sync::mpsc;
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;

use prudent_admission::agents::l2_shim::epoch::{EpochAcceptance, GroupEpochManager};
use prudent_admission::agents::l2_shim::keys::{group_traffic_key, TrafficKey};
use prudent_admission::agents::l2_shim::pairwise::{PairwiseSaManager, StaticKemSecret};
use prudent_core::clock::{Clock, FixedClock};
use prudent_core::identity::{
    derive_keyset_from_seed, KeySetBytes, PubkeyThumbprint, SecretKeyBundle,
};
use prudent_core::l2::{MacAddr, L2_ETHERTYPE_DATA};
use prudent_l2::counters::L2Counters;
use prudent_l2::device::{L2Device, L2DeviceError};
use prudent_l2::error::L2FrameError;
use prudent_l2::frame::codec::{decode_data_frame, encode_data_frame, FLAG_GROUP_KEYED};
use prudent_l2::frame::seal;
use prudent_l2::recv::{open_and_accept, ReceiveOutcome};
use prudent_l2::replay::ReplayWindow;

/// Fixed content seed for the fabric's loss/delay RNG. The madsim seed
/// varies scheduling; this keeps loss/delay decisions reproducible (L26).
const FABRIC_SEED: u64 = 0x0BAD_C0DE_5EED_0084;
/// The all-ones broadcast MAC — group frames address this so every node
/// accepts them past the dst filter; unicast frames address one node.
const BROADCAST: MacAddr = MacAddr([0xFF; 6]);
/// Sim device MTU (matches `MemoryL2Device`).
const SIM_MTU: usize = 1500;
/// Base epoch-ms the `FixedClock` starts at.
const T0: u64 = 1_700_000_000_000;

// ---------------------------------------------------------------------------
// Fabric + SimLink : L2Device — the simulated flat broadcast domain
// ---------------------------------------------------------------------------

/// Per-link fault model (mirrors `prudent_sim::link::LinkParams`).
#[derive(Clone, Copy)]
struct FaultParams {
    drop_rate: f64,
    min_delay_ms: u64,
    max_delay_ms: u64,
}

impl FaultParams {
    fn lossless() -> Self {
        Self {
            drop_rate: 0.0,
            min_delay_ms: 0,
            max_delay_ms: 0,
        }
    }
    fn lossy(drop_rate: f64) -> Self {
        Self {
            drop_rate,
            min_delay_ms: 1,
            max_delay_ms: 8,
        }
    }
    /// Zero loss but a wide delay spread, so frames to one dst reorder.
    fn reordering() -> Self {
        Self {
            drop_rate: 0.0,
            min_delay_ms: 1,
            max_delay_ms: 12,
        }
    }
    fn sample_delay(&self, rng: &mut ChaCha20Rng) -> u64 {
        if self.max_delay_ms > self.min_delay_ms {
            self.min_delay_ms
                + rng.try_next_u64().unwrap() % (self.max_delay_ms - self.min_delay_ms + 1)
        } else {
            self.min_delay_ms
        }
    }
    /// How long to wait for all in-flight frames to settle.
    fn settle_ms(&self) -> u64 {
        self.max_delay_ms + 100
    }
}

/// Draw a uniform f64 in [0, 1) from a `ChaCha20Rng` (rand_core only — the
/// workspace does not pull the `rand` convenience trait).
fn next_f64(rng: &mut ChaCha20Rng) -> f64 {
    (rng.try_next_u64().unwrap() >> 11) as f64 / (1u64 << 53) as f64
}

/// The shared broadcast medium. One inbound queue per node; `deliver`
/// fans a written frame to every *reachable* other node (same partition
/// group), applying Bernoulli loss and a sampled delay.
struct SimFabric {
    inbound: Vec<mpsc::UnboundedSender<Vec<u8>>>,
    /// Partition group id per node; two nodes reach each other iff equal.
    groups: StdMutex<Vec<u8>>,
    rng: StdMutex<ChaCha20Rng>,
    faults: FaultParams,
}

impl SimFabric {
    fn set_partition(&self, groups: Vec<u8>) {
        *self.groups.lock().unwrap() = groups;
    }
    fn heal(&self) {
        let mut g = self.groups.lock().unwrap();
        for x in g.iter_mut() {
            *x = 0;
        }
    }
    /// Fan a frame from `from` out to every reachable other node.
    fn deliver(&self, from: usize, frame: Vec<u8>) {
        let groups = self.groups.lock().unwrap();
        let from_group = groups[from];
        let mut rng = self.rng.lock().unwrap();
        for (j, tx) in self.inbound.iter().enumerate() {
            if j == from || groups[j] != from_group {
                continue;
            }
            if self.faults.drop_rate > 0.0 && next_f64(&mut rng) < self.faults.drop_rate {
                continue; // packet loss
            }
            let delay = self.faults.sample_delay(&mut rng);
            let tx = tx.clone();
            let f = frame.clone();
            // Independent delayed senders → incidental reorder + compose
            // with madsim virtual time.
            tokio::spawn(async move {
                if delay > 0 {
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                }
                let _ = tx.send(f);
            });
        }
    }
}

/// One node's view of the fabric — a full [`L2Device`].
struct SimLink {
    mac: MacAddr,
    idx: usize,
    fabric: Arc<SimFabric>,
    rx: AsyncMutex<mpsc::UnboundedReceiver<Vec<u8>>>,
}

impl L2Device for SimLink {
    async fn read_frame(&self, buf: &mut [u8]) -> Result<usize, L2DeviceError> {
        let frame = self
            .rx
            .lock()
            .await
            .recv()
            .await
            .ok_or(L2DeviceError::Closed)?;
        if frame.len() > buf.len() {
            return Err(L2DeviceError::BufferTooSmall {
                frame: frame.len(),
                buf: buf.len(),
            });
        }
        buf[..frame.len()].copy_from_slice(&frame);
        Ok(frame.len())
    }

    async fn write_frame(&self, frame: &[u8]) -> Result<(), L2DeviceError> {
        if frame.len() > SIM_MTU {
            return Err(L2DeviceError::FrameTooLarge {
                actual: frame.len(),
                mtu: SIM_MTU,
            });
        }
        self.fabric.deliver(self.idx, frame.to_vec());
        Ok(())
    }

    fn mac(&self) -> MacAddr {
        self.mac
    }
    fn mtu(&self) -> usize {
        SIM_MTU
    }
}

/// Build a fabric + one `SimLink` per node.
fn build_fabric(
    n: usize,
    macs: &[MacAddr],
    faults: FaultParams,
) -> (Arc<SimFabric>, Vec<Arc<SimLink>>) {
    let mut txs = Vec::with_capacity(n);
    let mut rxs = Vec::with_capacity(n);
    for _ in 0..n {
        let (tx, rx) = mpsc::unbounded_channel();
        txs.push(tx);
        rxs.push(rx);
    }
    let fabric = Arc::new(SimFabric {
        inbound: txs,
        groups: StdMutex::new(vec![0u8; n]),
        rng: StdMutex::new(ChaCha20Rng::seed_from_u64(FABRIC_SEED)),
        faults,
    });
    let links = rxs
        .into_iter()
        .enumerate()
        .map(|(idx, rx)| {
            Arc::new(SimLink {
                mac: macs[idx],
                idx,
                fabric: fabric.clone(),
                rx: AsyncMutex::new(rx),
            })
        })
        .collect();
    (fabric, links)
}

// ---------------------------------------------------------------------------
// Node identity + per-node receive state
// ---------------------------------------------------------------------------

/// Deterministic per-node identity: the four-key thumbprint, MAC, boot
/// nonce, static KEM secrets, and the hybrid static public key.
struct NodeId {
    thumb: PubkeyThumbprint,
    mac: MacAddr,
    boot: [u8; 8],
    sks: SecretKeyBundle,
    static_pub: Vec<u8>,
}

fn make_node(idx: u8) -> NodeId {
    let b = idx.wrapping_add(1);
    let (ks, sks) = derive_keyset_from_seed([b; 32]);
    let kb: KeySetBytes = (&ks).into();
    let static_pub = prudent_core::crypto::hybrid_kem::hybrid_public_key(&kb.x25519, &kb.mlkem);
    NodeId {
        thumb: ks.thumbprint(),
        mac: MacAddr([b; 6]),
        boot: [b; 8],
        sks,
        static_pub,
    }
}

/// One delivered (decrypted) frame, recorded for assertions.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Received {
    src: MacAddr,
    epoch: u16,
    counter: u64,
    payload: Vec<u8>,
}

/// The mutable receive-side state a node's recv loop drives (the driver
/// also reaches in to establish SAs / apply epochs / revoke).
struct RxState {
    my_mac: MacAddr,
    counters: Arc<L2Counters>,
    sa: PairwiseSaManager,
    epoch: GroupEpochManager,
    boots: BTreeMap<MacAddr, [u8; 8]>,
    mac_to_thumb: BTreeMap<MacAddr, PubkeyThumbprint>,
    replay: BTreeMap<(MacAddr, u16), ReplayWindow>,
}

/// The full recv path for one inbound frame: dst-filter → decode →
/// caller-side key selection (group epoch vs pairwise SA) →
/// `open_and_accept` → counters. This is the integration seam the
/// single-pair test never exercised.
fn process_frame(
    st: &mut RxState,
    bytes: &[u8],
    now: u64,
    delivered: &Arc<StdMutex<Vec<Received>>>,
) {
    let f = match decode_data_frame(bytes) {
        Ok(f) => f,
        Err(L2FrameError::UnknownEthertype { .. }) => {
            st.counters
                .unknown_ethertype_dropped
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        Err(_) => return,
    };

    // Substrate delivery: a NIC/bridge only hands up frames addressed to
    // this node or broadcast. Without this, unicast to B makes every other
    // node attempt a decrypt and spuriously bump auth-failure (true E2E
    // means a non-recipient holds no transiting key).
    if f.dst != st.my_mac && f.dst != BROADCAST {
        return;
    }

    // Select the key with only immutable borrows of `st`, so the mutable
    // replay-window borrow below doesn't conflict.
    let key: TrafficKey = if f.header.is_group_keyed() {
        match st.epoch.accept_epoch(f.header.epoch, now) {
            EpochAcceptance::AheadDrop => {
                st.counters
                    .epoch_ahead_dropped
                    .fetch_add(1, Ordering::Relaxed);
                return;
            }
            EpochAcceptance::BehindDrop => {
                st.counters
                    .epoch_behind_dropped
                    .fetch_add(1, Ordering::Relaxed);
                return;
            }
            EpochAcceptance::Current | EpochAcceptance::Grace => {
                let boot = match st.boots.get(&f.src) {
                    Some(b) => *b,
                    None => {
                        st.counters.no_sa_dropped.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                };
                match st.epoch.traffic_key(f.header.epoch, now, f.src, &boot) {
                    Ok(Some(k)) => k,
                    _ => return,
                }
            }
        }
    } else {
        let peer = match st.mac_to_thumb.get(&f.src) {
            Some(t) => *t,
            None => {
                st.counters.no_sa_dropped.fetch_add(1, Ordering::Relaxed);
                return;
            }
        };
        match st.sa.session_keys(&peer) {
            Some(k) => k.rx.clone(),
            None => {
                st.counters.no_sa_dropped.fetch_add(1, Ordering::Relaxed);
                return;
            }
        }
    };

    // Authenticate first, then record the replay counter (a forged frame
    // must never touch the window) — `open_and_accept` enforces that order.
    let replay = st.replay.entry((f.src, f.header.epoch)).or_default();
    match open_and_accept(&key, &f, replay) {
        ReceiveOutcome::Delivered { payload, .. } => {
            st.counters.frames_opened.fetch_add(1, Ordering::Relaxed);
            delivered.lock().unwrap().push(Received {
                src: f.src,
                epoch: f.header.epoch,
                counter: f.header.counter,
                payload,
            });
        }
        ReceiveOutcome::Replayed => {
            st.counters.replay_dropped.fetch_add(1, Ordering::Relaxed);
        }
        ReceiveOutcome::AuthFailed => {
            st.counters
                .frame_auth_failed
                .fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Seal `payload` under `key` and write the full frame to `link`.
#[allow(clippy::too_many_arguments)]
async fn send_frame(
    link: &Arc<SimLink>,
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
    link.write_frame(&frame).await.expect("write");
}

// ---------------------------------------------------------------------------
// The Sim harness — spawns a recv loop per node, exposes send helpers.
// ---------------------------------------------------------------------------

struct Sim {
    ids: Vec<NodeId>,
    links: Vec<Arc<SimLink>>,
    fabric: Arc<SimFabric>,
    states: Vec<Arc<AsyncMutex<RxState>>>,
    delivered: Vec<Arc<StdMutex<Vec<Received>>>>,
    counters: Vec<Arc<L2Counters>>,
    handles: Vec<JoinHandle<()>>,
    clock: FixedClock,
    faults: FaultParams,
}

impl Sim {
    fn new(n: usize, faults: FaultParams) -> Self {
        let ids: Vec<NodeId> = (0..n as u8).map(make_node).collect();
        let macs: Vec<MacAddr> = ids.iter().map(|id| id.mac).collect();
        let boots: BTreeMap<MacAddr, [u8; 8]> = ids.iter().map(|id| (id.mac, id.boot)).collect();
        let mac_to_thumb: BTreeMap<MacAddr, PubkeyThumbprint> =
            ids.iter().map(|id| (id.mac, id.thumb)).collect();
        let (fabric, links) = build_fabric(n, &macs, faults);
        let clock = FixedClock::new(T0);

        let mut states = Vec::with_capacity(n);
        let mut delivered = Vec::with_capacity(n);
        let mut counters = Vec::with_capacity(n);
        let mut handles = Vec::with_capacity(n);
        for id in &ids {
            let ctr = Arc::new(L2Counters::new());
            let st = Arc::new(AsyncMutex::new(RxState {
                my_mac: id.mac,
                counters: ctr.clone(),
                sa: PairwiseSaManager::new(),
                epoch: GroupEpochManager::new([0u8; 32], 0),
                boots: boots.clone(),
                mac_to_thumb: mac_to_thumb.clone(),
                replay: BTreeMap::new(),
            }));
            counters.push(ctr);
            delivered.push(Arc::new(StdMutex::new(Vec::new())));
            states.push(st);
        }
        for i in 0..n {
            let link = links[i].clone();
            let st = states[i].clone();
            let clock = clock.clone();
            let sink = delivered[i].clone();
            handles.push(tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                loop {
                    let n = match link.read_frame(&mut buf).await {
                        Ok(n) => n,
                        Err(_) => break,
                    };
                    let now = clock.now_ms();
                    let mut guard = st.lock().await;
                    process_frame(&mut guard, &buf[..n], now, &sink);
                }
            }));
        }
        Sim {
            ids,
            links,
            fabric,
            states,
            delivered,
            counters,
            handles,
            clock,
            faults,
        }
    }

    /// Run the full pairwise handshake between initiator `i` and responder
    /// `j`, mutating both nodes' SA managers (the entropy is fixed → the
    /// exchange is deterministic).
    async fn establish_sa(&self, i: usize, j: usize) {
        let now = self.clock.now_ms();
        let (a, b) = (&self.ids[i], &self.ids[j]);
        let init = {
            let mut sa = self.states[i].lock().await;
            sa.sa
                .initiate(a.thumb, a.mac, b.thumb, now, 1, [0x11; 96], [0x1D; 16])
        };
        let resp = {
            let mut sb = self.states[j].lock().await;
            sb.sa
                .handle_init(
                    b.thumb,
                    b.mac,
                    &init,
                    &a.static_pub,
                    now + 100,
                    1,
                    (&[0x20; 32], &[0x21; 32]),
                    (&[0x22; 32], &[0x23; 32]),
                )
                .expect("responder handles init")
        };
        let a_x = a.sks.x25519.to_bytes();
        let mut sa = self.states[i].lock().await;
        sa.sa
            .handle_resp(
                b.thumb,
                &resp,
                &StaticKemSecret {
                    x25519_scalar: &a_x,
                    mlkem_dk: &a.sks.mlkem,
                },
                now + 200,
            )
            .expect("initiator completes");
    }

    /// Install the group epoch `(gen, epoch, dek)` on every node's manager
    /// at the current clock (so grace windows anchor to a real timestamp).
    async fn group_install(&self, gen: u64, epoch: u16, dek: [u8; 32]) {
        let now = self.clock.now_ms();
        for st in &self.states {
            st.lock().await.epoch.apply_epoch(gen, epoch, dek, now);
        }
    }

    /// Node `from` sends a unicast frame to node `to` under the pairwise
    /// tx key established between them.
    async fn unicast_send(&self, from: usize, to: usize, counter: u64, payload: &[u8]) {
        let to_id = &self.ids[to];
        let key = {
            let st = self.states[from].lock().await;
            st.sa
                .session_keys(&to_id.thumb)
                .expect("SA established")
                .tx
                .clone()
        };
        send_frame(
            &self.links[from],
            &key,
            to_id.mac,
            self.ids[from].mac,
            0,
            counter,
            0,
            payload,
            &self.counters[from],
        )
        .await;
    }

    /// Node `from` broadcasts a group frame at `epoch` under `dek`.
    async fn group_send(
        &self,
        from: usize,
        dek: [u8; 32],
        epoch: u16,
        counter: u64,
        payload: &[u8],
    ) {
        let src = self.ids[from].mac;
        let key = group_traffic_key(&dek, src, &self.ids[from].boot).expect("group key");
        send_frame(
            &self.links[from],
            &key,
            BROADCAST,
            src,
            epoch,
            counter,
            FLAG_GROUP_KEYED,
            payload,
            &self.counters[from],
        )
        .await;
    }

    /// Wait for every in-flight frame to be delivered and processed.
    async fn settle(&self) {
        tokio::time::sleep(Duration::from_millis(self.faults.settle_ms())).await;
    }

    fn received(&self, i: usize) -> Vec<Received> {
        self.delivered[i].lock().unwrap().clone()
    }

    fn ctr(&self, i: usize, pick: impl Fn(&L2Counters) -> &std::sync::atomic::AtomicU64) -> u64 {
        pick(&self.counters[i]).load(Ordering::Relaxed)
    }

    /// Abort the recv loops (all frames have already settled + been
    /// recorded, so this only stops the parked read futures).
    fn finish(self) {
        for h in &self.handles {
            h.abort();
        }
    }
}

// ---------------------------------------------------------------------------
// Scenarios
// ---------------------------------------------------------------------------

/// 1. Unicast is end-to-end across a shared medium: A→B unicast reaches
///    B, and C — which hears the frame on the broadcast medium but is not
///    the addressed dst — never even attempts a decrypt (it holds no
///    transiting key; true E2E).
#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test(flavor = "multi_thread", worker_threads = 2))]
async fn unicast_e2e_over_shared_medium() {
    let sim = Sim::new(3, FaultParams::lossless());
    sim.establish_sa(0, 1).await; // A initiator, B responder

    sim.unicast_send(0, 1, 1, b"blue force position").await;
    sim.settle().await;

    assert_eq!(
        sim.received(1),
        vec![Received {
            src: sim.ids[0].mac,
            epoch: 0,
            counter: 1,
            payload: b"blue force position".to_vec(),
        }],
        "B opens the unicast frame"
    );
    assert!(
        sim.received(2).is_empty(),
        "C is not the dst — nothing delivered"
    );
    assert_eq!(
        sim.ctr(2, |c| &c.frame_auth_failed),
        0,
        "C never attempts a decrypt (no transiting key)"
    );
    assert_eq!(
        sim.ctr(2, |c| &c.no_sa_dropped),
        0,
        "C dst-filters before any SA lookup"
    );
    assert_eq!(sim.ctr(0, |c| &c.frames_sealed), 1);
    assert_eq!(sim.ctr(1, |c| &c.frames_opened), 1);
    sim.finish();
}

/// 2. Group multicast under packet loss + reorder: every receiver opens a
///    subset of what was sent, all authenticated, no replay false-positives
///    — and loss is actually observed.
#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test(flavor = "multi_thread", worker_threads = 2))]
async fn group_multicast_under_loss_and_reorder() {
    const M: u64 = 24;
    let dek = [0x9A; 32];
    let sim = Sim::new(4, FaultParams::lossy(0.3));
    sim.group_install(1, 0, dek).await; // everyone holds epoch-0 DEK

    for c in 1..=M {
        sim.group_send(0, dek, 0, c, format!("CoT #{c}").as_bytes())
            .await;
    }
    sim.settle().await;

    let mut total_delivered = 0u64;
    for r in 1..=3 {
        let got = sim.received(r);
        let counters: BTreeSet<u64> = got.iter().map(|d| d.counter).collect();
        assert_eq!(
            counters.len(),
            got.len(),
            "node {r}: no duplicate deliveries"
        );
        assert!(
            counters.iter().all(|c| (1..=M).contains(c)),
            "node {r}: only real frames delivered"
        );
        assert!(got.len() as u64 <= M, "node {r}: delivered ⊆ sent");
        assert_eq!(
            sim.ctr(r, |c| &c.frame_auth_failed),
            0,
            "node {r}: reorder never corrupts auth"
        );
        assert_eq!(
            sim.ctr(r, |c| &c.replay_dropped),
            0,
            "node {r}: no replay false-positive"
        );
        total_delivered += got.len() as u64;
    }
    assert!(
        total_delivered < 3 * M,
        "loss must actually be observed across the fleet"
    );
    assert!(total_delivered > 0, "the medium is not fully black-holed");
    sim.finish();
}

/// 3. The receive path honours epoch flux at the *decrypt* seam (not just
///    the manager): an ahead epoch is dropped with no plaintext fallback;
///    once the envelope applies, the same epoch delivers; a straggler in
///    the grace window still opens; past grace it is dropped.
#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test(flavor = "multi_thread", worker_threads = 2))]
async fn recv_under_epoch_flux() {
    let dek0 = [0xE0; 32];
    let dek1 = [0xE1; 32];
    let sim = Sim::new(2, FaultParams::lossless()); // node 0 = sender, node 1 = receiver
    sim.group_install(1, 0, dek0).await; // both at epoch 0

    // (a) Sender is already at epoch 1; receiver still at epoch 0 → AheadDrop.
    sim.group_send(0, dek1, 1, 1, b"ahead").await;
    sim.settle().await;
    assert!(
        sim.received(1).is_empty(),
        "ahead-epoch frame is never delivered"
    );
    assert_eq!(
        sim.ctr(1, |c| &c.epoch_ahead_dropped),
        1,
        "ahead epoch is a counted drop, not plaintext"
    );

    // (b) The receiver applies the epoch-1 envelope (epoch 0 → grace slot).
    let apply_ms = sim.clock.now_ms();
    sim.states[1]
        .lock()
        .await
        .epoch
        .apply_epoch(2, 1, dek1, apply_ms);
    sim.group_send(0, dek1, 1, 2, b"current").await;
    sim.settle().await;
    assert_eq!(
        sim.received(1).last().unwrap().payload,
        b"current",
        "epoch-1 frame now delivers"
    );

    // (c) A straggler sealed under the OLD epoch-0 DEK, inside the grace
    //     window, still opens (via the grace-slot key).
    sim.group_send(0, dek0, 0, 3, b"grace straggler").await;
    sim.settle().await;
    assert_eq!(
        sim.received(1).last().unwrap().payload,
        b"grace straggler",
        "grace-window frame opens"
    );

    // (d) Advance past the grace window → the same old-epoch frame drops.
    sim.clock.set(apply_ms + 60_000 + 1);
    sim.group_send(0, dek0, 0, 4, b"too late").await;
    sim.settle().await;
    assert_eq!(
        sim.received(1).last().unwrap().payload,
        b"grace straggler",
        "nothing new delivered past grace"
    );
    assert_eq!(
        sim.ctr(1, |c| &c.epoch_behind_dropped),
        1,
        "past-grace epoch is a counted drop"
    );
    sim.finish();
}

/// 4. The replay window is correct under genuine link reorder: every fresh
///    counter is accepted whatever order it arrives, and an injected
///    duplicate is dropped exactly once.
#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test(flavor = "multi_thread", worker_threads = 2))]
async fn replay_window_under_reorder() {
    const K: u64 = 8;
    let dek = [0x4D; 32];
    let sim = Sim::new(2, FaultParams::reordering());
    sim.group_install(1, 0, dek).await;

    for c in 1..=K {
        sim.group_send(0, dek, 0, c, b"stream").await;
    }
    // One deliberate duplicate of counter 3.
    sim.group_send(0, dek, 0, 3, b"stream").await;
    sim.settle().await;

    let got = sim.received(1);
    let counters: BTreeSet<u64> = got.iter().map(|d| d.counter).collect();
    assert_eq!(
        counters,
        (1..=K).collect(),
        "every fresh counter delivered despite reorder"
    );
    assert_eq!(got.len() as u64, K, "the duplicate was not delivered twice");
    assert_eq!(
        sim.ctr(1, |c| &c.replay_dropped),
        1,
        "exactly one replay dropped"
    );
    assert_eq!(
        sim.ctr(1, |c| &c.frame_auth_failed),
        0,
        "reorder never breaks auth"
    );
    sim.finish();
}

/// 5. Pairwise SA teardown (revocation) is immediate at the datapath: once
///    B tears down its SA to A, later unicast from A is dropped for want of
///    an SA — never delivered.
#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test(flavor = "multi_thread", worker_threads = 2))]
async fn sa_teardown_stops_delivery() {
    let sim = Sim::new(2, FaultParams::lossless());
    sim.establish_sa(0, 1).await;

    sim.unicast_send(0, 1, 1, b"before").await;
    sim.settle().await;
    assert_eq!(sim.received(1).len(), 1, "pre-revocation frame delivered");

    // B revokes A: immediate teardown, no grace for unicast (ADR-0084 §5).
    {
        let mut st = sim.states[1].lock().await;
        let torn = st.sa.on_revocation(&[sim.ids[0].thumb]);
        st.counters
            .sa_teardown
            .fetch_add(torn.len() as u64, Ordering::Relaxed);
    }

    sim.unicast_send(0, 1, 2, b"after").await;
    sim.settle().await;
    assert_eq!(
        sim.received(1).len(),
        1,
        "post-teardown frame is NOT delivered"
    );
    assert_eq!(sim.ctr(1, |c| &c.sa_teardown), 1);
    assert!(
        sim.ctr(1, |c| &c.no_sa_dropped) >= 1,
        "post-teardown frame drops for want of an SA"
    );
    sim.finish();
}

/// 6. A network partition is opaque to the datapath: group frames do not
///    cross a partition, and delivery resumes on heal (the frame-level
///    companion to the manager-level Gate Q1 sim).
#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test(flavor = "multi_thread", worker_threads = 2))]
async fn partition_blocks_then_heals() {
    let dek = [0x60; 32];
    let sim = Sim::new(4, FaultParams::lossless());
    sim.group_install(1, 0, dek).await;

    // Split {0,1} | {2,3}. Node 0's broadcast reaches only node 1.
    sim.fabric.set_partition(vec![0, 0, 1, 1]);
    sim.group_send(0, dek, 0, 1, b"in-partition").await;
    sim.settle().await;
    assert_eq!(sim.received(1).len(), 1, "same-partition node receives");
    assert!(sim.received(2).is_empty(), "partitioned node does not");
    assert!(sim.received(3).is_empty(), "partitioned node does not");

    // Heal → the next broadcast reaches everyone.
    sim.fabric.heal();
    sim.group_send(0, dek, 0, 2, b"post-heal").await;
    sim.settle().await;
    assert_eq!(sim.received(2).len(), 1, "delivery resumes on heal");
    assert_eq!(sim.received(3).len(), 1, "delivery resumes on heal");
    sim.finish();
}

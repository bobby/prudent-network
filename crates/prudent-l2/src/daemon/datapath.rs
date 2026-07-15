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
//! The [`ingress_loop`] additionally splits control frames (ethertype
//! 0x88B6) off to [`crate::control::apply_control_frame`], and the
//! [`control_tick_loop`] periodically emits this node's boot-nonce
//! announcement (and, on the distributor, group-epoch envelopes) onto the
//! substrate — the control plane that lets cross-node group traffic
//! decrypt.
//!
//! All three are generic over [`L2Device`] so the same code runs over the
//! in-memory device (tests, this module) and the real [`KernelL2Device`]
//! the daemon opens. Robustness (mirroring the meshd forwarder): a
//! per-frame drop or write failure bumps its dedicated counter and the
//! loop continues; only a fatal device **read** error — or shutdown —
//! tears a loop down.
//!
//! Unicast egress is fully wired: [`egress_loop`] resolves the destination
//! MAC to an admitted member, seals under its pairwise SA if established, or
//! else fires a rate-limited `PairwiseInit` and drops the frame until the SA
//! is up (the app retransmits). A destination that is not an admitted member
//! is a counted `no_sa_dropped` drop.
//!
//! [`KernelL2Device`]: crate::device::KernelL2Device

#![cfg(all(unix, not(madsim)))]

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use tokio::sync::{broadcast, watch, Notify};
use zeroize::Zeroizing;

use prudent_admission::agents::common::{AgentState, MemberView};
use prudent_admission::agents::l2_shim::keys::group_traffic_key;
use prudent_admission::agents::l2_shim::{L2ShimAgent, L2_SCOPE};
use prudent_admission::agents::RevocationPoller;
use prudent_core::capability::ScopeSet;
use prudent_core::clock::Clock;
use prudent_core::credentials::{DidUri, StatusListRef};
use prudent_core::identity::{KeySetBytes, PubkeyThumbprint};
use prudent_core::l2::{
    MacAddr, CTRL_TAG_BOOT_NONCE, CTRL_TAG_GROUP_EPOCH, CTRL_TAG_PAIRWISE_INIT, L2_ETHERTYPE_CTRL,
};

use crate::control::{
    apply_control_frame, local_mac_from_thumbprint, ControlLearn, ControlOutcome, MemberDirectory,
};
use crate::counters::L2Counters;
use crate::device::L2Device;
use crate::frame::codec::FLAG_GROUP_KEYED;
use crate::frame::control::{
    decode_control_frame, encode_control_frame, CTRL_PREFIX_LEN, MAX_CONTROL_ENVELOPE,
};
use crate::pipeline::{self, BROADCAST_MAC};
use crate::replay::ReplayWindow;
use crate::resolver::{BatmanTtResolver, SubstrateResolver};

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
pub(crate) const CONTROL_GENERATION: u64 = 1;

/// Minimum interval between re-initiating a pairwise exchange to the same
/// peer, so a burst of unicast frames to a not-yet-established peer emits one
/// init per window (handling a lost init/resp) rather than one per frame.
const PAIRWISE_INIT_MIN_INTERVAL_MS: u64 = 5_000;

/// Floor between control-plane emits (boot + epoch), so a burst of join
/// signals — or the keepalive coinciding with a join — can't storm the wire.
/// ADR-0083-style expedited-emission floor.
const CONTROL_EMIT_FLOOR_MS: u64 = 1_000;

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
    /// Per-`(src, epoch, is_group)` sliding replay windows — the frame
    /// class is part of the key so group and pairwise counter streams (both
    /// starting at 0 under epoch 0) never share a window (see
    /// [`pipeline::ingress`]).
    pub replay: BTreeMap<(MacAddr, u16, bool), ReplayWindow>,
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
#[allow(clippy::too_many_arguments)]
pub async fn egress_loop<B, S>(
    bridge: Arc<B>,
    substrate: Arc<S>,
    agent: Arc<L2ShimAgent>,
    dir: Arc<ArcSwap<MemberDirectory>>,
    resolver: Arc<dyn SubstrateResolver>,
    counters: Arc<L2Counters>,
    clock: Arc<dyn Clock>,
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
    // Per-peer monotonic counter for this node's unicast traffic + the last
    // time we initiated an exchange to that peer (init rate-limit).
    let mut unicast_counter: BTreeMap<PubkeyThumbprint, u64> = BTreeMap::new();
    let mut last_init: BTreeMap<PubkeyThumbprint, u64> = BTreeMap::new();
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
            // Unicast: resolve the destination to an admitted member, seal
            // under its pairwise SA if established, else initiate an exchange
            // (rate-limited) and drop until the SA is up.
            //
            // The dst may be a *client behind a node* (its own MAC on the
            // client bridge), not an originator MAC. The substrate resolver
            // maps client-MAC → owning-originator-MAC (batman-adv TT, Gate
            // V4); the identity resolver (flat substrates) and any miss fall
            // back to `dst` so node-to-node unicast is unchanged. The SA is
            // selected by the *originator* (one SA per node, regardless of
            // clients behind it), while the sealed frame keeps the original
            // client `dst` as AEAD AAD — the receiver re-injects the plaintext
            // and the client MAC routes on its bridge.
            let originator = resolver.resolve(dst).unwrap_or(dst);
            // Read the live directory once per frame (lock-free RCU): the
            // admission feed may hot-swap it between frames as members are
            // admitted / revoked. `load_full` yields an owned `Arc` so we
            // don't hold an `arc_swap` guard across the `.await`s below.
            let dir_now = dir.load_full();
            let peer = match dir_now.thumb_for_mac(&originator) {
                Some(t) => {
                    if originator != dst {
                        counters.tt_resolved.fetch_add(1, Ordering::Relaxed);
                    }
                    t
                }
                None => {
                    // Not an admitted member — no key material to reach it.
                    counters.no_sa_dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
            };
            let tx = agent.with_datapath(|_e, sa, _b| sa.session_keys(&peer).map(|k| k.tx.clone()));
            match tx {
                Some(key) => {
                    let counter = {
                        let c = unicast_counter.entry(peer).or_insert(0);
                        let v = *c;
                        *c = c.wrapping_add(1);
                        v
                    };
                    // Pairwise frames carry epoch 0 + no group flag.
                    match pipeline::egress_seal(
                        &key,
                        dst,
                        my_mac,
                        0,
                        counter,
                        0,
                        inner_ethertype,
                        &payload,
                        &counters,
                    ) {
                        Ok(sealed) => {
                            if let Err(e) = substrate.write_frame(&sealed).await {
                                counters
                                    .substrate_write_failed
                                    .fetch_add(1, Ordering::Relaxed);
                                tracing::warn!(error = %e, "substrate write failed; dropping unicast frame");
                            }
                        }
                        Err(_) => {
                            counters
                                .counter_wrap_refused
                                .fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                None => {
                    // No SA yet — emit a rate-limited init to `peer`, drop
                    // this frame (the app retransmits once the SA is up).
                    let now = clock.now_ms();
                    let due = last_init
                        .get(&peer)
                        .is_none_or(|t| now.saturating_sub(*t) >= PAIRWISE_INIT_MIN_INTERVAL_MS);
                    if due {
                        // Establish at the live membership generation (kept in
                        // step by the control tick), NOT the fixed
                        // `CONTROL_GENERATION`, so the pairwise rekey sweep does
                        // not tear this SA down on the next tick.
                        match agent.initiate_pairwise(peer, now, agent.membership_generation()) {
                            Ok(init_env) => {
                                emit_control(
                                    &substrate,
                                    dst,
                                    my_mac,
                                    CTRL_TAG_PAIRWISE_INIT,
                                    &init_env,
                                    &counters,
                                )
                                .await;
                                last_init.insert(peer, now);
                                counters.pairwise_init_sent.fetch_add(1, Ordering::Relaxed);
                            }
                            Err(e) => tracing::warn!(error = %e, "pairwise initiate failed"),
                        }
                    }
                    counters.no_sa_dropped.fetch_add(1, Ordering::Relaxed);
                }
            }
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

/// Periodic batman-adv translation-table refresh (ADR-0084 §6, Gate V4).
///
/// Re-scrapes `batctl transglobal` into the [`BatmanTtResolver`] cache so
/// client-behind-node unicast tracks roams. The scrape spawns a `batctl`
/// process, so it runs on the blocking pool; a failure (batctl absent, `bat0`
/// down) is logged and retried next tick — the cache keeps its last-good
/// contents. Spawned only for the `batman_adv` substrate. Roam invalidation
/// is coarse (whole-cache rebuild per tick); a genl socket with event-driven
/// invalidation is a later refinement.
pub async fn batman_tt_refresh_loop(
    resolver: Arc<BatmanTtResolver>,
    mesh_iface: String,
    interval: Duration,
    mut shutdown: broadcast::Receiver<()>,
) {
    let mut tick = tokio::time::interval(interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            _ = shutdown.recv() => return,
            _ = tick.tick() => {}
        }
        let iface = mesh_iface.clone();
        match tokio::task::spawn_blocking(move || BatmanTtResolver::scrape(&iface)).await {
            Ok(Ok(text)) => {
                let stats = resolver.refresh_from_transglobal(&text);
                tracing::debug!(
                    parsed = stats.parsed,
                    skipped_cap = stats.skipped_cap,
                    skipped_malformed = stats.skipped_malformed,
                    "batman-adv TT refreshed"
                );
            }
            Ok(Err(e)) => {
                tracing::warn!(error = %e, iface = %mesh_iface,
                    "batman-adv TT scrape failed; keeping last-good cache");
            }
            Err(e) => tracing::warn!(error = %e, "batman-adv TT scrape task panicked"),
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
    dir: Arc<ArcSwap<MemberDirectory>>,
    authorized_distributor: PubkeyThumbprint,
    clock: Arc<dyn Clock>,
    counters: Arc<L2Counters>,
    peer_joined: Arc<Notify>,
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
            // A newly-learned peer (the boots map grows) is our join signal:
            // wake the emit tick to replay our boot + epoch to the newcomer
            // (ADR-0083-style targeted replay; batman-adv has no peer-up event).
            let peers_before = state.boots.len();
            // Snapshot the live directory for this frame's verification.
            let dir_now = dir.load_full();
            let outcome = apply_control_frame(
                &agent,
                &dir_now,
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
                // Answer a pairwise init at the live membership generation (as
                // egress initiates), so the responder SA is not swept next tick.
                agent.membership_generation(),
            );
            if state.boots.len() > peers_before {
                peer_joined.notify_one();
            }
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

/// Synthesize an admission [`MemberView`] from a peer's four-pubkey keyset.
///
/// The **bench** membership source (the static peers file) has no real VCs,
/// so this fabricates the `MemberView` the distributor's [`L2ShimAgent::apply`]
/// consumes. Only `subject_keys`, `subject_pubkey_thumbprint`, and the
/// `mesh.l2e2e` scope are load-bearing in the emit path — `vc_id`, `issuer`,
/// `valid_until`, and `status_list_ref` are ignored filler here and become
/// real when the live admission feed replaces this. (`valid_until = u64::MAX`
/// so no temporal cull ever drops a peer.)
fn synthetic_member_view(thumb: PubkeyThumbprint, keys: KeySetBytes) -> MemberView {
    let mut vc_id = [0u8; 16];
    vc_id.copy_from_slice(&thumb.as_bytes()[..16]);
    MemberView {
        vc_id,
        issuer: DidUri::new("did:web:prudent-l2.invalid").expect("static did parses"),
        subject_pubkey_thumbprint: thumb,
        subject_keys: keys,
        capabilities: ScopeSet::from_strings(vec![L2_SCOPE.to_string()])
            .expect("static mesh.l2e2e scope"),
        valid_until: u64::MAX,
        status_list_ref: StatusListRef::new("https://prudent-l2.invalid/status/0.cbor", 0)
            .expect("static status ref"),
    }
}

/// Project the member directory into the emit tick's admission member set,
/// excluding `own_thumb` (self needs no group-epoch envelope of its own).
pub(crate) fn member_set_from_directory(
    dir: &MemberDirectory,
    own_thumb: &PubkeyThumbprint,
) -> Vec<MemberView> {
    dir.iter()
        .filter(|(t, _)| *t != own_thumb)
        .map(|(t, k)| synthetic_member_view(*t, k.clone()))
        .collect()
}

/// Build a fresh [`MemberDirectory`] from a set of admission member views,
/// counting any whose `subject_keys` fail to form a valid thumbprint (should
/// never happen — the roster loader length-checks every key — so a nonzero
/// count is a corruption signal, L11).
pub(crate) fn build_directory_from_members(
    members: &[MemberView],
    counters: &L2Counters,
) -> MemberDirectory {
    let mut dir = MemberDirectory::new();
    for m in members {
        if dir.insert(m.subject_keys.clone()).is_err() {
            counters
                .admission_member_key_invalid
                .fetch_add(1, Ordering::Relaxed);
        }
    }
    dir
}

/// The live **admission feed** loop (#50): owns a
/// [`watch::Receiver<AgentState>`](watch::Receiver) from the
/// [`RevocationPoller`] and, on
/// each fresh snapshot, rebuilds the member [`MemberDirectory`] from the active
/// (non-revoked, non-expired) members and hot-swaps it into the shared
/// [`ArcSwap`]. A member that dropped out since the previous snapshot is
/// *evicted*: its control frames now fail the directory lookup
/// (`ctrl_unknown_sender`) and it is absent from the distributor's epoch
/// recipients. `admission_members_active` tracks the live count;
/// `admission_members_evicted` accumulates the drops (L11/L28).
pub async fn admission_feed_loop(
    directory: Arc<ArcSwap<MemberDirectory>>,
    mut state_rx: watch::Receiver<AgentState>,
    boot_generation: u64,
    counters: Arc<L2Counters>,
    mut shutdown: broadcast::Receiver<()>,
) {
    // The poller re-sends an `AgentState` every tick but only advances
    // `generation` on an actual membership change, so gate the (allocating)
    // directory rebuild on the generation moving. `boot_generation` is the
    // generation of the snapshot `spawn_datapath` already built the initial
    // directory from — starting here skips the redundant boot re-processing
    // (the watch channel's initial value is unseen to this fresh receiver) as
    // well as every steady-state no-change tick.
    let mut last_generation = boot_generation;
    loop {
        tokio::select! {
            biased;
            _ = shutdown.recv() => return,
            r = state_rx.changed() => {
                if r.is_err() {
                    return; // poller gone — keep the last-good directory
                }
            }
        }
        let (members, generation): (Arc<Vec<MemberView>>, u64) = {
            let snap = state_rx.borrow_and_update();
            (Arc::clone(&snap.members), snap.generation)
        };
        if generation == last_generation {
            continue; // no membership change since the last rebuild
        }
        last_generation = generation;
        let new_dir = build_directory_from_members(&members, &counters);
        // Members present in the prior directory but gone from the new active
        // set — the revocation/expiry eviction made visible.
        let evicted = {
            let prev = directory.load();
            prev.iter()
                .filter(|(t, _)| new_dir.get(t).is_none())
                .count()
        };
        let active = new_dir.len();
        directory.store(Arc::new(new_dir));
        counters
            .admission_members_active
            .store(active as u64, Ordering::Relaxed);
        if evicted > 0 {
            counters
                .admission_members_evicted
                .fetch_add(evicted as u64, Ordering::Relaxed);
        }
        tracing::debug!(active, evicted, "admission feed: member directory swapped");
    }
}

/// Drive the admission [`RevocationPoller`] on its interval under the shutdown
/// broadcast. The poller's own [`RevocationPoller::run`] has no cancellation
/// hook (it loops forever), so — like meshd's `revocation_poll_loop` — we tick
/// it ourselves so a SIGTERM drains it promptly. Each tick fetches the status
/// snapshot, drops revoked/expired members, and publishes a fresh
/// [`AgentState`] on the poller's watch channel (consumed by
/// [`admission_feed_loop`] + the emit tick). `now_ms` comes from the
/// caller-supplied clock (L18/L26).
pub async fn poller_drive_loop(
    poller: RevocationPoller,
    interval: Duration,
    clock: Arc<dyn Clock>,
    counters: Arc<L2Counters>,
    mut shutdown: broadcast::Receiver<()>,
) {
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            _ = shutdown.recv() => return,
            _ = ticker.tick() => {}
        }
        let now = clock.now_ms();
        // The tick reads the status snapshot off disk synchronously (a slow /
        // stalled filesystem — NFS, a saturated eMMC on the board — would
        // otherwise block this runtime worker and stall the datapath futures
        // scheduled on it), so run it on the blocking pool.
        let tick = tokio::task::block_in_place(|| poller.tick(now));
        // A transient tick error (unreadable/corrupt snapshot mid-run) must not
        // take the loop down — the last published snapshot stays valid, so
        // agents keep operating. Bump a dedicated failure counter (L28: a stalled
        // revocation feed must be a loud, alertable signal, not something the
        // operator infers from `admission_members_active` failing to move) and
        // continue (registration is bounded at boot, so the cap-overflow arm is
        // not reachable here).
        if let Err(e) = tick {
            counters
                .admission_poll_failed
                .fetch_add(1, Ordering::Relaxed);
            tracing::warn!(error = %e, "admission poll tick failed; keeping last snapshot");
        }
    }
}

/// Frame + write one control envelope to the substrate, counting failures.
async fn emit_control<S: L2Device>(
    substrate: &Arc<S>,
    dst: MacAddr,
    src: MacAddr,
    tag: u8,
    envelope: &[u8],
    counters: &L2Counters,
) {
    let mut frame = Vec::new();
    if encode_control_frame(dst, src, tag, envelope, &mut frame).is_err() {
        // An over-cap envelope is a construction bug, not attacker input.
        counters.ctrl_decode_failed.fetch_add(1, Ordering::Relaxed);
        return;
    }
    if let Err(e) = substrate.write_frame(&frame).await {
        counters
            .substrate_write_failed
            .fetch_add(1, Ordering::Relaxed);
        tracing::warn!(error = %e, tag, "substrate write of control frame failed");
    }
}

/// The control-plane **emit** tick (every node runs one). On each interval
/// (first tick fires immediately), a fresh admission snapshot, or a peer join:
///
/// 1. read the latest admission [`AgentState`] from `state_rx` and run
///    [`L2ShimAgent::apply`] over it — emits this node's boot-nonce
///    announcement on the first tick, and (if this node is the distributor)
///    group-epoch envelopes on a membership change. In live-feed mode the
///    member set + revocation delta + generation come from the
///    [`RevocationPoller`], so a
///    revoked member's generation bump drives an epoch rekey that drops it
///    from the recipients; in static mode `state_rx` holds one fixed snapshot;
/// 2. **cache** the boot announcement + epoch envelopes;
/// 3. re-broadcast the cache: the boot to broadcast, each epoch envelope
///    unicast to its recipient's derived MAC.
///
/// **Targeted replay (ADR-0083 PeerUp analog).** batman-adv gives no
/// peer-up event, but a peer's own boot announcement *is* the join signal:
/// `ingress_loop` fires `peer_joined` when it learns a new peer, and this
/// loop wakes on it to replay our state so the newcomer converges
/// immediately. The periodic `interval` is then just a slow keepalive
/// backstop. Emits are floored at `CONTROL_EMIT_FLOOR_MS` so a burst of
/// joins can't storm the wire. Already-synced nodes classify these replays
/// as benign duplicates (exact `issued_at` / `(generation, epoch)`), so they
/// are **not** counted as drops (see `control::apply_boot_nonce` /
/// `L2ShimAgent::apply_epoch_envelope`).
#[allow(clippy::too_many_arguments)]
pub async fn control_tick_loop<S>(
    substrate: Arc<S>,
    agent: Arc<L2ShimAgent>,
    mut state_rx: watch::Receiver<AgentState>,
    my_mac: MacAddr,
    own_thumb: PubkeyThumbprint,
    counters: Arc<L2Counters>,
    clock: Arc<dyn Clock>,
    interval: Duration,
    peer_joined: Arc<Notify>,
    mut shutdown: broadcast::Receiver<()>,
) where
    S: L2Device,
{
    let mut cached_boot: Option<Vec<u8>> = None;
    let mut cached_epochs: Vec<(MacAddr, Vec<u8>)> = Vec::new();
    let mut last_emit_ms: Option<u64> = None;
    // Whether the admission-state feed is still open. In static mode the
    // sender is dropped at construction, so `changed()` errors immediately;
    // we disable the arm (rather than let it spin the select) and drive the
    // one fixed snapshot from `borrow()` on the tick / join wakeups.
    let mut feed_open = true;
    let mut ticker = tokio::time::interval(interval);
    loop {
        tokio::select! {
            biased;
            _ = shutdown.recv() => return,
            _ = ticker.tick() => {}
            _ = peer_joined.notified() => {}
            r = state_rx.changed(), if feed_open => {
                if r.is_err() {
                    // The poller (or the static holder) dropped its sender.
                    // The last snapshot stays readable via `borrow()`; stop
                    // waking on this arm so it does not spin the select.
                    feed_open = false;
                }
            }
        }
        let now = clock.now_ms();
        // Read the latest admission snapshot; clone the Arcs out so we hold no
        // `watch` borrow across the awaits below. `now_ms` is our own clock
        // (the boot-nonce issued_at); the members + revocation delta +
        // generation come from the feed (a live revocation bumps the
        // generation, driving the epoch rekey that drops the revoked
        // recipient). The initial poller snapshot is generation 0, floored to
        // CONTROL_GENERATION so the first epoch keys consistently.
        let state = {
            let snap = state_rx.borrow_and_update();
            // Exclude self from the group-epoch recipient set: the distributor
            // needs no envelope addressed to its own thumbprint/MAC (it already
            // holds the DEK). The static path strips self up front via
            // `member_set_from_directory`; the live poller roster lists every
            // node including this one, so filter it here to match — otherwise
            // every rekey unicasts a self-directed envelope and wastes a
            // substrate write + loopback verify/apply cycle.
            let members: Arc<Vec<MemberView>> = if snap
                .members
                .iter()
                .any(|m| m.subject_pubkey_thumbprint == own_thumb)
            {
                Arc::new(
                    snap.members
                        .iter()
                        .filter(|m| m.subject_pubkey_thumbprint != own_thumb)
                        .cloned()
                        .collect(),
                )
            } else {
                Arc::clone(&snap.members)
            };
            AgentState {
                members,
                now_ms: now,
                revoked_thumbprints: Arc::clone(&snap.revoked_thumbprints),
                generation: snap.generation.max(CONTROL_GENERATION),
            }
        };
        // Publish the generation the pairwise sweep below will run at BEFORE
        // applying, so the egress / ingress loops establish new SAs at the same
        // generation and a stable membership does not churn them.
        agent.set_membership_generation(state.generation);
        match agent.apply(&state) {
            Ok(out) => {
                if let Some(boot) = out.boot_nonce_announcement {
                    cached_boot = Some(boot);
                }
                if !out.envelopes.is_empty() {
                    cached_epochs = out
                        .envelopes
                        .into_iter()
                        .map(|(recipient, bytes)| (local_mac_from_thumbprint(&recipient), bytes))
                        .collect();
                }
                // Attribute rekeys (routine churn) to `sa_rekey` and only
                // genuine revocations to `sa_teardown`. Rekeys and
                // revocations never overlap in `teardowns`, so the
                // remainder is the revocation count.
                let rekeys = u64::from(out.rekeys);
                let revocations = (out.teardowns.len() as u64).saturating_sub(rekeys);
                counters.sa_rekey.fetch_add(rekeys, Ordering::Relaxed);
                counters
                    .sa_teardown
                    .fetch_add(revocations, Ordering::Relaxed);
                // Make an un-keyable admitted member visible (L11): without
                // this, a length-valid but structurally-invalid recipient
                // key is skipped silently and that peer never receives the
                // group DEK. A current-state gauge, so store (not add).
                counters.ctrl_recipient_malformed.store(
                    u64::from(out.skipped.malformed_recipient_pubkey),
                    Ordering::Relaxed,
                );
                counters
                    .epoch_bump_suppressed
                    .store(out.suppressed_bumps, Ordering::Relaxed);
            }
            Err(e) => tracing::warn!(error = %e, "control tick apply failed"),
        }
        // Floor consecutive emits so a burst of join signals coalesces.
        if last_emit_ms.is_some_and(|t| now.saturating_sub(t) < CONTROL_EMIT_FLOOR_MS) {
            continue;
        }
        last_emit_ms = Some(now);
        if let Some(boot) = &cached_boot {
            emit_control(
                &substrate,
                BROADCAST_MAC,
                my_mac,
                CTRL_TAG_BOOT_NONCE,
                boot,
                &counters,
            )
            .await;
        }
        for (mac, env) in &cached_epochs {
            emit_control(
                &substrate,
                *mac,
                my_mac,
                CTRL_TAG_GROUP_EPOCH,
                env,
                &counters,
            )
            .await;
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
    use crate::resolver::{IdentityResolver, StaticResolver};

    /// Wrap a member directory in the hot-swappable `ArcSwap` the loops now
    /// take. Static-mode tests never swap; they just hold one snapshot.
    fn swap_dir(dir: MemberDirectory) -> Arc<ArcSwap<MemberDirectory>> {
        Arc::new(ArcSwap::from_pointee(dir))
    }

    /// A closed, single-value admission-state channel for the emit tick: one
    /// fixed member set, no revocations, dropped sender (so `changed()` errors
    /// and the tick disables the feed arm) — the static-mode shape.
    fn static_state_rx(members: Vec<MemberView>) -> watch::Receiver<AgentState> {
        let state = AgentState::new_synthetic(
            members,
            0,
            std::collections::HashSet::new(),
            CONTROL_GENERATION,
        )
        .expect("static synthetic state");
        let (tx, rx) = watch::channel(state);
        drop(tx); // static mode: the feed never changes
        rx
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
        // Group traffic only — an empty directory + real clock suffice.
        let eg_dir = swap_dir(MemberDirectory::new());
        let eg_clock: Arc<dyn Clock> = Arc::new(FixedClock::new(1_700_000_000_000));
        let eg = tokio::spawn(egress_loop(
            bi_r,
            s_w,
            agent.clone(),
            eg_dir,
            Arc::new(IdentityResolver),
            counters.clone(),
            eg_clock,
            my_mac,
            sd_tx.subscribe(),
        ));
        // Ingress must know this sender's boot nonce to derive the group key.
        let mut ingress_state = IngressState::default();
        ingress_state.boots.insert(my_mac, boot);
        // This round-trip carries only DATA frames, so an empty directory +
        // placeholder distributor exercise the data branch of the split.
        let dir = swap_dir(MemberDirectory::new());
        let ing = tokio::spawn(ingress_loop(
            s_r,
            bo_w,
            agent.clone(),
            ingress_state,
            dir,
            PubkeyThumbprint([0u8; 32]),
            clock,
            counters.clone(),
            Arc::new(Notify::new()),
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

    /// Build a plaintext unicast Ethernet frame `dst ‖ src ‖ ethertype ‖ p`.
    fn plaintext_unicast(dst: MacAddr, src: MacAddr, p: &[u8]) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(&dst.0);
        f.extend_from_slice(&src.0);
        f.extend_from_slice(&0x0800u16.to_be_bytes());
        f.extend_from_slice(p);
        f
    }

    /// Unicast to a destination that is not an admitted member is a counted
    /// drop with no init emitted (no key material to reach it).
    #[tokio::test]
    async fn unicast_egress_unknown_dst_dropped() {
        let my_mac = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
        let stranger = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x03]);
        let (ks, sks) = derive_keyset_from_seed([0x7B; 32]);
        let kb: KeySetBytes = (&ks).into();
        let agent = Arc::new(
            L2ShimAgent::new(
                L2ShimAgentConfig::new([0x00; 16], my_mac, true),
                &kb,
                sks,
                Box::new(ChaCha20Rng::from_seed([0xB2; 32])),
            )
            .expect("agent"),
        );
        let counters = Arc::new(L2Counters::new());
        let (bi_w, bi_r) = MemoryL2Device::pair(my_mac, my_mac);
        let (s_w, _s_r) = MemoryL2Device::pair(my_mac, my_mac);
        let clock: Arc<dyn Clock> = Arc::new(FixedClock::new(1_000));
        let (sd_tx, _) = broadcast::channel::<()>(4);
        let eg = tokio::spawn(egress_loop(
            bi_r,
            s_w,
            agent,
            swap_dir(MemberDirectory::new()), // empty — stranger unknown
            Arc::new(IdentityResolver),
            counters.clone(),
            clock,
            my_mac,
            sd_tx.subscribe(),
        ));

        bi_w.write_frame(&plaintext_unicast(stranger, my_mac, b"x"))
            .await
            .unwrap();
        for _ in 0..50 {
            if counters.no_sa_dropped.load(Ordering::Relaxed) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(counters.no_sa_dropped.load(Ordering::Relaxed), 1);
        assert_eq!(counters.pairwise_init_sent.load(Ordering::Relaxed), 0);
        assert_eq!(counters.frames_sealed.load(Ordering::Relaxed), 0);
        let _ = sd_tx.send(());
        let _ = eg.await;
    }

    /// Unicast to an admitted peer with no SA emits a `PairwiseInit` (framed
    /// to the peer's MAC) and drops the frame; a burst is rate-limited to one
    /// init per window.
    #[tokio::test]
    async fn unicast_egress_initiates_then_rate_limits() {
        use crate::control::local_mac_from_thumbprint;
        use crate::frame::control::decode_control_frame;

        let (a_ks, a_sks) = derive_keyset_from_seed([0xA7; 32]);
        let a_kb: KeySetBytes = (&a_ks).into();
        let a_mac = local_mac_from_thumbprint(&a_ks.thumbprint());
        let agent = Arc::new(
            L2ShimAgent::new(
                L2ShimAgentConfig::new([0x00; 16], a_mac, false),
                &a_kb,
                a_sks,
                Box::new(ChaCha20Rng::from_seed([0x7A; 32])),
            )
            .expect("agent"),
        );
        // Peer B is admitted (in the directory) but has no SA yet.
        let (b_ks, _) = derive_keyset_from_seed([0xB7; 32]);
        let b_kb: KeySetBytes = (&b_ks).into();
        let b_mac = local_mac_from_thumbprint(&b_ks.thumbprint());
        let mut dir = MemberDirectory::new();
        dir.insert(b_kb).unwrap();

        let counters = Arc::new(L2Counters::new());
        let (bi_w, bi_r) = MemoryL2Device::pair(a_mac, a_mac);
        let (s_w, s_r) = MemoryL2Device::pair_with_mtu(a_mac, a_mac, SUBSTRATE_MTU as usize);
        let clock: Arc<dyn Clock> = Arc::new(FixedClock::new(2_000)); // fixed → both frames in one rate window
        let (sd_tx, _) = broadcast::channel::<()>(4);
        let eg = tokio::spawn(egress_loop(
            bi_r,
            s_w,
            agent,
            swap_dir(dir),
            Arc::new(IdentityResolver),
            counters.clone(),
            clock,
            a_mac,
            sd_tx.subscribe(),
        ));

        // Two unicast frames to B within one rate window.
        bi_w.write_frame(&plaintext_unicast(b_mac, a_mac, b"one"))
            .await
            .unwrap();
        bi_w.write_frame(&plaintext_unicast(b_mac, a_mac, b"two"))
            .await
            .unwrap();

        // Exactly one init frame comes out, addressed to B.
        let mut buf = vec![0u8; 8192];
        let n = tokio::time::timeout(Duration::from_secs(2), s_r.read_frame(&mut buf))
            .await
            .expect("init timed out")
            .expect("read");
        let cf = decode_control_frame(&buf[..n]).unwrap();
        assert_eq!(cf.tag, CTRL_TAG_PAIRWISE_INIT);
        assert_eq!(cf.dst, b_mac, "init framed to the peer's MAC");
        assert_eq!(cf.src, a_mac);
        for _ in 0..50 {
            if counters.no_sa_dropped.load(Ordering::Relaxed) == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            counters.no_sa_dropped.load(Ordering::Relaxed),
            2,
            "both dropped"
        );
        assert_eq!(
            counters.pairwise_init_sent.load(Ordering::Relaxed),
            1,
            "second frame within the window did not re-initiate"
        );
        assert_eq!(counters.frames_sealed.load(Ordering::Relaxed), 0);
        let _ = sd_tx.send(());
        let _ = eg.await;
    }

    /// Once a pairwise SA is established, unicast egress seals the frame (a
    /// DATA frame, not a control frame) under the tx session key, and the
    /// peer opens it.
    #[tokio::test]
    async fn unicast_egress_seals_when_sa_established() {
        use crate::control::local_mac_from_thumbprint;
        use crate::frame::codec::decode_data_frame;
        use prudent_core::codec::cose::HybridEnvelope44;
        use prudent_core::crypto::hybrid_kem::hybrid_public_key;
        use prudent_core::l2::{PairwiseInit, PairwiseResp};

        // A (initiator) + B (responder); establish A→B SA via the agent
        // handshake methods so A holds an Established SA to B.
        let (a_ks, a_sks) = derive_keyset_from_seed([0xA8; 32]);
        let a_kb: KeySetBytes = (&a_ks).into();
        let a_mac = local_mac_from_thumbprint(&a_ks.thumbprint());
        let a_agent = Arc::new(
            L2ShimAgent::new(
                L2ShimAgentConfig::new([0x00; 16], a_mac, false),
                &a_kb,
                a_sks,
                Box::new(ChaCha20Rng::from_seed([0x18; 32])),
            )
            .expect("agent"),
        );
        let (b_ks, b_sks) = derive_keyset_from_seed([0xB8; 32]);
        let b_kb: KeySetBytes = (&b_ks).into();
        let b_thumb = b_ks.thumbprint();
        let b_mac = local_mac_from_thumbprint(&b_thumb);
        let b_agent = L2ShimAgent::new(
            L2ShimAgentConfig::new([0x00; 16], b_mac, false),
            &b_kb,
            b_sks,
            Box::new(ChaCha20Rng::from_seed([0x28; 32])),
        )
        .expect("agent");

        // Handshake: A init → B handle_init → resp → A handle_resp.
        let init_env = a_agent.initiate_pairwise(b_thumb, 1_000, 1).unwrap();
        let init =
            PairwiseInit::decode_from_envelope(&HybridEnvelope44::decode(&init_env).unwrap())
                .unwrap();
        let a_static = hybrid_public_key(&a_kb.x25519, &a_kb.mlkem);
        let resp_env = b_agent
            .handle_pairwise_init(&init, &a_static, 1_100, 1)
            .unwrap()
            .unwrap();
        let resp =
            PairwiseResp::decode_from_envelope(&HybridEnvelope44::decode(&resp_env).unwrap())
                .unwrap();
        a_agent.handle_pairwise_resp(b_thumb, &resp, 1_200).unwrap();

        let mut dir = MemberDirectory::new();
        dir.insert(b_kb).unwrap();

        let counters = Arc::new(L2Counters::new());
        let (bi_w, bi_r) = MemoryL2Device::pair(a_mac, a_mac);
        let (s_w, s_r) = MemoryL2Device::pair(a_mac, a_mac);
        let clock: Arc<dyn Clock> = Arc::new(FixedClock::new(2_000));
        let (sd_tx, _) = broadcast::channel::<()>(4);
        let eg = tokio::spawn(egress_loop(
            bi_r,
            s_w,
            a_agent,
            swap_dir(dir),
            Arc::new(IdentityResolver),
            counters.clone(),
            clock,
            a_mac,
            sd_tx.subscribe(),
        ));

        bi_w.write_frame(&plaintext_unicast(b_mac, a_mac, b"unicast payload"))
            .await
            .unwrap();

        // A DATA frame (not control) emerges, sealed under the SA.
        let mut buf = vec![0u8; 2048];
        let n = tokio::time::timeout(Duration::from_secs(2), s_r.read_frame(&mut buf))
            .await
            .expect("sealed frame timed out")
            .expect("read");
        let f = decode_data_frame(&buf[..n]).expect("a data frame, not control");
        assert_eq!(f.dst, b_mac);
        assert_eq!(f.src, a_mac);
        assert!(!f.header.is_group_keyed(), "pairwise frame");
        assert_eq!(counters.frames_sealed.load(Ordering::Relaxed), 1);

        // B opens it with its rx session key (proof the tx key is right).
        let b_rx = b_agent
            .with_datapath(|_e, sa, _b| sa.session_keys(&a_ks.thumbprint()).map(|k| k.rx.clone()))
            .expect("B holds the SA");
        let mut replay = ReplayWindow::new();
        match crate::recv::open_and_accept(&b_rx, &f, &mut replay) {
            crate::recv::ReceiveOutcome::Delivered { payload, .. } => {
                assert_eq!(payload, b"unicast payload")
            }
            other => panic!("B failed to open the unicast frame: {other:?}"),
        }
        let _ = sd_tx.send(());
        let _ = eg.await;
    }

    /// Client-behind-node unicast (ADR-0084 §6, Gate V4): a frame addressed
    /// to a **client MAC** (not an originator) is resolved via the substrate
    /// resolver to the owning node B, sealed under the A→B pairwise SA, and
    /// opened by B — while the sealed frame keeps the **client** dst as AAD.
    #[tokio::test]
    async fn unicast_egress_client_behind_node_resolves_owning_sa() {
        use crate::control::local_mac_from_thumbprint;
        use crate::frame::codec::decode_data_frame;
        use prudent_core::codec::cose::HybridEnvelope44;
        use prudent_core::crypto::hybrid_kem::hybrid_public_key;
        use prudent_core::l2::{PairwiseInit, PairwiseResp};

        // Establish an A→B SA exactly as the node-to-node test does.
        let (a_ks, a_sks) = derive_keyset_from_seed([0xA9; 32]);
        let a_kb: KeySetBytes = (&a_ks).into();
        let a_mac = local_mac_from_thumbprint(&a_ks.thumbprint());
        let a_agent = Arc::new(
            L2ShimAgent::new(
                L2ShimAgentConfig::new([0x00; 16], a_mac, false),
                &a_kb,
                a_sks,
                Box::new(ChaCha20Rng::from_seed([0x19; 32])),
            )
            .expect("agent"),
        );
        let (b_ks, b_sks) = derive_keyset_from_seed([0xB9; 32]);
        let b_kb: KeySetBytes = (&b_ks).into();
        let b_thumb = b_ks.thumbprint();
        let b_mac = local_mac_from_thumbprint(&b_thumb);
        let b_agent = L2ShimAgent::new(
            L2ShimAgentConfig::new([0x00; 16], b_mac, false),
            &b_kb,
            b_sks,
            Box::new(ChaCha20Rng::from_seed([0x29; 32])),
        )
        .expect("agent");

        let init_env = a_agent.initiate_pairwise(b_thumb, 1_000, 1).unwrap();
        let init =
            PairwiseInit::decode_from_envelope(&HybridEnvelope44::decode(&init_env).unwrap())
                .unwrap();
        let a_static = hybrid_public_key(&a_kb.x25519, &a_kb.mlkem);
        let resp_env = b_agent
            .handle_pairwise_init(&init, &a_static, 1_100, 1)
            .unwrap()
            .unwrap();
        let resp =
            PairwiseResp::decode_from_envelope(&HybridEnvelope44::decode(&resp_env).unwrap())
                .unwrap();
        a_agent.handle_pairwise_resp(b_thumb, &resp, 1_200).unwrap();

        let mut dir = MemberDirectory::new();
        dir.insert(b_kb).unwrap();

        // A client sits behind B: its own MAC on B's client bridge (a normal
        // locally-administered unicast MAC, NOT an originator MAC). The
        // resolver maps it to B; without that the dst would miss the directory.
        let client_mac = MacAddr([0x0a, 0x11, 0x22, 0x33, 0x44, 0x55]);
        assert!(!is_group_dst(client_mac));
        let resolver = StaticResolver::new();
        assert!(resolver.insert(client_mac, b_mac));

        let counters = Arc::new(L2Counters::new());
        let (bi_w, bi_r) = MemoryL2Device::pair(a_mac, a_mac);
        let (s_w, s_r) = MemoryL2Device::pair(a_mac, a_mac);
        let clock: Arc<dyn Clock> = Arc::new(FixedClock::new(2_000));
        let (sd_tx, _) = broadcast::channel::<()>(4);
        let eg = tokio::spawn(egress_loop(
            bi_r,
            s_w,
            a_agent,
            swap_dir(dir),
            Arc::new(resolver),
            counters.clone(),
            clock,
            a_mac,
            sd_tx.subscribe(),
        ));

        // App sends to the CLIENT MAC (not B's originator MAC).
        bi_w.write_frame(&plaintext_unicast(client_mac, a_mac, b"behind B"))
            .await
            .unwrap();

        let mut buf = vec![0u8; 2048];
        let n = tokio::time::timeout(Duration::from_secs(2), s_r.read_frame(&mut buf))
            .await
            .expect("sealed frame timed out")
            .expect("read");
        let f = decode_data_frame(&buf[..n]).expect("a data frame");
        // The sealed frame keeps the CLIENT dst (AAD binds the client MAC),
        // and the resolver bumped tt_resolved (client != originator).
        assert_eq!(f.dst, client_mac);
        assert_eq!(f.src, a_mac);
        assert_eq!(counters.tt_resolved.load(Ordering::Relaxed), 1);
        assert_eq!(counters.frames_sealed.load(Ordering::Relaxed), 1);
        assert_eq!(counters.no_sa_dropped.load(Ordering::Relaxed), 0);

        // B opens it under the A→B rx key — the SA was selected by originator.
        let b_rx = b_agent
            .with_datapath(|_e, sa, _b| sa.session_keys(&a_ks.thumbprint()).map(|k| k.rx.clone()))
            .expect("B holds the SA");
        let mut replay = ReplayWindow::new();
        match crate::recv::open_and_accept(&b_rx, &f, &mut replay) {
            crate::recv::ReceiveOutcome::Delivered { payload, .. } => {
                assert_eq!(payload, b"behind B")
            }
            other => panic!("B failed to open the client-behind-node frame: {other:?}"),
        }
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
        let dir = swap_dir(dir);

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
        let peer_joined = Arc::new(Notify::new());
        let ing = tokio::spawn(ingress_loop(
            s_in,
            bo_w,
            b_agent.clone(),
            istate,
            dir,
            b_thumb, // authorized_distributor (no epoch frames in this test)
            clock,
            counters.clone(),
            Arc::clone(&peer_joined),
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
        // Learning a new peer fires the join signal (targeted-replay trigger).
        tokio::time::timeout(Duration::from_secs(1), peer_joined.notified())
            .await
            .expect("learning a new peer notifies the emit tick");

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

    /// The emit tick: a distributor with one member emits its boot-nonce
    /// announcement (broadcast) + a group-epoch envelope (unicast to the
    /// member's derived MAC) onto the substrate — observable over the
    /// in-memory device.
    #[tokio::test]
    async fn control_tick_emits_boot_and_epoch() {
        use crate::control::local_mac_from_thumbprint;
        use crate::frame::control::decode_control_frame;

        let group = [0x22; 16];
        // D = distributor.
        let (d_ks, d_sks) = derive_keyset_from_seed([0xD0; 32]);
        let d_kb: KeySetBytes = (&d_ks).into();
        let d_thumb = d_ks.thumbprint();
        let d_mac = local_mac_from_thumbprint(&d_thumb);
        let d_agent = Arc::new(
            L2ShimAgent::new(
                L2ShimAgentConfig::new(group, d_mac, true),
                &d_kb,
                d_sks,
                Box::new(ChaCha20Rng::from_seed([0xDD; 32])),
            )
            .unwrap(),
        );

        // B = a member (epoch recipient).
        let (b_ks, _) = derive_keyset_from_seed([0xB5; 32]);
        let b_kb: KeySetBytes = (&b_ks).into();
        let b_thumb = b_ks.thumbprint();
        let b_mac = local_mac_from_thumbprint(&b_thumb);
        let state_rx = static_state_rx(vec![synthetic_member_view(b_thumb, b_kb)]);

        let counters = Arc::new(L2Counters::new());
        let clock: Arc<dyn Clock> = Arc::new(FixedClock::new(1_700_000_000_000));
        // Substrate: the tick holds `s_in`; the test reads `s_ext`.
        let (s_ext, s_in) = MemoryL2Device::pair_with_mtu(d_mac, d_mac, SUBSTRATE_MTU as usize);

        let (sd_tx, _) = broadcast::channel::<()>(4);
        let tick = tokio::spawn(control_tick_loop(
            s_in,
            d_agent,
            state_rx,
            d_mac,
            d_thumb,
            counters.clone(),
            clock,
            Duration::from_millis(50),
            Arc::new(Notify::new()),
            sd_tx.subscribe(),
        ));

        // The first interval tick fires immediately; collect the emitted
        // frames and require both a boot (broadcast) and an epoch (to B).
        let mut saw_boot = false;
        let mut saw_epoch = false;
        let mut buf = vec![0u8; 8192];
        for _ in 0..6 {
            let n = match tokio::time::timeout(Duration::from_secs(2), s_ext.read_frame(&mut buf))
                .await
            {
                Ok(Ok(n)) => n,
                _ => break,
            };
            let cf = decode_control_frame(&buf[..n]).unwrap();
            match cf.tag {
                CTRL_TAG_BOOT_NONCE => {
                    assert_eq!(cf.dst, BROADCAST_MAC, "boot is broadcast");
                    assert_eq!(cf.src, d_mac);
                    saw_boot = true;
                }
                CTRL_TAG_GROUP_EPOCH => {
                    assert_eq!(cf.dst, b_mac, "epoch envelope unicast to the recipient MAC");
                    assert_eq!(cf.src, d_mac);
                    saw_epoch = true;
                }
                other => panic!("unexpected control tag {other:#x}"),
            }
            if saw_boot && saw_epoch {
                break;
            }
        }
        assert!(saw_boot, "distributor emits its boot announcement");
        assert!(saw_epoch, "distributor emits an epoch envelope to B");

        // The 50 ms interval keeps firing, but under the FixedClock every
        // wake is inside CONTROL_EMIT_FLOOR_MS of the first emit, so the floor
        // suppresses re-emits — no third frame arrives.
        assert!(
            tokio::time::timeout(Duration::from_millis(250), s_ext.read_frame(&mut buf))
                .await
                .is_err(),
            "emits are floored: no re-broadcast within the floor window"
        );

        let _ = sd_tx.send(());
        let _ = tick.await;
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
        let eg_clock: Arc<dyn Clock> = Arc::new(FixedClock::new(1_000));
        let eg = tokio::spawn(egress_loop(
            Arc::clone(&bridge),
            Arc::clone(&substrate),
            Arc::clone(&agent),
            swap_dir(MemberDirectory::new()),
            Arc::new(IdentityResolver),
            Arc::clone(&counters),
            eg_clock,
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

    // ---- Live admission feed (#50) --------------------------------------

    /// Poll a predicate until it holds or a bounded budget elapses.
    async fn wait_until(mut cond: impl FnMut() -> bool) {
        for _ in 0..200 {
            if cond() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("condition not met within budget");
    }

    /// Build an admitted [`MemberView`] from a keyset seed, wired to a status
    /// bucket URL/index. `valid_until = u64::MAX` (no temporal cull).
    fn admitted_view(seed: u8, status_url: &str, index: u32) -> (MemberView, PubkeyThumbprint) {
        let (ks, _) = derive_keyset_from_seed([seed; 32]);
        let kb: KeySetBytes = (&ks).into();
        let thumb = ks.thumbprint();
        let mut vc_id = [0u8; 16];
        vc_id.copy_from_slice(&thumb.as_bytes()[..16]);
        let view = MemberView {
            vc_id,
            issuer: DidUri::new("did:web:site.example").expect("did"),
            subject_pubkey_thumbprint: thumb,
            subject_keys: kb,
            capabilities: ScopeSet::from_strings(vec![L2_SCOPE.to_string()]).expect("scope"),
            valid_until: u64::MAX,
            status_list_ref: StatusListRef::new(status_url, index).expect("status ref"),
        };
        (view, thumb)
    }

    /// The admission feed loop rebuilds the member directory from each fresh
    /// snapshot and evicts a member that dropped out (revoked/expired): the
    /// directory shrinks, the eviction counter fires, and the gauge tracks the
    /// live count. Drives the feed via the same `watch<AgentState>` channel the
    /// poller publishes on.
    #[tokio::test]
    async fn admission_feed_rebuilds_and_evicts() {
        use std::collections::HashSet;

        let url = "https://site.example/status/0.cbor";
        let (a_view, a_thumb) = admitted_view(0xA1, url, 0);
        let (b_view, b_thumb) = admitted_view(0xB1, url, 1);

        let counters = Arc::new(L2Counters::new());
        let directory = Arc::new(ArcSwap::from_pointee(MemberDirectory::new()));

        // The feed loop rebuilds on each *fresh* snapshot (the channel's
        // initial value is pre-seen, exactly as the poller's boot snapshot is
        // consumed synchronously before the loop spawns). Start empty, then
        // publish the real snapshots.
        let (tx, rx) =
            watch::channel(AgentState::new_synthetic(Vec::new(), 0, HashSet::new(), 0).unwrap());
        let (sd_tx, _) = broadcast::channel::<()>(4);
        // Boot generation 0 (the empty initial snapshot); the real snapshots
        // below carry strictly higher generations, so each is processed.
        let feed = tokio::spawn(admission_feed_loop(
            Arc::clone(&directory),
            rx,
            0,
            Arc::clone(&counters),
            sd_tx.subscribe(),
        ));

        // Snapshot 1: both A and B active.
        tx.send(
            AgentState::new_synthetic(vec![a_view, b_view.clone()], 1_000, HashSet::new(), 1)
                .unwrap(),
        )
        .unwrap();
        wait_until(|| directory.load().len() == 2).await;
        {
            let d = directory.load();
            assert!(d
                .thumb_for_mac(&local_mac_from_thumbprint(&a_thumb))
                .is_some());
            assert!(d.get(&b_thumb).is_some());
        }
        assert_eq!(counters.admission_members_active.load(Ordering::Relaxed), 2);
        assert_eq!(
            counters.admission_members_evicted.load(Ordering::Relaxed),
            0
        );

        // Snapshot 2: A revoked → only B remains active.
        tx.send(
            AgentState::new_synthetic(vec![b_view], 2_000, HashSet::from([a_thumb]), 2).unwrap(),
        )
        .unwrap();
        wait_until(|| directory.load().len() == 1).await;
        {
            let d = directory.load();
            assert!(d.get(&a_thumb).is_none(), "A evicted from the directory");
            assert!(d.get(&b_thumb).is_some(), "B retained");
        }
        assert_eq!(counters.admission_members_active.load(Ordering::Relaxed), 1);
        assert_eq!(
            counters.admission_members_evicted.load(Ordering::Relaxed),
            1,
            "the revoked member's eviction is counted"
        );

        let _ = sd_tx.send(());
        let _ = feed.await;
    }

    /// A directory hot-swap is visible to a *running* egress loop: before the
    /// swap, a unicast to B drops as an unknown destination (no init); after
    /// the swap admits B, the same unicast emits a pairwise init. Proves the
    /// egress hot path reads the live `ArcSwap` per frame.
    #[tokio::test]
    async fn dynamic_directory_swap_visible_to_egress() {
        let (a_ks, a_sks) = derive_keyset_from_seed([0xA6; 32]);
        let a_kb: KeySetBytes = (&a_ks).into();
        let a_mac = local_mac_from_thumbprint(&a_ks.thumbprint());
        let agent = Arc::new(
            L2ShimAgent::new(
                L2ShimAgentConfig::new([0x00; 16], a_mac, false),
                &a_kb,
                a_sks,
                Box::new(ChaCha20Rng::from_seed([0x66; 32])),
            )
            .expect("agent"),
        );
        let (b_ks, _) = derive_keyset_from_seed([0xB6; 32]);
        let b_kb: KeySetBytes = (&b_ks).into();
        let b_mac = local_mac_from_thumbprint(&b_ks.thumbprint());

        let counters = Arc::new(L2Counters::new());
        let directory = Arc::new(ArcSwap::from_pointee(MemberDirectory::new()));
        let (bi_w, bi_r) = MemoryL2Device::pair(a_mac, a_mac);
        let (s_w, _s_r) = MemoryL2Device::pair_with_mtu(a_mac, a_mac, SUBSTRATE_MTU as usize);
        let clock: Arc<dyn Clock> = Arc::new(FixedClock::new(2_000));
        let (sd_tx, _) = broadcast::channel::<()>(4);
        let eg = tokio::spawn(egress_loop(
            bi_r,
            s_w,
            agent,
            Arc::clone(&directory),
            Arc::new(IdentityResolver),
            counters.clone(),
            clock,
            a_mac,
            sd_tx.subscribe(),
        ));

        // Phase 1: B is not admitted → unknown-destination drop, no init.
        bi_w.write_frame(&plaintext_unicast(b_mac, a_mac, b"one"))
            .await
            .unwrap();
        wait_until(|| counters.no_sa_dropped.load(Ordering::Relaxed) == 1).await;
        assert_eq!(counters.pairwise_init_sent.load(Ordering::Relaxed), 0);

        // Hot-swap in a directory that admits B.
        let mut d = MemberDirectory::new();
        d.insert(b_kb).unwrap();
        directory.store(Arc::new(d));

        // Phase 2: the same unicast now initiates a pairwise exchange — the
        // running loop picked up the swapped directory.
        bi_w.write_frame(&plaintext_unicast(b_mac, a_mac, b"two"))
            .await
            .unwrap();
        wait_until(|| counters.pairwise_init_sent.load(Ordering::Relaxed) == 1).await;

        let _ = sd_tx.send(());
        let _ = eg.await;
    }
}

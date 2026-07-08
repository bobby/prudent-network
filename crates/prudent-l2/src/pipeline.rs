//! Production datapath dispatch (ADR-0084 §1) — the ingress/egress frame
//! logic shared by the `prudent-l2d` daemon and the multi-node harness.
//!
//! This is deliberately **pure and synchronous** (no I/O, no clock, no
//! randomness — L18/L26): the caller supplies the decoded-frame bytes,
//! the key managers, and `now_ms`. The daemon wraps it with a real
//! `L2Device` + `SystemClock`; the madsim harness wraps it with a
//! `SimLink` + `FixedClock`. Keeping one dispatch body means the
//! deterministic simulation and the deployed daemon exercise identical
//! logic.
//!
//! - **Ingress** ([`ingress`]): the receive path — dst-filter → decode →
//!   group-vs-pairwise key selection → [`open_and_accept`] → per-reason
//!   [`L2Counters`] bump. Returns the decrypted payload to re-inject on
//!   the client bridge, or `None` on any drop.
//! - **Egress** ([`egress_seal`]): the send path — [`seal`] the plaintext
//!   under the chosen traffic key and return the full wire frame for the
//!   caller to write to the substrate device.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;

use prudent_admission::agents::l2_shim::epoch::{EpochAcceptance, GroupEpochManager};
use prudent_admission::agents::l2_shim::keys::TrafficKey;
use prudent_admission::agents::l2_shim::pairwise::PairwiseSaManager;
use prudent_core::identity::PubkeyThumbprint;
use prudent_core::l2::MacAddr;

use crate::counters::L2Counters;
use crate::error::L2FrameError;
use crate::frame::codec::{decode_data_frame, encode_data_frame};
use crate::frame::seal::seal;
use crate::recv::{open_and_accept, ReceiveOutcome};
use crate::replay::ReplayWindow;

/// The all-ones broadcast MAC. Group frames address this so every node
/// accepts them past the ingress dst-filter; unicast frames address one
/// node.
pub const BROADCAST_MAC: MacAddr = MacAddr([0xFF; 6]);

/// One decrypted, accepted inbound frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delivered {
    /// The frame's destination MAC (cleartext on the wire; carried so the
    /// daemon can rebuild the plaintext Ethernet frame for the bridge).
    pub dst: MacAddr,
    /// The frame's source (originator) MAC.
    pub src: MacAddr,
    /// The key epoch the frame was sealed under.
    pub epoch: u16,
    /// The per-key AEAD counter.
    pub counter: u64,
    /// The inner ethertype the payload was carrying (sealed, now recovered).
    pub inner_ethertype: u16,
    /// The decrypted inner payload (`inner_ethertype` stripped).
    pub payload: Vec<u8>,
}

impl Delivered {
    /// Reconstruct the plaintext Ethernet frame to re-inject on the client
    /// bridge: `dst ‖ src ‖ inner_ethertype ‖ payload`.
    pub fn to_bridge_frame(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(14 + self.payload.len());
        out.extend_from_slice(&self.dst.0);
        out.extend_from_slice(&self.src.0);
        out.extend_from_slice(&self.inner_ethertype.to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }
}

/// Ingress: run the full receive path for one raw inbound Ethernet frame.
///
/// Returns `Some(Delivered)` with the decrypted payload to re-inject on
/// the client bridge, or `None` on any drop — every drop bumps its
/// dedicated `L2Counters` field (L28), never a silent loss. Key selection
/// is caller-state-driven: group frames consult the [`GroupEpochManager`]
/// (epoch acceptance + per-sender traffic key), pairwise frames consult
/// the [`PairwiseSaManager`] (rx key for the resolved originator). The
/// replay window is consulted **after** authentication (enforced inside
/// [`open_and_accept`]) so a forged frame can never burn a genuine slot.
#[allow(clippy::too_many_arguments)]
pub fn ingress(
    epoch: &mut GroupEpochManager,
    sa: &mut PairwiseSaManager,
    boots: &BTreeMap<MacAddr, [u8; 8]>,
    mac_to_thumb: &BTreeMap<MacAddr, PubkeyThumbprint>,
    replay: &mut BTreeMap<(MacAddr, u16), ReplayWindow>,
    counters: &L2Counters,
    my_mac: MacAddr,
    bytes: &[u8],
    now_ms: u64,
) -> Option<Delivered> {
    let f = match decode_data_frame(bytes) {
        Ok(f) => f,
        Err(L2FrameError::UnknownEthertype { .. }) => {
            counters
                .unknown_ethertype_dropped
                .fetch_add(1, Ordering::Relaxed);
            return None;
        }
        Err(_) => return None,
    };

    // Substrate delivery: a NIC/bridge only hands up frames addressed to
    // this node or broadcast. Without this a non-recipient would attempt a
    // decrypt and spuriously bump auth-failure (true E2E means a
    // non-recipient holds no transiting key). No counter — the frame was
    // never ours to process.
    if f.dst != my_mac && f.dst != BROADCAST_MAC {
        return None;
    }

    // Select the key with only immutable borrows so the mutable replay
    // borrow below does not conflict.
    let key: TrafficKey = if f.header.is_group_keyed() {
        match epoch.accept_epoch(f.header.epoch, now_ms) {
            EpochAcceptance::AheadDrop => {
                counters.epoch_ahead_dropped.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            EpochAcceptance::BehindDrop => {
                counters
                    .epoch_behind_dropped
                    .fetch_add(1, Ordering::Relaxed);
                return None;
            }
            EpochAcceptance::Current | EpochAcceptance::Grace => {
                let boot = match boots.get(&f.src) {
                    Some(b) => *b,
                    None => {
                        counters.no_sa_dropped.fetch_add(1, Ordering::Relaxed);
                        return None;
                    }
                };
                match epoch.traffic_key(f.header.epoch, now_ms, f.src, &boot) {
                    Ok(Some(k)) => k,
                    _ => return None,
                }
            }
        }
    } else {
        let peer = match mac_to_thumb.get(&f.src) {
            Some(t) => *t,
            None => {
                counters.no_sa_dropped.fetch_add(1, Ordering::Relaxed);
                return None;
            }
        };
        match sa.session_keys(&peer) {
            Some(k) => k.rx.clone(),
            None => {
                counters.no_sa_dropped.fetch_add(1, Ordering::Relaxed);
                return None;
            }
        }
    };

    let replay_win = replay.entry((f.src, f.header.epoch)).or_default();
    match open_and_accept(&key, &f, replay_win) {
        ReceiveOutcome::Delivered {
            inner_ethertype,
            payload,
        } => {
            counters.frames_opened.fetch_add(1, Ordering::Relaxed);
            Some(Delivered {
                dst: f.dst,
                src: f.src,
                epoch: f.header.epoch,
                counter: f.header.counter,
                inner_ethertype,
                payload,
            })
        }
        ReceiveOutcome::Replayed => {
            counters.replay_dropped.fetch_add(1, Ordering::Relaxed);
            None
        }
        ReceiveOutcome::AuthFailed => {
            counters.frame_auth_failed.fetch_add(1, Ordering::Relaxed);
            None
        }
    }
}

/// Egress: seal `payload` under `key` and return the full Ethernet frame
/// to write to the substrate device. Bumps `frames_sealed` on success; a
/// per-key counter wrap surfaces as [`L2FrameError::CounterWrapRefused`]
/// (the caller bumps `counter_wrap_refused`).
#[allow(clippy::too_many_arguments)]
pub fn egress_seal(
    key: &TrafficKey,
    dst: MacAddr,
    src: MacAddr,
    epoch: u16,
    counter: u64,
    flags: u8,
    inner_ethertype: u16,
    payload: &[u8],
    counters: &L2Counters,
) -> Result<Vec<u8>, L2FrameError> {
    let mut ct = Vec::new();
    let header = seal(
        key,
        dst,
        src,
        epoch,
        counter,
        flags,
        inner_ethertype,
        payload,
        &mut ct,
    )?;
    counters.frames_sealed.fetch_add(1, Ordering::Relaxed);
    let mut frame = Vec::new();
    encode_data_frame(dst, src, &header, &ct, &mut frame)?;
    Ok(frame)
}

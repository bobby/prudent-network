//! Daemon-hosted MLS group data path (ADR-0078, M3.4c/d) — "group on the wire".
//!
//! [`crate::group::GroupSessions`] is the synchronous, generic keying core. This
//! module is the async daemon shim that hosts it: one [`tokio`] task owns the
//! concrete `GroupSessions<C>` (encapsulating the `mls-rs` config type `C` so it
//! never leaks into the non-generic daemon), and a non-generic [`GroupHandle`]
//! drives it over channels. The task is the single owner of the group state —
//! all mutation is serialized through it, so no lock is needed around the
//! sessions.
//!
//! # Data flow
//!
//! - **Inbound.** The daemon's `peer_inbound_task` interception hookpoint routes
//!   `ReceivedFrame::Group` frames and forwards their `(from, bytes)` to
//!   [`GroupHandle::inbound_sender`]. The task decodes the [`GroupFrame`],
//!   runs [`GroupSessions::route_inbound`], and on a decrypted
//!   [`GroupInbound::Application`] forwards the payload to the local consumer
//!   **seam** (a bounded channel the caller drains — the future cot-gateway
//!   `AF_UNIX` IPC attaches here).
//! - **Outbound.** [`GroupHandle`] commands (`create_group` / `key_package` /
//!   `apply_membership` / `send_payload`) call the sessions and **broadcast**
//!   the resulting [`GroupFrame`]s to every direct peer via [`QuicDelivery`].
//!
//! # Delivery model (v0)
//!
//! ADR-0078 §2: broadcast to direct peers. A frame for a group this node does
//! not host is dropped (counted `group_inbound_not_member_total`); **multi-hop
//! tree replication + dedup is the deferred scaling form**, not built here. For
//! the fully-meshed bench (every node in radio range) a single broadcast reaches
//! all members in one hop.
//!
//! # Determinism / discipline
//!
//! `now_ms` for every MLS entry point comes from the caller-supplied
//! [`Clock`] (L18/L26 — the same `SystemClock` /
//! `FixedClock` seam the rest of the daemon uses). Every inbound outcome and
//! every drop is a dedicated counter (L11/L28). The module is gated
//! `not(madsim)` with the daemon (real UDP/QUIC I/O) and requires the `group`
//! feature.

use std::collections::BTreeMap;
use std::sync::Arc;

use bytes::Bytes;
use mls_rs::client_builder::MlsConfig;
use mls_rs::MlsMessage;
use tokio::sync::{mpsc, oneshot};

use prudent_core::clock::Clock;
use prudent_core::identity::PubkeyThumbprint;
use prudent_core::routing::group::{GroupFrame, GROUP_ID_LEN};

use crate::group::membership::MembershipDelta;
use crate::group::{GroupInbound, GroupSessions, GroupSessionsError};
use crate::metrics::MeshMetrics;
use crate::routing::runner::RoutingFrame;
use crate::transport::PeerDelivery;

use super::runtime::{QuicDelivery, QuicPeerLinks};

/// Bounded capacity of the inbound `(from, GroupFrame-bytes)` channel from the
/// per-peer inbound tasks into the group task. Backpressure past this drops the
/// oldest — an over-cap inbound rate is either a flood or a stalled task; a
/// bounded channel keeps the memory footprint fixed (L7 posture).
const GROUP_INBOUND_CAP: usize = 512;
/// Bounded capacity of the command channel (operator/admission-driven group
/// mutations). Small: commands are infrequent relative to frames.
const GROUP_COMMAND_CAP: usize = 64;

/// A decrypted application payload delivered out of the group task to the local
/// consumer seam (the cot-gateway IPC, eventually). ADR-0078 §2.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GroupInboundPayload {
    /// The group the payload was addressed to.
    pub group_id: [u8; GROUP_ID_LEN],
    /// The MLS-authenticated sender's `pubkey_thumbprint` (L15).
    pub sender: PubkeyThumbprint,
    /// The decrypted application payload.
    pub payload: Vec<u8>,
}

/// Errors returned to a [`GroupHandle`] caller (L11).
#[derive(Debug, thiserror::Error)]
pub enum GroupTaskError {
    /// The underlying [`GroupSessions`] operation failed.
    #[error("group task: {0}")]
    Sessions(#[from] GroupSessionsError),
    /// The group task has exited — its command receiver or the reply channel was
    /// dropped. The daemon is shutting down or the task panicked; the caller
    /// cannot make progress.
    #[error("group task: task is gone (channel closed)")]
    TaskGone,
    /// A KeyPackage supplied to `apply_membership` did not decode as an
    /// `MlsMessage`. Surfaced to the caller rather than silently skipping the
    /// Add (which would leave the member out of the group without signal).
    #[error("group task: key package for {0:?} failed to decode")]
    BadKeyPackage(PubkeyThumbprint),
}

/// Commands the [`GroupHandle`] sends to the group task. Each carries a oneshot
/// reply so the caller learns the outcome (and, for `key_package`, the bytes).
enum GroupCommand {
    Create {
        group_id: [u8; GROUP_ID_LEN],
        reply: oneshot::Sender<Result<(), GroupTaskError>>,
    },
    KeyPackage {
        reply: oneshot::Sender<Result<Vec<u8>, GroupTaskError>>,
    },
    ApplyMembership {
        group_id: [u8; GROUP_ID_LEN],
        delta: MembershipDelta,
        /// Raw KeyPackage bytes keyed by the to-add member's thumbprint. Decoded
        /// to `MlsMessage` inside the task (kept as bytes on the channel so the
        /// non-generic handle never touches an `mls-rs` type).
        key_packages: BTreeMap<PubkeyThumbprint, Vec<u8>>,
        /// The epoch after applying the commit.
        reply: oneshot::Sender<Result<u64, GroupTaskError>>,
    },
    SendPayload {
        group_id: [u8; GROUP_ID_LEN],
        payload: Vec<u8>,
        reply: oneshot::Sender<Result<(), GroupTaskError>>,
    },
}

/// Non-generic handle to the group task. Cloneable; every clone drives the same
/// task. The `C` of the hosted [`GroupSessions`] is fully encapsulated by the
/// task, so the daemon holds this concrete handle without threading a type
/// parameter through its runtime.
#[derive(Clone)]
pub struct GroupHandle {
    cmd_tx: mpsc::Sender<GroupCommand>,
    inbound_tx: mpsc::Sender<(PubkeyThumbprint, Bytes)>,
}

impl GroupHandle {
    /// A sender the per-peer inbound tasks push intercepted `GroupFrame` bytes
    /// into (with the sending peer's thumbprint). Cloned per inbound task.
    pub fn inbound_sender(&self) -> mpsc::Sender<(PubkeyThumbprint, Bytes)> {
        self.inbound_tx.clone()
    }

    /// Create a new group this node owns (epoch 0, sole member).
    pub async fn create_group(&self, group_id: [u8; GROUP_ID_LEN]) -> Result<(), GroupTaskError> {
        let (reply, rx) = oneshot::channel();
        self.send(GroupCommand::Create { group_id, reply }).await?;
        rx.await.map_err(|_| GroupTaskError::TaskGone)?
    }

    /// Generate this node's MLS KeyPackage bytes (for a committer to Add it).
    pub async fn key_package(&self) -> Result<Vec<u8>, GroupTaskError> {
        let (reply, rx) = oneshot::channel();
        self.send(GroupCommand::KeyPackage { reply }).await?;
        rx.await.map_err(|_| GroupTaskError::TaskGone)?
    }

    /// Drive a membership delta into a hosted group and broadcast the resulting
    /// Commit + Welcome frames. Returns the epoch after the commit.
    pub async fn apply_membership(
        &self,
        group_id: [u8; GROUP_ID_LEN],
        delta: MembershipDelta,
        key_packages: BTreeMap<PubkeyThumbprint, Vec<u8>>,
    ) -> Result<u64, GroupTaskError> {
        let (reply, rx) = oneshot::channel();
        self.send(GroupCommand::ApplyMembership {
            group_id,
            delta,
            key_packages,
            reply,
        })
        .await?;
        rx.await.map_err(|_| GroupTaskError::TaskGone)?
    }

    /// Encrypt an application payload to a hosted group and broadcast it.
    pub async fn send_payload(
        &self,
        group_id: [u8; GROUP_ID_LEN],
        payload: Vec<u8>,
    ) -> Result<(), GroupTaskError> {
        let (reply, rx) = oneshot::channel();
        self.send(GroupCommand::SendPayload {
            group_id,
            payload,
            reply,
        })
        .await?;
        rx.await.map_err(|_| GroupTaskError::TaskGone)?
    }

    async fn send(&self, cmd: GroupCommand) -> Result<(), GroupTaskError> {
        self.cmd_tx
            .send(cmd)
            .await
            .map_err(|_| GroupTaskError::TaskGone)
    }
}

/// Spawn the group task over an already-built [`GroupSessions`]. Returns the
/// non-generic [`GroupHandle`]; the caller drains `payload_seam` for decrypted
/// inbound application payloads.
///
/// `delivery` + `peers` are the daemon's shared QUIC handles (broadcast +
/// direct-peer enumeration); `clock` is the L18/L26 time source.
pub fn spawn_group_task<C>(
    sessions: GroupSessions<C>,
    delivery: Arc<QuicDelivery>,
    peers: Arc<QuicPeerLinks>,
    clock: Arc<dyn Clock>,
    metrics: Arc<MeshMetrics>,
    payload_seam: mpsc::Sender<GroupInboundPayload>,
) -> GroupHandle
where
    C: MlsConfig + Send + 'static,
{
    let (cmd_tx, cmd_rx) = mpsc::channel(GROUP_COMMAND_CAP);
    let (inbound_tx, inbound_rx) = mpsc::channel(GROUP_INBOUND_CAP);
    tokio::spawn(group_loop(
        sessions,
        delivery,
        peers,
        clock,
        metrics,
        payload_seam,
        cmd_rx,
        inbound_rx,
    ));
    GroupHandle { cmd_tx, inbound_tx }
}

#[allow(clippy::too_many_arguments)]
async fn group_loop<C>(
    mut sessions: GroupSessions<C>,
    delivery: Arc<QuicDelivery>,
    peers: Arc<QuicPeerLinks>,
    clock: Arc<dyn Clock>,
    metrics: Arc<MeshMetrics>,
    payload_seam: mpsc::Sender<GroupInboundPayload>,
    mut cmd_rx: mpsc::Receiver<GroupCommand>,
    mut inbound_rx: mpsc::Receiver<(PubkeyThumbprint, Bytes)>,
) where
    C: MlsConfig + Send + 'static,
{
    loop {
        tokio::select! {
            maybe = inbound_rx.recv() => {
                let Some((from, bytes)) = maybe else { break };
                handle_inbound(&mut sessions, &clock, &metrics, &payload_seam, from, &bytes);
            }
            maybe = cmd_rx.recv() => {
                let Some(cmd) = maybe else { break };
                handle_command(&mut sessions, &delivery, &peers, &clock, cmd);
            }
        }
    }
    tracing::info!("group task: all senders dropped; group task exiting");
}

/// Decode + route one inbound `GroupFrame`. Every outcome is a dedicated counter
/// (L11/L28); a decrypted application payload is forwarded to the consumer seam.
fn handle_inbound<C>(
    sessions: &mut GroupSessions<C>,
    clock: &Arc<dyn Clock>,
    metrics: &MeshMetrics,
    payload_seam: &mpsc::Sender<GroupInboundPayload>,
    from: PubkeyThumbprint,
    bytes: &[u8],
) where
    C: MlsConfig,
{
    let frame = match GroupFrame::decode(bytes) {
        Ok(f) => f,
        Err(e) => {
            metrics.inc_group_route_failed();
            tracing::warn!(peer = %hex::encode(from.0), error = %e, "group task: inbound GroupFrame decode failed");
            return;
        }
    };
    match sessions.route_inbound(&frame, clock.now_ms()) {
        Ok(GroupInbound::Application {
            group_id,
            sender,
            payload,
        }) => {
            let out = GroupInboundPayload {
                group_id,
                sender,
                payload,
            };
            // Non-blocking: a full seam drops the payload with a dedicated
            // counter rather than stalling the group task (which would back up
            // every group's control processing behind one slow consumer).
            match payload_seam.try_send(out) {
                Ok(()) => metrics.inc_group_payload_delivered(),
                Err(mpsc::error::TrySendError::Full(_)) => {
                    metrics.inc_group_payload_seam_dropped();
                    tracing::warn!(
                        group = %hex::encode(group_id),
                        "group task: consumer seam full; dropping decrypted payload"
                    );
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    metrics.inc_group_payload_seam_dropped();
                    tracing::warn!(
                        group = %hex::encode(group_id),
                        "group task: consumer seam closed; dropping decrypted payload"
                    );
                }
            }
        }
        Ok(GroupInbound::MembershipChanged { group_id, epoch }) => {
            metrics.inc_group_membership_applied();
            tracing::debug!(group = %hex::encode(group_id), epoch, "group task: applied inbound membership commit");
        }
        Ok(GroupInbound::Joined { group_id, epoch }) => {
            metrics.inc_group_joined();
            tracing::info!(group = %hex::encode(group_id), epoch, "group task: joined group via inbound Welcome");
        }
        Ok(GroupInbound::NotAMember { group_id }) => {
            // v0 delivery: no relay. The tree-replication scaling form would
            // forward this toward the group's members (ADR-0078 §2).
            metrics.inc_group_inbound_not_member();
            tracing::trace!(group = %hex::encode(group_id), "group task: inbound frame for a non-hosted group; dropped (v0 no relay)");
        }
        Ok(GroupInbound::Ignored { group_id }) => {
            tracing::trace!(group = %hex::encode(group_id), "group task: inbound control frame accepted, no membership change");
        }
        Err(e) => {
            metrics.inc_group_route_failed();
            tracing::warn!(peer = %hex::encode(from.0), error = %e, "group task: route_inbound failed");
        }
    }
}

fn handle_command<C>(
    sessions: &mut GroupSessions<C>,
    delivery: &QuicDelivery,
    peers: &QuicPeerLinks,
    clock: &Arc<dyn Clock>,
    cmd: GroupCommand,
) where
    C: MlsConfig,
{
    match cmd {
        GroupCommand::Create { group_id, reply } => {
            let res = sessions
                .create_group(group_id, clock.now_ms())
                .map_err(GroupTaskError::from);
            let _ = reply.send(res);
        }
        GroupCommand::KeyPackage { reply } => {
            let res = sessions
                .key_package(clock.now_ms())
                .map_err(GroupTaskError::from);
            let _ = reply.send(res);
        }
        GroupCommand::ApplyMembership {
            group_id,
            delta,
            key_packages,
            reply,
        } => {
            let res = apply_membership_and_broadcast(
                sessions,
                delivery,
                peers,
                clock.now_ms(),
                group_id,
                &delta,
                key_packages,
            );
            let _ = reply.send(res);
        }
        GroupCommand::SendPayload {
            group_id,
            payload,
            reply,
        } => {
            let res = match sessions.encrypt(&group_id, &payload, b"") {
                Ok(frame) => {
                    broadcast_frame(delivery, peers, &frame);
                    Ok(())
                }
                Err(e) => Err(GroupTaskError::from(e)),
            };
            let _ = reply.send(res);
        }
    }
}

/// Decode the KeyPackages, drive the delta into the group, and broadcast the
/// resulting Commit + Welcome frames.
fn apply_membership_and_broadcast<C>(
    sessions: &mut GroupSessions<C>,
    delivery: &QuicDelivery,
    peers: &QuicPeerLinks,
    now_ms: u64,
    group_id: [u8; GROUP_ID_LEN],
    delta: &MembershipDelta,
    key_packages: BTreeMap<PubkeyThumbprint, Vec<u8>>,
) -> Result<u64, GroupTaskError>
where
    C: MlsConfig,
{
    let mut decoded = BTreeMap::new();
    for (thumb, bytes) in key_packages {
        let kp =
            MlsMessage::from_bytes(&bytes).map_err(|_| GroupTaskError::BadKeyPackage(thumb))?;
        decoded.insert(thumb, kp);
    }
    let frames = sessions.apply_membership(&group_id, delta, &decoded, now_ms)?;
    let epoch = sessions
        .epoch(&group_id)
        .expect("group exists after a successful apply_membership");
    for frame in &frames {
        broadcast_frame(delivery, peers, frame);
    }
    Ok(epoch)
}

/// Broadcast one `GroupFrame` to every direct peer (v0 delivery). Per-peer send
/// success/failure counters are bumped inside [`QuicDelivery::send_frame`]
/// (`inter_peer_frame_group_sent` / `_send_failed`), so a disconnected peer is
/// visible without a panic.
fn broadcast_frame(delivery: &QuicDelivery, peers: &QuicPeerLinks, frame: &GroupFrame) {
    let body = Bytes::from(frame.encode());
    for thumb in peers.thumbs() {
        // Ignore the per-send Result: QuicDelivery already bumps the dedicated
        // per-kind send-failed counter + logs on error (L28). Nothing actionable
        // here beyond that — a failed peer is dropped from this broadcast.
        let _ = delivery.send_frame(thumb, RoutingFrame::Group(body.clone()));
    }
}

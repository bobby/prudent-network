//! Outbound + inbound forwarder loops (Phase 2C.7, ADR-0054).
//!
//! Two free functions, both intended to be spawned as long-running
//! tokio tasks per `MeshNode`. Together they wire TUN ↔ QUIC through
//! the data-plane next-hop lookup:
//!
//! - [`outbound_loop`]: reads packets from the local TUN, extracts
//!   the IPv6 destination, looks up the next hop via the supplied
//!   [`NextHopTable`], and either re-injects (Local — atypical from
//!   TUN, but handled), forwards via the matching [`PeerConnection`]
//!   in `peer_connections`, or drops.
//! - [`inbound_loop_for_connection`]: per-connection task that polls
//!   the peer's QUIC datagrams. `Data` frames are subject to the same
//!   next-hop lookup (so a relay node forwards through); `RootAnnouncement`
//!   and `PeerAdvertisement` frames are routed via a caller-supplied
//!   callback (in 2C.7 the integration test discards them — the
//!   routing-protocol → data-plane wiring is post-Phase-2C).
//!
//! # Concurrency model
//!
//! The forwarder doesn't own any shared mutable state of its own;
//! all coordination flows through the caller-supplied
//! `peer_connections` map (an `Arc<RwLock<HashMap<...>>>`). The
//! caller is responsible for inserting entries when a new peer
//! connects + removing them when a connection drops.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use prudent_core::address::Ipv6Address;

use crate::metrics::{ForwardingOutcome, FrameKind, MeshMetrics};
use crate::quic::{PeerConnection, ReceivedFrame};
use crate::tun::{device::MAX_TUN_PACKET_LEN, packet::parse_destination, TunDevice};

use super::error::DataPlaneError;
use super::next_hop::{NextHopDecision, NextHopTable};

/// Shared connection map keyed by peer IPv6 address (the address
/// derived from the peer's hybrid-cert `SubjectCN`).
///
/// The outbound + inbound loops read from this map to dispatch
/// `Forward` decisions. The caller adds entries after a successful
/// `connect` / `accept`; removal on connection drop is the caller's
/// responsibility (typically inside a wrapper task that calls
/// [`inbound_loop_for_connection`] and removes on return).
///
/// Backed by `std::sync::RwLock` (NOT `tokio::sync::RwLock`) so the
/// production `QuicPeerLinks` registry can hand out a clone of its
/// internal IPv6 index as a live shared view (3-D.3b.2 — the
/// production `register`/`unregister` calls are sync and cannot
/// `await` to acquire a tokio lock). Critical sections are O(1)
/// HashMap operations; held strictly across a `get`/`insert`/
/// `remove`, never across an `.await`.
pub type PeerConnections = Arc<RwLock<HashMap<Ipv6Address, PeerConnection>>>;

/// Read packets from `tun`, run the next-hop decision, dispatch.
///
/// Runs forever (or until the TUN closes / yields an unrecoverable
/// error). The caller spawns this on a tokio task.
pub async fn outbound_loop<T, N>(
    tun: Arc<T>,
    next_hop: Arc<N>,
    peer_connections: PeerConnections,
    metrics: Arc<MeshMetrics>,
) -> Result<(), DataPlaneError>
where
    T: TunDevice,
    N: NextHopTable + ?Sized,
{
    let mut buf = vec![0u8; MAX_TUN_PACKET_LEN];
    loop {
        let n = tun.read_packet(&mut buf).await?;
        metrics.inc_tun_packet_received();
        let packet = &buf[..n];

        let dest = match parse_destination(packet) {
            Ok(d) => d,
            Err(_) => {
                metrics.inc_tun_invalid_packet();
                continue;
            }
        };

        // Origination: a locally-sourced packet leaving via the TUN.
        // The local node is the source host, not an intermediate
        // router, so the hop limit is NOT decremented here (matches
        // RFC 8200 — only forwarding routers decrement).
        dispatch(
            &*next_hop,
            dest,
            packet,
            &tun,
            &peer_connections,
            &metrics,
            false,
        )
        .await?;
    }
}

/// Per-connection inbound loop. Polls `connection.recv_frame()` in a
/// loop; `Data` frames go through the next-hop lookup; control
/// frames (`RootAnnouncement` / `PeerAdvertisement`) are passed to
/// the caller-supplied `on_control` callback so the routing-protocol
/// layer (when wired) can ingest them.
///
/// Returns when the peer closes the connection or yields an
/// unrecoverable transport error. The caller should remove the
/// matching entry from `peer_connections` on return.
pub async fn inbound_loop_for_connection<T, N, F>(
    connection: PeerConnection,
    tun: Arc<T>,
    next_hop: Arc<N>,
    peer_connections: PeerConnections,
    metrics: Arc<MeshMetrics>,
    mut on_control: F,
) -> Result<(), DataPlaneError>
where
    T: TunDevice,
    N: NextHopTable + ?Sized,
    F: FnMut(ReceivedFrame) + Send + 'static,
{
    loop {
        // Two QUIC carriers feed the same frame handler (ADR-0051 +
        // the stream-carrier fix): data-plane IPv6 packets arrive as
        // datagrams; hybrid-signed control frames (too large for a
        // datagram on a real link) arrive as uni streams.
        //
        // Cancel-safety: `read_datagram` and `accept_uni` are both
        // cancel-safe to drop, so whichever loses the `select!` is
        // discarded cleanly. The uni-stream READ happens in the arm
        // *body* (after `accept_control_stream` wins), NOT as a select
        // await point — otherwise a concurrently-ready datagram could
        // cancel an in-progress stream read and silently lose a frame.
        let frame = tokio::select! {
            datagram = connection.recv_frame() => match datagram? {
                Some(f) => f,
                None => return Ok(()), // peer closed cleanly
            },
            accepted = connection.accept_control_stream() => {
                let mut stream = match accepted? {
                    Some(s) => s,
                    None => return Ok(()), // peer closed cleanly
                };
                connection.read_control_frame(&mut stream).await?
            }
        };

        if connection.is_retired() {
            metrics.inc_production_connection_retired_frame();
            return Ok(());
        }
        connection.ensure_usable()?;
        match frame {
            ReceivedFrame::Data(body) => {
                let bytes = body.as_ref();
                let dest = match parse_destination(bytes) {
                    Ok(d) => d,
                    Err(_) => {
                        // Not a TUN-device failure — a peer sent a
                        // non-IPv6 payload. Use the dedicated counter
                        // so operators can distinguish peer misbehaviour
                        // from kernel-TUN parse errors.
                        metrics.inc_data_frame_malformed();
                        continue;
                    }
                };
                // Relay: this packet arrived FROM a peer. If the
                // next-hop is another peer (Forward), this node is
                // acting as an intermediate router, so the hop limit is
                // decremented (ADR-0077 loop guard 2). Local / Egress
                // terminate here and don't decrement.
                dispatch(
                    &*next_hop,
                    dest,
                    bytes,
                    &tun,
                    &peer_connections,
                    &metrics,
                    true,
                )
                .await?;
            }
            control @ (ReceivedFrame::RootAnnouncement(_)
            | ReceivedFrame::PeerAdvertisement(_)
            | ReceivedFrame::RevocationMutation(_)
            | ReceivedFrame::AemPinSketch(_)
            | ReceivedFrame::AemNegentropy(_)
            | ReceivedFrame::Group(_)) => {
                on_control(control);
            }
        }
    }
}

/// Shared dispatch: given a parsed `dest`, look up the next hop and
/// either write to TUN (Local), forward to the matching peer
/// connection (Forward), or drop.
///
/// Always returns `Ok(())`. Per-packet failures (TUN write I/O error,
/// QUIC `send_data` error to the next-hop peer) are caught here,
/// bump their dedicated counters, and DO NOT propagate — a transient
/// per-packet failure should not tear down the inbound or outbound
/// loop. The fatal failure modes (TUN `read_packet` Err, peer
/// `recv_frame` Err) live in the caller and are correctly propagated
/// as `DataPlaneError` there. (3-D.3b review followup F2.)
async fn dispatch<T, N>(
    next_hop: &N,
    dest: Ipv6Address,
    packet: &[u8],
    tun: &Arc<T>,
    peer_connections: &PeerConnections,
    metrics: &Arc<MeshMetrics>,
    // ADR-0077 loop guard 2: `true` when `packet` arrived from a peer
    // (relay path) — a Forward decision then decrements the IPv6 hop
    // limit. `false` for locally-originated packets (the source host
    // does not decrement; RFC 8200).
    is_relay: bool,
) -> Result<(), DataPlaneError>
where
    T: TunDevice,
    N: NextHopTable + ?Sized,
{
    match next_hop.lookup(dest) {
        NextHopDecision::Local => {
            match tun.write_packet(packet).await {
                Ok(()) => {
                    metrics.inc_tun_packet_written();
                    metrics.inc_forwarding(ForwardingOutcome::Local);
                }
                Err(_e) => {
                    // Transient TUN write failure (kernel pressure,
                    // namespace eviction). Drop the packet; the inbound
                    // loop continues so a per-host TUN hiccup doesn't
                    // synchronously disconnect every peer (F2).
                    metrics.inc_tun_packet_write_failed();
                }
            }
            Ok(())
        }
        NextHopDecision::Forward(peer_ipv6) => {
            // ADR-0077 loop guard 2: on the relay path, decrement the
            // IPv6 hop limit before forwarding to the next peer. An
            // expired packet (hop limit 0/1) is dropped here with its
            // own dedicated counter — the universal routing-loop
            // backstop. On the origination path the local node is the
            // source host, not a router, so the packet is forwarded
            // unchanged (RFC 8200).
            // On the relay path `decrement_hop_limit` returns an owned,
            // mutated copy; on the origination path nothing is mutated, so
            // borrow the caller's buffer (`send_data` takes `&[u8]`) — no
            // per-packet allocation/memcpy on the hot path.
            let relayed: std::borrow::Cow<'_, [u8]> = if is_relay {
                match crate::tun::packet::decrement_hop_limit(packet) {
                    Some(buf) => std::borrow::Cow::Owned(buf),
                    None => {
                        metrics.inc_hop_limit_exceeded();
                        metrics.inc_forwarding(ForwardingOutcome::Drop);
                        return Ok(());
                    }
                }
            } else {
                std::borrow::Cow::Borrowed(packet)
            };
            // Sync RwLock — released before any `.await` follows.
            let conn = peer_connections
                .read()
                .expect("peer_connections poisoned")
                .get(&peer_ipv6)
                .cloned();
            match conn {
                Some(conn) => {
                    // `send_data` itself bumps the per-frame-kind sent
                    // counter on success; we add the forwarding-
                    // outcome counter here to bracket the decision.
                    // On Err, bump the dedicated per-FrameKind
                    // send-failed counter at the call site (per
                    // `feedback_silent_drop_at_send_call_sites.md`)
                    // and DROP — do not propagate, because the failed
                    // send is to the *next-hop* peer, not the peer
                    // whose inbound loop is running. Killing the
                    // receiver because the relay target is unhappy is
                    // wrong (F2).
                    match conn.send_data(relayed.as_ref()) {
                        Ok(()) => {
                            metrics.inc_forwarding(ForwardingOutcome::Forward);
                        }
                        Err(_e) => {
                            metrics.inc_inter_peer_frame_send_failed(FrameKind::Data);
                            metrics.inc_forwarding(ForwardingOutcome::Drop);
                        }
                    }
                    Ok(())
                }
                None => {
                    // No live connection to the supposed next hop —
                    // drop. Operator metric surfaces the rate.
                    metrics.inc_forwarding(ForwardingOutcome::Drop);
                    Ok(())
                }
            }
        }
        decision @ (NextHopDecision::Egress | NextHopDecision::FederationEgress) => {
            // ADR-0077: this node is a gateway and the destination is a
            // non-member (internet) address. Write the packet back to
            // the local TUN; the host kernel — whose real default route
            // on a gateway is the uplink, never `prdt0` — routes it out
            // + NATs it. On the relay path the gateway is itself a
            // forwarding router for this packet, so decrement the IPv6
            // hop limit first (RFC 8200) and drop an expired packet with
            // the universal loop-backstop counter — defense in depth
            // against a host whose kernel route still points a covering
            // prefix back at `prdt0` (loop guard 2 on the egress path).
            // On the origination path the local node is the source host,
            // not a router, so the packet egresses unchanged. Loop guard
            // 1: a gateway returns Egress, never Forward, for a non-member
            // destination.
            //
            // M5: FederationEgress is mechanically identical — the packet
            // terminates at the local TUN and the kernel's route toward
            // the federated interface carries it across the boundary.
            // Only the success counter differs (internet vs federation
            // egress are separately counted, L28).
            let egressed: std::borrow::Cow<'_, [u8]> = if is_relay {
                match crate::tun::packet::decrement_hop_limit(packet) {
                    Some(buf) => std::borrow::Cow::Owned(buf),
                    None => {
                        metrics.inc_hop_limit_exceeded();
                        metrics.inc_forwarding(ForwardingOutcome::Drop);
                        return Ok(());
                    }
                }
            } else {
                std::borrow::Cow::Borrowed(packet)
            };
            match tun.write_packet(egressed.as_ref()).await {
                Ok(()) => {
                    if matches!(decision, NextHopDecision::Egress) {
                        metrics.inc_gateway_egress();
                    } else {
                        metrics.inc_federation_egress();
                    }
                }
                Err(_e) => {
                    // Same transient-TUN-write posture as Local (F2).
                    metrics.inc_tun_packet_write_failed();
                }
            }
            Ok(())
        }
        NextHopDecision::Drop => {
            metrics.inc_forwarding(ForwardingOutcome::Drop);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data_plane::next_hop::StaticNextHopTable;
    use crate::tun::memory::MemoryTunDevice;

    fn ipv6(byte: u8) -> Ipv6Address {
        let mut a = [0u8; 16];
        a[0] = 0xfd;
        a[15] = byte;
        Ipv6Address(a)
    }

    fn ipv6_packet(src: Ipv6Address, dest: Ipv6Address, marker: u8) -> Vec<u8> {
        let mut p = vec![0u8; 41];
        p[0] = 0x60;
        p[7] = 64;
        p[8..24].copy_from_slice(&src.0);
        p[24..40].copy_from_slice(&dest.0);
        p[40] = marker;
        p
    }

    /// Local destinations route back to the TUN device.
    #[tokio::test]
    async fn dispatch_local_writes_to_tun() {
        let me = ipv6(1);
        let table = Arc::new(StaticNextHopTable::new_empty(me));
        let (tun, mut control) = MemoryTunDevice::new();
        let conns: PeerConnections = Arc::new(RwLock::new(HashMap::new()));
        let metrics = MeshMetrics::arc();

        let packet = ipv6_packet(ipv6(2), me, 0x42);
        dispatch(&*table, me, &packet, &tun, &conns, &metrics, false)
            .await
            .unwrap();

        let received = control.recv_inbound().await.unwrap();
        assert_eq!(received, packet);
        assert_eq!(metrics.tun_packets_written_total(), 1);
        assert_eq!(metrics.forwarding_local_total(), 1);
    }

    /// Unknown destination drops + bumps counter.
    #[tokio::test]
    async fn dispatch_unknown_destination_drops() {
        let me = ipv6(1);
        let unknown = ipv6(99);
        let table = Arc::new(StaticNextHopTable::new_empty(me));
        let (tun, _control) = MemoryTunDevice::new();
        let conns: PeerConnections = Arc::new(RwLock::new(HashMap::new()));
        let metrics = MeshMetrics::arc();

        let packet = ipv6_packet(me, unknown, 0x77);
        dispatch(&*table, unknown, &packet, &tun, &conns, &metrics, false)
            .await
            .unwrap();

        assert_eq!(metrics.forwarding_drop_total(), 1);
        assert_eq!(metrics.tun_packets_written_total(), 0);
    }

    /// ADR-0077: a gateway egress decision writes the packet back to
    /// the TUN (for the kernel to NAT out the uplink) and bumps the
    /// dedicated egress counter — not the Local counter.
    #[tokio::test]
    async fn dispatch_egress_writes_to_tun() {
        let me = ipv6(1);
        // Static table that returns Egress for any non-self dest.
        struct EgressTable {
            me: Ipv6Address,
        }
        impl crate::data_plane::next_hop::NextHopTable for EgressTable {
            fn lookup(&self, dest: Ipv6Address) -> NextHopDecision {
                if dest == self.me {
                    NextHopDecision::Local
                } else {
                    NextHopDecision::Egress
                }
            }
        }
        let table = Arc::new(EgressTable { me });
        let (tun, mut control) = MemoryTunDevice::new();
        let conns: PeerConnections = Arc::new(RwLock::new(HashMap::new()));
        let metrics = MeshMetrics::arc();

        let internet = ipv6(200);
        let packet = ipv6_packet(me, internet, 0x55);
        dispatch(&*table, internet, &packet, &tun, &conns, &metrics, false)
            .await
            .unwrap();

        let received = control.recv_inbound().await.unwrap();
        assert_eq!(received, packet);
        assert_eq!(metrics.gateway_egress_total(), 1);
        assert_eq!(metrics.forwarding_local_total(), 0);
    }

    /// ADR-0077 loop guard 2: a Forward of an expired packet (hop
    /// limit 1) is dropped with the dedicated counter, not relayed.
    #[tokio::test]
    async fn dispatch_forward_expired_hop_limit_drops() {
        let me = ipv6(1);
        let peer = ipv6(2);
        let dest = ipv6(3);
        let mut routes = HashMap::new();
        routes.insert(dest, peer);
        let table = Arc::new(StaticNextHopTable::new(me, routes));
        let (tun, _control) = MemoryTunDevice::new();
        let conns: PeerConnections = Arc::new(RwLock::new(HashMap::new()));
        let metrics = MeshMetrics::arc();

        let mut packet = ipv6_packet(me, dest, 0x11);
        packet[7] = 1; // hop limit 1 → expires on relay
        dispatch(&*table, dest, &packet, &tun, &conns, &metrics, true)
            .await
            .unwrap();

        assert_eq!(metrics.hop_limit_exceeded_total(), 1);
        assert_eq!(metrics.forwarding_drop_total(), 1);
    }

    /// Forward decision without a matching connection drops + bumps
    /// the drop counter (vs panicking or returning an error).
    #[tokio::test]
    async fn dispatch_forward_without_connection_drops() {
        let me = ipv6(1);
        let peer = ipv6(2);
        let dest = ipv6(3);
        let mut routes = HashMap::new();
        routes.insert(dest, peer);
        let table = Arc::new(StaticNextHopTable::new(me, routes));
        let (tun, _control) = MemoryTunDevice::new();
        // peer_connections is empty — no live connection to `peer`.
        let conns: PeerConnections = Arc::new(RwLock::new(HashMap::new()));
        let metrics = MeshMetrics::arc();

        let packet = ipv6_packet(me, dest, 0x11);
        dispatch(&*table, dest, &packet, &tun, &conns, &metrics, false)
            .await
            .unwrap();

        assert_eq!(metrics.forwarding_drop_total(), 1);
    }
}

//! Inter-peer data-plane assembly for `prudent-mesh`
//! (Phase 2C.7, ADR-0054).
//!
//! Combines the TUN device ([`crate::tun`]), the inter-peer QUIC
//! transport ([`crate::quic`]), and an IPv6-keyed next-hop oracle
//! ([`next_hop::NextHopTable`]) into the data-plane forwarder pair
//! the spec mandates in `MESH_ROUTING.md §4.4`:
//!
//! - **Outbound (host → mesh).** [`forwarder::outbound_loop`] reads
//!   IPv6 packets from the local TUN, extracts the destination
//!   address, runs the next-hop oracle, and either re-injects
//!   (Local — atypical), forwards via the matching
//!   [`crate::quic::PeerConnection`], or drops.
//! - **Inbound (mesh → host).**
//!   [`forwarder::inbound_loop_for_connection`] is the per-peer
//!   counterpart: poll the connection's QUIC datagrams, dispatch
//!   `Data` frames through the same next-hop oracle (so relay nodes
//!   forward through), and surface control frames
//!   (`RootAnnouncement` / `PeerAdvertisement`) to a caller-supplied
//!   callback.
//!
//! # Why a static next-hop oracle for 2C.7
//!
//! The routing-protocol layer ([`crate::routing`]) maintains a
//! thumbprint-keyed view of the spanning tree. The data plane works
//! in IPv6 land. Phase 2C ships the data plane with
//! [`next_hop::StaticNextHopTable`] — a caller-supplied
//! IPv6 → IPv6 map — so the 3-node ping6 test can exercise the
//! transport stack without depending on the routing-protocol
//! integration. Future work wires
//! [`crate::routing::forward::pick_next_hop`]'s thumbprint output
//! through [`crate::peer::PeerTable`]'s IPv6 ↔ thumbprint index
//! into a dynamic `NextHopTable` impl.
//!
//! # Discipline
//!
//! - **L11** — [`error::DataPlaneError`] discriminates TUN and QUIC
//!   transport errors. Drops are observed via the
//!   `forwarding_drop_total` counter, not as errors.
//! - **L18 / L26** — the forwarder has no internal non-determinism;
//!   `tun.read_packet` + `connection.recv_frame` are the only
//!   non-deterministic inputs and both are caller-controlled
//!   (kernel + remote peer respectively). Integration tests use
//!   [`crate::tun::MemoryTunDevice`] for full determinism.

pub mod error;
pub mod forwarder;
pub mod next_hop;

pub use error::DataPlaneError;
pub use forwarder::{inbound_loop_for_connection, outbound_loop, PeerConnections};
pub use next_hop::{NextHopDecision, NextHopTable, StaticNextHopTable};

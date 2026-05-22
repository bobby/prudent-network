//! Inter-peer QUIC transport for `prudent-mesh` (Phase 2C.4, ADR-0051).
//!
//! Wraps `quinn 0.11` over the hybrid TLS configs built by the
//! `prudent_mesh::tls` module (Phase 2C.2 + 2C.3) and carries
//! framed inter-peer datagrams per `MESH_ROUTING.md §4.1` (ADR-0048).
//!
//! # Surface
//!
//! - [`PeerEndpoint`] — bound `quinn::Endpoint` (one per node).
//!   Holds the hybrid cert + verifier + a shared
//!   `Arc<MeshMetrics>`. Both server-side (accept) and client-side
//!   (connect) calls go through this single endpoint.
//! - [`PeerConnection`] — per-peer handle for sending + receiving
//!   inter-peer framed datagrams. Each `send_*` / `recv_frame`
//!   brackets with the matching `MeshMetrics` increment.
//! - [`connect`] / [`accept`] — async free functions taking
//!   `&PeerEndpoint`; the connect path verifies the peer's hybrid
//!   cert via [`crate::tls::HybridCertVerifier`], the accept path
//!   completes the inbound handshake.
//! - [`QuicError`] — discriminated cause for every silent-drop path
//!   in this module (L11).
//!
//! # What ships in 2C.4
//!
//! - Endpoint bind + accept + connect.
//! - Datagram send + receive over the hybrid TLS session.
//! - Operator metrics: `quic_handshakes_{succeeded,failed}_total`,
//!   `inter_peer_frame_*_total`, `inter_peer_frame_unknown_tag_total`,
//!   `inter_peer_frame_decode_failed_total`.
//! - Round-trip integration test on `127.0.0.1` ephemeral ports.
//!
//! # What does NOT ship in 2C.4
//!
//! - `TreeRunner` integration — `prudent_mesh::routing::runner`
//!   continues to use the in-process [`prudent_sim`] transport for
//!   the routing-level tests. Wiring `TreeRunner` onto
//!   `PeerEndpoint` lands in 2C.7.
//! - TUN integration — 2C.5.
//! - Connection migration verification — 2C.6.
//! - End-to-end `ping6` — 2C.7.
//! - Bootstrap (mDNS / static / admission-served) — Phase 2E.

pub mod endpoint;
pub mod error;
pub mod transport;

pub use endpoint::PeerEndpoint;
pub use error::QuicError;
pub use transport::{accept, connect, PeerConnection, ReceivedFrame};

//! `quinn::Endpoint` builder wired through the prudent-mesh hybrid
//! TLS layer (Phase 2C.4, ADR-0051).
//!
//! A single `PeerEndpoint` is bound per node. It both serves
//! incoming connections (server role) and originates outgoing ones
//! (client role); QUIC's design supports this on a single UDP socket.
//! The endpoint holds an `Arc<MeshMetrics>` so handshake outcomes +
//! datagram counts surface in the existing Prometheus scrape.

use std::net::SocketAddr;
use std::sync::Arc;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::Endpoint;

use prudent_core::address::NetworkGid;

use crate::metrics::MeshMetrics;
use crate::tls::{
    client_config_with_verifier, server_config_with_cert, HybridCertBundle, HybridCertVerifier,
};
use crate::trust::TrustMode;

use super::error::QuicError;

/// Bound prudent-mesh QUIC endpoint.
///
/// One per node. Drives both the inbound accept-loop and outbound
/// connect calls. Cheap to clone — `quinn::Endpoint` is `Arc`-shaped
/// internally — so the runner can stash one in the event-loop task
/// and another in the connect-on-demand task without locks.
#[derive(Clone, Debug)]
pub struct PeerEndpoint {
    endpoint: Endpoint,
    metrics: Arc<MeshMetrics>,
    network_gid: NetworkGid,
    /// The trust mode in effect for this endpoint. Stored so that
    /// `PeerConnection::vc_negotiate` can retrieve the verifier +
    /// required scope without the runner re-passing them on every call.
    trust_mode: TrustMode,
}

impl PeerEndpoint {
    /// Build a new `PeerEndpoint` bound to `bind_addr`.
    ///
    /// - `bind_addr` — typically `0.0.0.0:<port>` or `[::]:<port>`.
    ///   Use port `0` for an OS-assigned ephemeral port (tests +
    ///   bootstrap discovery).
    /// - `cert_bundle` — the node's hybrid cert + TLS private key
    ///   (build via [`crate::tls::build_self_signed_hybrid_cert`]).
    /// - `network_gid` — the network's 40-bit Global ID; used by the
    ///   [`HybridCertVerifier`] when validating inbound certs.
    /// - `trust_mode` — currently `TofuOpen`; Phase 2F lands the
    ///   admission-VC-gated mode.
    /// - `metrics` — shared counters; the QUIC layer bumps
    ///   `quic_handshakes_{succeeded,failed}_total` +
    ///   `inter_peer_frame_*_total`.
    pub fn bind(
        bind_addr: SocketAddr,
        cert_bundle: HybridCertBundle,
        network_gid: NetworkGid,
        trust_mode: TrustMode,
        metrics: Arc<MeshMetrics>,
    ) -> Result<Self, QuicError> {
        let cert_chain = vec![cert_bundle.cert.clone()];
        let tls_private_key = cert_bundle.tls_private_key.clone_key();

        // Server-side rustls config → QuicServerConfig → quinn ServerConfig.
        let rustls_server = server_config_with_cert(cert_chain, tls_private_key)?;
        let quic_server = QuicServerConfig::try_from(rustls_server)
            .map_err(|_| QuicError::NoInitialCipherSuite)?;
        let server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_server));

        let mut endpoint = Endpoint::server(server_cfg, bind_addr)?;

        // Client-side rustls config → QuicClientConfig → quinn ClientConfig.
        // The client uses the same hybrid cert verifier the server presents
        // through; this is symmetric (both ends present hybrid certs and
        // both ends run the same verifier).
        let verifier = Arc::new(HybridCertVerifier::new(network_gid, trust_mode.clone()));
        let rustls_client = client_config_with_verifier(verifier)?;
        let quic_client = QuicClientConfig::try_from(Arc::new(rustls_client))
            .map_err(|_| QuicError::NoInitialCipherSuite)?;
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_client)));

        Ok(Self {
            endpoint,
            metrics,
            network_gid,
            trust_mode,
        })
    }

    /// The locally-bound socket address. After `bind_addr` with port
    /// `0`, this is the OS-assigned ephemeral port.
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    /// Borrow the underlying `quinn::Endpoint`. Exposed for tests +
    /// the runner's accept-loop task. Not part of the long-term
    /// public API; future revisions wrap accept-loop bookkeeping
    /// behind a dedicated method.
    pub fn quinn(&self) -> &Endpoint {
        &self.endpoint
    }

    /// Borrow the metrics registry (cloned `Arc` if the caller needs
    /// ownership).
    pub fn metrics(&self) -> &Arc<MeshMetrics> {
        &self.metrics
    }

    /// The network GID this endpoint serves.
    pub fn network_gid(&self) -> NetworkGid {
        self.network_gid
    }

    /// The trust mode in effect for this endpoint.
    pub fn trust_mode(&self) -> &TrustMode {
        &self.trust_mode
    }

    /// Gracefully close the endpoint. After `close`, in-flight
    /// connections drain; new accept / connect calls return errors.
    /// Intended for shutdown paths; the steady-state runner does not
    /// call this.
    pub fn close(&self, code: u32, reason: &[u8]) {
        self.endpoint.close(quinn::VarInt::from_u32(code), reason);
    }

    /// Switch the endpoint's underlying UDP socket to `new_bind_addr`
    /// — the QUIC-layer mechanism behind `MESH_ROUTING.md §4.2`
    /// ("QUIC's path validation moves inter-peer connections across
    /// interfaces under load or failure. No custom multihoming
    /// layer.") (Phase 2C.6, ADR-0053).
    ///
    /// Active connections survive the rebind: quinn issues
    /// `PATH_CHALLENGE` on the new socket and resumes traffic once
    /// the peer responds with `PATH_RESPONSE`. Incoming connections
    /// to the old address are lost — operators that need both an
    /// old and a new address simultaneously should run two endpoints
    /// instead.
    ///
    /// On success the counter `quic_endpoint_rebinds_total` is bumped.
    /// On failure the old socket is retained (quinn's documented
    /// behaviour).
    pub fn rebind(&self, new_bind_addr: SocketAddr) -> Result<(), QuicError> {
        let new_socket = std::net::UdpSocket::bind(new_bind_addr)?;
        self.endpoint.rebind(new_socket)?;
        self.metrics.inc_quic_endpoint_rebind();
        Ok(())
    }
}

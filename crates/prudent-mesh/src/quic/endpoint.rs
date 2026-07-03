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

use arc_swap::ArcSwap;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::Endpoint;

use prudent_core::address::NetworkGid;

use crate::metrics::MeshMetrics;
use crate::tls::{
    client_config_with_verifier, server_config_with_cert, HybridCertBundle, HybridCertVerifier,
};
use crate::trust::TrustMode;

use super::error::QuicError;

/// Shared, atomically-swappable handle to a [`TrustMode`] cell.
///
/// Phase 3E (ADR-0063): the runner's Disaster Mode state machine
/// owns one of these via [`crate::routing::runner::TreeRunner::attach_endpoint_trust_mode`].
/// On `enter_disaster_mode_with_config` the runner publishes
/// `TrustMode::Disaster {..}` to the cell; the next
/// [`super::transport::PeerConnection::vc_negotiate`] call loads it
/// lock-free and dispatches to the disaster-mode verifier.
///
/// The cell is also shared with the [`HybridCertVerifier`] handle
/// built at `bind` time so TLS-layer trust checks pick up the
/// same swap (though today both `AdmissionGated` and `Disaster`
/// produce the same TLS-time accept — the per-VC check is post-handshake).
pub type TrustModeHandle = Arc<ArcSwap<TrustMode>>;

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
    /// Atomically-swappable trust mode for this endpoint. The
    /// [`super::transport::PeerConnection::vc_negotiate`] path loads
    /// the current mode per call; the runner can publish a new
    /// mode via [`Self::set_trust_mode`] to flip the entire
    /// endpoint (and all in-flight `PeerConnection` clones) to
    /// Disaster Mode atomically.
    trust_mode: TrustModeHandle,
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
        // Phase 3E (ADR-0063): the trust-mode cell is owned by the
        // endpoint and shared with the HybridCertVerifier so a runner-
        // initiated swap reaches both the TLS verifier path and the
        // post-handshake `vc_negotiate` path through a single store.
        let trust_mode: TrustModeHandle = Arc::new(ArcSwap::from_pointee(trust_mode));

        // One verifier serves both directions (3-D.3a.2.5 mTLS).
        // ClientCertVerifier (server-side: verify inbound peer's cert)
        // and ServerCertVerifier (client-side: verify outbound peer's
        // cert) are both implemented on HybridCertVerifier and run
        // the same `verify_server_cert_inner` against the four-pubkey
        // L15 binding + delegation signature.
        let verifier = Arc::new(HybridCertVerifier::new(
            network_gid,
            Arc::clone(&trust_mode),
        ));

        // Server-side rustls config: present this node's cert AND
        // require + verify the peer's cert (mTLS).
        let rustls_server = server_config_with_cert(
            Arc::clone(&verifier) as Arc<dyn rustls::server::danger::ClientCertVerifier>,
            vec![cert_bundle.cert.clone()],
            cert_bundle.tls_private_key.clone_key(),
        )?;
        let quic_server = QuicServerConfig::try_from(rustls_server)
            .map_err(|_| QuicError::NoInitialCipherSuite)?;
        let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_server));

        // ADR-0083: explicit link liveness. Before the control-frame
        // cadence fix (issue #21) the ~200 ms election-tick chatter was
        // the only thing keeping quiet links inside quinn's default
        // 30 s idle timeout; at the spec advert cadence (30 s + jitter)
        // quiet links would flap. PING keepalives are padding-sized —
        // negligible against the hybrid-signed traffic the cadence fix
        // removes — and 5 s also holds typical NAT UDP bindings open.
        // The idle timeout pins quinn's default explicitly rather than
        // inheriting it silently (the *effective* timeout is the min of
        // both sides' values, so both directions set the same config).
        let mut transport = quinn::TransportConfig::default();
        transport.keep_alive_interval(Some(std::time::Duration::from_secs(5)));
        transport.max_idle_timeout(Some(
            quinn::IdleTimeout::try_from(std::time::Duration::from_secs(30))
                .expect("30s fits in VarInt"),
        ));
        let transport = Arc::new(transport);
        server_cfg.transport_config(Arc::clone(&transport));

        let mut endpoint = Endpoint::server(server_cfg, bind_addr)?;

        // Client-side rustls config: verify the server's cert AND
        // present this node's own cert (mTLS).
        let rustls_client = client_config_with_verifier(
            verifier as Arc<dyn rustls::client::danger::ServerCertVerifier>,
            vec![cert_bundle.cert.clone()],
            cert_bundle.tls_private_key.clone_key(),
        )?;
        let quic_client = QuicClientConfig::try_from(Arc::new(rustls_client))
            .map_err(|_| QuicError::NoInitialCipherSuite)?;
        let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_client));
        // Same keepalive + idle-timeout config on the initiator side
        // (ADR-0083; see the server-side comment above).
        client_cfg.transport_config(transport);
        endpoint.set_default_client_config(client_cfg);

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

    /// Snapshot of the trust mode currently in effect for this endpoint.
    ///
    /// Loads the [`ArcSwap`] cell lock-free; the returned `Arc<TrustMode>`
    /// is stable for the lifetime of the returned handle even if a
    /// concurrent [`Self::set_trust_mode`] swap completes.
    pub fn trust_mode(&self) -> Arc<TrustMode> {
        self.trust_mode.load_full()
    }

    /// Atomically publish a new trust mode for this endpoint.
    ///
    /// All subsequent [`super::transport::PeerConnection::vc_negotiate`]
    /// calls — including those on `PeerConnection` clones created
    /// before this swap — observe `new_mode`. In-flight TLS handshakes
    /// that have already loaded the prior mode complete against it;
    /// the swap takes effect on the *next* load.
    ///
    /// Phase 3E (ADR-0063): the [`crate::routing::runner::TreeRunner`]
    /// calls this when entering / exiting Disaster Mode.
    pub fn set_trust_mode(&self, new_mode: TrustMode) {
        self.trust_mode.store(Arc::new(new_mode));
    }

    /// Borrow the trust-mode handle so the runner can publish swaps
    /// directly without retaining a `PeerEndpoint` clone.
    ///
    /// Phase 3E (ADR-0063): handed to
    /// [`crate::routing::runner::TreeRunner::attach_endpoint_trust_mode`]
    /// at runner construction. The runner stores it inside its locked
    /// `RunnerState` and publishes `TrustMode::Disaster {..}` on
    /// `enter_disaster_mode_with_config`.
    pub fn trust_mode_handle(&self) -> TrustModeHandle {
        Arc::clone(&self.trust_mode)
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

//! Inter-peer QUIC transport — connect, accept, send + receive
//! framed datagrams (Phase 2C.4, ADR-0051).
//!
//! `PeerConnection` is the per-peer handle that the routing runtime
//! uses to push outbound RootAnnouncements / PeerAdvertisements / IPv6
//! data datagrams to a specific peer and pull the matching inbound
//! frames. It wraps a single `quinn::Connection` and brackets every
//! send + receive call with the matching `MeshMetrics` increment.
//!
//! # Framing
//!
//! Every datagram sent via `PeerConnection::send_*` is built by the
//! corresponding `prudent_core::routing::framing::encode_*` helper
//! (ADR-0048). The leading-byte tag (0x01 / 0x02 / 0x03) is the only
//! discriminator; the QUIC datagram body is opaque to quinn and
//! transparent to receivers via [`PeerConnection::recv_frame`].
//!
//! # Connection lifecycle
//!
//! `quinn::Connection` is `Arc`-shaped internally + cheap to clone,
//! so the runner can store a `PeerConnection` keyed by peer thumbprint
//! and share it freely across the accept-loop + tick tasks. The QUIC
//! transport itself handles keepalive, RTT estimation, congestion
//! control, and idle-timeout — there is no per-prudent-mesh
//! keepalive layered on top.

use std::net::SocketAddr;
#[cfg(feature = "admission-trust")]
use std::sync::LazyLock;

use bytes::Bytes;
use quinn::{Connecting, Connection, Incoming};

use prudent_core::routing::framing::{
    decode_frame, encode_data_frame, encode_peer_advertisement_frame,
    encode_root_announcement_frame, InterPeerDatagram,
};

use crate::metrics::FrameKind;
#[cfg(feature = "admission-trust")]
use crate::trust::{negotiate_vc, TrustError, TrustMode, VcPresentation};
#[cfg(feature = "admission-trust")]
use prudent_admission::verifier::VerifiedClaim;

/// Required scope used when [`TrustMode::Disaster`] runs `negotiate_vc`.
///
/// ADR-0065 ratifies `mesh.peer` as *the* required scope under disaster
/// mode — same scope as `AdmissionGated`, by deliberate design. The
/// cached-snapshot staleness window (`CachedSnapshot::MAX_AGE_MS = 30
/// days`) is the security bound; the admission scope is not. Narrowing
/// the scope would not tighten the staleness bound, only disenfranchise
/// members during a partition — the opposite of disaster mode's purpose.
///
/// Lazily constructed once per process instead of per call.
#[cfg(feature = "admission-trust")]
static DISASTER_REQUIRED_SCOPE: LazyLock<prudent_core::capability::Scope> = LazyLock::new(|| {
    prudent_core::capability::Scope::admission("mesh.peer")
        .expect("mesh.peer is a valid admission scope")
});

use super::endpoint::PeerEndpoint;
use super::error::QuicError;

/// Established inter-peer QUIC connection.
///
/// Cheap to clone — wraps a `quinn::Connection` which is `Arc`-shaped
/// internally.
#[derive(Clone, Debug)]
pub struct PeerConnection {
    connection: Connection,
    endpoint: PeerEndpoint,
}

impl PeerConnection {
    fn from_quinn(connection: Connection, endpoint: PeerEndpoint) -> Self {
        Self {
            connection,
            endpoint,
        }
    }

    /// Remote socket address (post-handshake, validated path).
    pub fn remote_address(&self) -> SocketAddr {
        self.connection.remote_address()
    }

    /// Borrow the underlying `quinn::Connection`. Exposed for tests +
    /// the runner's accept-loop task; not part of the long-term API.
    pub fn quinn(&self) -> &Connection {
        &self.connection
    }

    /// Borrow the parent [`PeerEndpoint`]. Lets callers (notably the
    /// daemon's `handle_accepted_connection` admission gate) consult
    /// the endpoint's current `TrustMode` before deciding whether to
    /// run `vc_negotiate`. Cheap — `PeerEndpoint` is `Clone` over an
    /// `Arc`-shaped interior.
    pub fn endpoint(&self) -> &PeerEndpoint {
        &self.endpoint
    }

    /// Extract the peer's L15 [`PubkeyThumbprint`](prudent_core::identity::PubkeyThumbprint) from the verified
    /// hybrid cert that drove this connection's handshake.
    ///
    /// The TLS verifier already L15-validated the cert at handshake
    /// time (see [`crate::tls::HybridCertVerifier`]); this method
    /// re-decodes the four long-term-pubkey X.509 extensions and
    /// computes their canonical SHA-256 thumbprint. Used by the
    /// production accept loop + bootstrap connect loop to key the
    /// peer in [`crate::daemon::runtime::QuicPeerLinks`] and emit
    /// `TransportEvent::PeerUp(thumb)` into the runner mailbox.
    ///
    /// # Errors
    ///
    /// - [`QuicError::PeerIdentityMissing`] if `quinn::Connection::
    ///   peer_identity()` returns `None` or the wrong type — should
    ///   be unreachable on a successfully-completed handshake but
    ///   surfaced as a discriminated error rather than panicked per
    ///   L11.
    /// - [`QuicError::PeerCertParse`] if the cert DER fails to
    ///   re-parse or is missing an expected extension — also
    ///   unreachable in practice (the verifier checked these at
    ///   handshake time) but surfaced for the same reason.
    pub fn peer_thumbprint(&self) -> Result<prudent_core::identity::PubkeyThumbprint, QuicError> {
        self.with_peer_cert(crate::tls::verifier::extract_long_term_thumbprint_from_cert)
    }

    /// Extract the peer's L15 thumbprint AND L15-derived
    /// [`prudent_core::address::Ipv6Address`] under `network_gid` in
    /// a single cert parse.
    ///
    /// Used by `daemon::runtime::handle_accepted_connection` to
    /// register the connection in both the control-plane
    /// (thumbprint-keyed) and data-plane (IPv6-keyed) registry
    /// indexes from one extraction.
    pub fn peer_thumbprint_and_address(
        &self,
        network_gid: prudent_core::address::NetworkGid,
    ) -> Result<
        (
            prudent_core::identity::PubkeyThumbprint,
            prudent_core::address::Ipv6Address,
        ),
        QuicError,
    > {
        self.with_peer_cert(|cert| {
            crate::tls::verifier::extract_long_term_address_and_thumbprint_from_cert(
                cert,
                network_gid,
            )
        })
    }

    /// Shared helper: pull the peer's verified end-entity cert from
    /// `quinn::Connection::peer_identity()`, hand it to `f`, and
    /// re-shape the `VerifyRejection` into a `QuicError`. Centralizes
    /// the downcast + `PeerIdentityMissing` cases used by both
    /// `peer_thumbprint` and `peer_thumbprint_and_address`.
    fn with_peer_cert<T>(
        &self,
        f: impl FnOnce(&rustls::pki_types::CertificateDer<'_>) -> Result<T, crate::tls::VerifyRejection>,
    ) -> Result<T, QuicError> {
        use rustls::pki_types::CertificateDer;

        let identity = self
            .connection
            .peer_identity()
            .ok_or(QuicError::PeerIdentityMissing)?;
        let chain: Box<Vec<CertificateDer<'static>>> = identity
            .downcast::<Vec<CertificateDer<'static>>>()
            .map_err(|_| QuicError::PeerIdentityMissing)?;
        let end_entity = chain.first().ok_or(QuicError::PeerIdentityMissing)?;
        f(end_entity).map_err(QuicError::PeerCertParse)
    }

    /// Send a hybrid-signed `RootAnnouncement` envelope to this peer.
    ///
    /// `envelope_bytes` is the canonical-encoded
    /// `HybridEnvelope44(RootAnnouncement)` from the routing layer —
    /// already-signed bytes, ready to wire-frame. The QUIC datagram
    /// channel is lossy (no retransmit); peers re-derive state from
    /// subsequent announcements (`MESH_ROUTING §4.1`).
    pub fn send_root_announcement(&self, envelope_bytes: &[u8]) -> Result<(), QuicError> {
        let framed = encode_root_announcement_frame(envelope_bytes)?;
        self.connection
            .send_datagram(Bytes::from(framed))
            .inspect_err(|_| self.endpoint.metrics().inc_quic_datagram_send_failed())?;
        self.endpoint
            .metrics()
            .inc_inter_peer_frame_sent(FrameKind::RootAnnouncement);
        Ok(())
    }

    /// Send a hybrid-signed `PeerAdvertisement` envelope.
    pub fn send_peer_advertisement(&self, envelope_bytes: &[u8]) -> Result<(), QuicError> {
        let framed = encode_peer_advertisement_frame(envelope_bytes)?;
        self.connection
            .send_datagram(Bytes::from(framed))
            .inspect_err(|_| self.endpoint.metrics().inc_quic_datagram_send_failed())?;
        self.endpoint
            .metrics()
            .inc_inter_peer_frame_sent(FrameKind::PeerAdvertisement);
        Ok(())
    }

    /// Send an encapsulated IPv6 datagram. `ipv6_payload` must begin
    /// with a valid IPv6 header (40-byte floor enforced by
    /// [`encode_data_frame`]).
    pub fn send_data(&self, ipv6_payload: &[u8]) -> Result<(), QuicError> {
        let framed = encode_data_frame(ipv6_payload)?;
        self.connection
            .send_datagram(Bytes::from(framed))
            .inspect_err(|_| self.endpoint.metrics().inc_quic_datagram_send_failed())?;
        self.endpoint
            .metrics()
            .inc_inter_peer_frame_sent(FrameKind::Data);
        Ok(())
    }

    /// Send a raw PinSketch sketch frame (Phase 3F, ADR-0066).
    ///
    /// `body` is the binary sketch produced by
    /// `prudent_mesh::aem::PinSketchReconciler::initiate` or
    /// `step_inbound`. The framing layer treats it as opaque.
    pub fn send_aem_pinsketch(&self, body: &[u8]) -> Result<(), QuicError> {
        let framed = prudent_core::routing::framing::encode_aem_pinsketch_frame(body)?;
        self.connection
            .send_datagram(Bytes::from(framed))
            .inspect_err(|_| self.endpoint.metrics().inc_quic_datagram_send_failed())?;
        self.endpoint
            .metrics()
            .inc_inter_peer_frame_sent(FrameKind::AemPinSketch);
        Ok(())
    }

    /// Send a raw Negentropy v1 message frame (Phase 3F, ADR-0066).
    ///
    /// `body` is the binary message produced by
    /// `prudent_mesh::aem::NegentropyReconciler::initiate` or
    /// `step_inbound`. The framing layer treats it as opaque.
    pub fn send_aem_negentropy(&self, body: &[u8]) -> Result<(), QuicError> {
        let framed = prudent_core::routing::framing::encode_aem_negentropy_frame(body)?;
        self.connection
            .send_datagram(Bytes::from(framed))
            .inspect_err(|_| self.endpoint.metrics().inc_quic_datagram_send_failed())?;
        self.endpoint
            .metrics()
            .inc_inter_peer_frame_sent(FrameKind::AemNegentropy);
        Ok(())
    }

    /// Send a `RevocationMutation` frame (Phase 3B, ADR-0060).
    ///
    /// `body` is the dCBOR-encoded mutation body — the runner forwards
    /// the raw bytes verbatim so per-peer fan-out doesn't re-encode.
    /// The framing layer treats `body` as opaque; receivers re-decode
    /// before verifying the mutation against the admission verifier.
    ///
    /// Added in 3-D.3a.1: the receive path
    /// ([`ReceivedFrame::RevocationMutation`]) shipped in Phase 3B but
    /// the matching send method was never added, leaving the runner's
    /// `delivery.send_frame(p, RoutingFrame::RevMut(_))` call site
    /// without a production transport. This method closes that gap.
    pub fn send_revocation_mutation(&self, body: &[u8]) -> Result<(), QuicError> {
        let framed = prudent_core::routing::framing::encode_revocation_mutation_frame(body)?;
        self.connection
            .send_datagram(Bytes::from(framed))
            .inspect_err(|_| self.endpoint.metrics().inc_quic_datagram_send_failed())?;
        self.endpoint
            .metrics()
            .inc_inter_peer_frame_sent(FrameKind::RevocationMutation);
        Ok(())
    }

    /// Run the post-handshake VC negotiation protocol (Phase 3A, ADR-0059).
    ///
    /// Called immediately after a TLS handshake completes when the endpoint's
    /// `TrustMode` requires admission verification. Returns the peer's
    /// [`VerifiedClaim`] on success; the runner uses the claim's
    /// `PubkeyThumbprint` to key the peer in `PeerTable`.
    ///
    /// In `TofuOpen` mode this is a no-op and the method is not compiled in.
    /// In `AdmissionGated` / `Disaster` mode the symmetric stream-0 protocol
    /// runs and both sides must accept each other's VC before the connection
    /// is admitted.
    #[cfg(feature = "admission-trust")]
    pub async fn vc_negotiate(
        &self,
        is_initiator: bool,
        local_vc: &VcPresentation,
        now_ms: u64,
    ) -> Result<VerifiedClaim, TrustError> {
        // Snapshot the trust mode once per call. A concurrent runner
        // swap (Phase 3E, ADR-0063) takes effect on the *next* call;
        // an in-flight negotiation completes against the mode it
        // loaded here, which keeps the symmetric two-message protocol
        // self-consistent on both sides.
        let mode = self.endpoint.trust_mode();
        match &*mode {
            // Returning an error (rather than panicking) lets a runner
            // dispatch bug surface as a counted rejected-connection rather
            // than crashing the QUIC engine thread. Callers should still
            // check `trust_mode().requires_vc_exchange()` first.
            TrustMode::TofuOpen => {
                debug_assert!(
                    false,
                    "vc_negotiate called in TofuOpen mode — caller must check \
                     trust_mode().requires_vc_exchange() first",
                );
                Err(TrustError::NotApplicable)
            }
            TrustMode::AdmissionGated {
                verifier,
                required_scope,
            } => {
                negotiate_vc(
                    &self.connection,
                    is_initiator,
                    local_vc,
                    verifier,
                    required_scope,
                    now_ms,
                )
                .await
            }
            TrustMode::Disaster {
                verifier,
                cached_snapshot,
            } => {
                if !cached_snapshot.is_valid_at(now_ms) {
                    return Err(TrustError::PeerVcInvalid);
                }
                // ADR-0065: `mesh.peer` is the required scope under disaster
                // mode (not a fallback). See DISASTER_REQUIRED_SCOPE doc above.
                negotiate_vc(
                    &self.connection,
                    is_initiator,
                    local_vc,
                    verifier,
                    &DISASTER_REQUIRED_SCOPE,
                    now_ms,
                )
                .await
            }
        }
    }

    /// Receive one inter-peer datagram from this peer.
    ///
    /// Returns `Ok(Some(...))` on a successfully-decoded frame,
    /// `Ok(None)` if the peer closed cleanly, and `Err(...)` on a
    /// transport error or a framing-decode failure. The metrics
    /// side bumps the corresponding `inter_peer_frame_*_received`
    /// counter on success, or `inter_peer_frame_unknown_tag_total` /
    /// `inter_peer_frame_decode_failed_total` on failure.
    pub async fn recv_frame(&self) -> Result<Option<ReceivedFrame>, QuicError> {
        match self.connection.read_datagram().await {
            Ok(bytes) => match decode_frame(&bytes) {
                Ok(InterPeerDatagram::RootAnnouncement(body)) => {
                    self.endpoint
                        .metrics()
                        .inc_inter_peer_frame_received(FrameKind::RootAnnouncement);
                    let body_bytes = bytes.slice_ref(body);
                    Ok(Some(ReceivedFrame::RootAnnouncement(body_bytes)))
                }
                Ok(InterPeerDatagram::PeerAdvertisement(body)) => {
                    self.endpoint
                        .metrics()
                        .inc_inter_peer_frame_received(FrameKind::PeerAdvertisement);
                    let body_bytes = bytes.slice_ref(body);
                    Ok(Some(ReceivedFrame::PeerAdvertisement(body_bytes)))
                }
                Ok(InterPeerDatagram::Data(body)) => {
                    self.endpoint
                        .metrics()
                        .inc_inter_peer_frame_received(FrameKind::Data);
                    let body_bytes = bytes.slice_ref(body);
                    Ok(Some(ReceivedFrame::Data(body_bytes)))
                }
                Ok(InterPeerDatagram::RevocationMutation(body)) => {
                    self.endpoint
                        .metrics()
                        .inc_inter_peer_frame_received(FrameKind::RevocationMutation);
                    let body_bytes = bytes.slice_ref(body);
                    Ok(Some(ReceivedFrame::RevocationMutation(body_bytes)))
                }
                Ok(InterPeerDatagram::AemPinSketch(body)) => {
                    self.endpoint
                        .metrics()
                        .inc_inter_peer_frame_received(FrameKind::AemPinSketch);
                    let body_bytes = bytes.slice_ref(body);
                    Ok(Some(ReceivedFrame::AemPinSketch(body_bytes)))
                }
                Ok(InterPeerDatagram::AemNegentropy(body)) => {
                    self.endpoint
                        .metrics()
                        .inc_inter_peer_frame_received(FrameKind::AemNegentropy);
                    let body_bytes = bytes.slice_ref(body);
                    Ok(Some(ReceivedFrame::AemNegentropy(body_bytes)))
                }
                Err(prudent_core::routing::framing::FramingError::UnknownTag { tag }) => {
                    self.endpoint.metrics().inc_inter_peer_frame_unknown_tag();
                    Err(QuicError::Framing(
                        prudent_core::routing::framing::FramingError::UnknownTag { tag },
                    ))
                }
                Err(other) => {
                    self.endpoint.metrics().inc_inter_peer_frame_decode_failed();
                    Err(QuicError::Framing(other))
                }
            },
            Err(quinn::ConnectionError::ApplicationClosed(_)) => Ok(None),
            Err(quinn::ConnectionError::LocallyClosed) => Ok(None),
            Err(e) => Err(QuicError::Connection(e)),
        }
    }
}

/// Owned variant of [`InterPeerDatagram`] — same wire-tag discriminator,
/// but the body is a `Bytes` slice into the inbound QUIC datagram so
/// callers can hold it across await points and clone cheaply for
/// fan-out to multiple handlers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReceivedFrame {
    RootAnnouncement(Bytes),
    PeerAdvertisement(Bytes),
    Data(Bytes),
    /// Phase 3B (ADR-0060): dCBOR-encoded `RevocationMutation` body.
    /// The QUIC receive path passes this to the runner's mailbox after
    /// optionally calling the admission `Verifier` (not yet wired in
    /// Phase 3B; wired in Phase 3B production integration).
    RevocationMutation(Bytes),
    /// Phase 3F (ADR-0066): raw PinSketch sketch bytes. The QUIC receive
    /// path passes this to the AEM dispatch (wired in sub-batch 3F.2).
    AemPinSketch(Bytes),
    /// Phase 3F (ADR-0066): raw Negentropy v1 message bytes. Same
    /// dispatch as `AemPinSketch`.
    AemNegentropy(Bytes),
}

impl ReceivedFrame {
    /// The frame's [`FrameKind`] discriminator.
    pub fn kind(&self) -> FrameKind {
        match self {
            Self::RootAnnouncement(_) => FrameKind::RootAnnouncement,
            Self::PeerAdvertisement(_) => FrameKind::PeerAdvertisement,
            Self::Data(_) => FrameKind::Data,
            Self::RevocationMutation(_) => FrameKind::RevocationMutation,
            Self::AemPinSketch(_) => FrameKind::AemPinSketch,
            Self::AemNegentropy(_) => FrameKind::AemNegentropy,
        }
    }

    /// Borrow the inner body bytes (already-stripped of the leading tag).
    pub fn body(&self) -> &[u8] {
        match self {
            Self::RootAnnouncement(b)
            | Self::PeerAdvertisement(b)
            | Self::Data(b)
            | Self::RevocationMutation(b)
            | Self::AemPinSketch(b)
            | Self::AemNegentropy(b) => b,
        }
    }

    /// Consume into the owned body bytes.
    pub fn into_body(self) -> Bytes {
        match self {
            Self::RootAnnouncement(b)
            | Self::PeerAdvertisement(b)
            | Self::Data(b)
            | Self::RevocationMutation(b)
            | Self::AemPinSketch(b)
            | Self::AemNegentropy(b) => b,
        }
    }
}

/// Originate an outbound QUIC connection from `endpoint` to
/// `peer_addr`.
///
/// `server_name` is the SNI value the client sends; the prudent-mesh
/// hybrid cert verifier doesn't gate on SNI (the L15 binding is
/// authoritative), but `quinn` needs a non-empty value. Callers
/// typically pass the peer's IPv6 address as a string.
///
/// Returns the [`PeerConnection`] once the TLS 1.3 1-RTT handshake
/// completes. On failure, bumps `quic_handshakes_failed_total` and
/// surfaces the discriminated cause.
pub async fn connect(
    endpoint: &PeerEndpoint,
    peer_addr: SocketAddr,
    server_name: &str,
) -> Result<PeerConnection, QuicError> {
    let connecting: Connecting = endpoint.quinn().connect(peer_addr, server_name)?;
    match connecting.await {
        Ok(connection) => {
            let rtt_ms = connection.stats().path.rtt.as_micros() as u64 / 1000;
            endpoint.metrics().record_link_rtt_ms(rtt_ms);
            endpoint.metrics().inc_quic_handshake_succeeded();
            Ok(PeerConnection::from_quinn(connection, endpoint.clone()))
        }
        Err(e) => {
            endpoint.metrics().inc_quic_handshake_failed();
            Err(QuicError::Connection(e))
        }
    }
}

/// Pull a single inbound connection off the endpoint's accept queue
/// and complete its handshake.
///
/// `accept` is intentionally single-shot — the runner's accept-loop
/// task calls this in a loop, dispatching each completed handshake
/// to peer-table bookkeeping + the inbound-frame pump.
///
/// `Ok(None)` indicates the endpoint has been closed and the accept
/// queue is drained.
pub async fn accept(endpoint: &PeerEndpoint) -> Result<Option<PeerConnection>, QuicError> {
    let incoming: Incoming = match endpoint.quinn().accept().await {
        Some(i) => i,
        None => return Ok(None),
    };
    let connecting = match incoming.accept() {
        Ok(c) => c,
        Err(e) => {
            endpoint.metrics().inc_quic_handshake_failed();
            return Err(QuicError::Connection(e));
        }
    };
    match connecting.await {
        Ok(connection) => {
            let rtt_ms = connection.stats().path.rtt.as_micros() as u64 / 1000;
            endpoint.metrics().record_link_rtt_ms(rtt_ms);
            endpoint.metrics().inc_quic_handshake_succeeded();
            Ok(Some(PeerConnection::from_quinn(
                connection,
                endpoint.clone(),
            )))
        }
        Err(e) => {
            endpoint.metrics().inc_quic_handshake_failed();
            Err(QuicError::Connection(e))
        }
    }
}

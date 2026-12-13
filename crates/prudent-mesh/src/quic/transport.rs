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
//! Every frame sent via `PeerConnection::send_*` is built by the
//! corresponding `prudent_core::routing::framing::encode_*` helper
//! (ADR-0048). The leading-byte tag (0x01 / 0x02 / 0x03 / …) is the
//! only discriminator; the body is opaque to quinn. The wire bytes are
//! identical regardless of QUIC carrier.
//!
//! # Carrier: datagrams vs. uni streams
//!
//! Two QUIC carriers, chosen by frame size, with **identical** framing:
//!
//! - **Data** frames (encapsulated IPv6, ≤ overlay MTU) ride QUIC
//!   **datagrams** — lossy, UDP-like semantics are correct for forwarded
//!   IP packets, and they fit the path MTU. Received via
//!   [`PeerConnection::recv_frame`].
//! - **Control** frames (`RootAnnouncement`, `PeerAdvertisement`,
//!   `RevocationMutation`, AEM `PinSketch` / `Negentropy`) carry hybrid
//!   PQ signatures (~2.4–3.3 KB) that **exceed the QUIC DATAGRAM size on
//!   real (≤1500-MTU) links** (RFC 9221 — datagrams cannot fragment), so
//!   they ride reliable **unidirectional streams**, one frame per stream.
//!   Received via [`PeerConnection::accept_control_stream`] +
//!   [`PeerConnection::read_control_frame`].
//!
//! This split is why the prior datagram-only transport converged over
//! loopback (64 KB MTU) but not over real hardware (the hardware bench
//! surfaced `SendDatagram(TooLarge)` on every control frame).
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

use crate::metrics::{FrameKind, MeshMetrics};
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

/// Hard cap on a single inbound control-frame uni stream (L7).
///
/// Hybrid (Ed25519 + ML-DSA) `RootAnnouncement` / `PeerAdvertisement`
/// envelopes run ~2.4–3.3 KB; the AEM (`PinSketch` / `Negentropy`) and
/// `RevocationMutation` bodies are bounded by their own protocol caps.
/// This is a generous ceiling that still bounds the per-stream
/// allocation a hostile peer can force in `read_to_end`.
///
/// A framed control frame is one leading tag byte plus a body of at most
/// [`prudent_core::routing::framing::MAX_FRAME_BODY_LEN`], so the read cap
/// MUST be `MAX_FRAME_BODY_LEN + 1`. Setting it to `MAX_FRAME_BODY_LEN`
/// alone is an off-by-one: a maximum-size frame (e.g. a 64 KiB-body
/// `GroupFrame`) is sendable by `encode_*_frame` but `read_to_end` rejects
/// it with `TooLong`, and that error tears down the whole peer inbound loop.
const MAX_CONTROL_FRAME_BYTES: usize = prudent_core::routing::framing::MAX_FRAME_BODY_LEN + 1;

/// Private-use ordinary TLS exporter label (ADR-0111/RFC 5705 §4).
#[cfg(all(unix, feature = "daemon", not(madsim)))]
const CONNECTION_SELECTION_LABEL: &[u8] = b"EXPERIMENTAL-Prudent-Connection-Selection-v1";

/// Opaque, non-authorizing public digest used only to arbitrate duplicate links.
#[cfg(all(unix, feature = "daemon", not(madsim)))]
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) struct ConnectionSelectionId([u8; 32]);
#[cfg(all(unix, feature = "daemon", not(madsim)))]
impl std::fmt::Debug for ConnectionSelectionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<connection-selection>")
    }
}

/// Established inter-peer QUIC connection.
///
/// Cheap to clone — wraps a `quinn::Connection` which is `Arc`-shaped
/// internally.
#[derive(Clone, Debug)]
pub struct PeerConnection {
    connection: Connection,
    endpoint: PeerEndpoint,
    #[cfg(all(unix, feature = "daemon", not(madsim)))]
    selection: ConnectionSelectionId,
    retired: std::sync::Arc<std::sync::atomic::AtomicBool>,
    #[cfg(feature = "admission-trust")]
    admission_validity: Option<std::sync::Arc<prudent_admission::verifier::AdmissionValidity>>,
}

impl PeerConnection {
    fn from_quinn(connection: Connection, endpoint: PeerEndpoint) -> Result<Self, QuicError> {
        #[cfg(all(unix, feature = "daemon", not(madsim)))]
        let selection = {
            use sha2::{Digest as _, Sha256};
            let mut material = zeroize::Zeroizing::new([0u8; 32]);
            connection
                .export_keying_material(&mut *material, CONNECTION_SELECTION_LABEL, b"")
                .map_err(|_| QuicError::ConnectionSelection)?;
            ConnectionSelectionId(Sha256::digest(material.as_slice()).into())
        };
        Ok(Self {
            connection,
            endpoint,
            #[cfg(all(unix, feature = "daemon", not(madsim)))]
            selection,
            retired: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            #[cfg(feature = "admission-trust")]
            admission_validity: None,
        })
    }

    #[cfg(all(unix, feature = "daemon", not(madsim)))]
    pub(crate) fn selection_id(&self) -> ConnectionSelectionId {
        self.selection
    }

    pub(crate) fn is_retired(&self) -> bool {
        self.retired.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Stop new local dispatch before closing a displaced connection.
    #[cfg(all(unix, feature = "daemon", not(madsim)))]
    pub(crate) fn retire(&self) {
        self.mark_retired();
        self.connection.close(1u32.into(), b"connection superseded");
    }

    #[cfg(all(unix, feature = "daemon", not(madsim)))]
    pub(crate) fn mark_retired(&self) {
        self.retired
            .store(true, std::sync::atomic::Ordering::Release);
    }

    /// Attach before native registry publication, so every published clone
    /// inherits the same admission decision and retained Site authority.
    #[cfg(all(unix, feature = "daemon", feature = "admission-trust", not(madsim)))]
    pub(crate) fn with_admission_validity(
        mut self,
        validity: prudent_admission::verifier::AdmissionValidity,
    ) -> Self {
        self.admission_validity = Some(std::sync::Arc::new(validity));
        self
    }

    /// Recheck the local authority of an established connection, including when idle.
    /// Packet dispatch separately checks the deadline without opening storage.
    #[cfg(all(unix, feature = "daemon", feature = "admission-trust", not(madsim)))]
    pub(crate) async fn wait_for_admission_end(&self) -> QuicError {
        let Some(validity) = &self.admission_validity else {
            return std::future::pending().await;
        };
        loop {
            match validity.check_time_async().await {
                Ok(now) => {
                    let wait_ms = (validity.valid_until() - now).min(1_000);
                    tokio::time::sleep(std::time::Duration::from_millis(wait_ms)).await;
                }
                Err(error) => return self.end_admission(error),
            }
        }
    }

    #[cfg(feature = "admission-trust")]
    fn end_admission(&self, error: prudent_admission::verifier::VerifierError) -> QuicError {
        if !self.retired.swap(true, std::sync::atomic::Ordering::AcqRel) {
            self.endpoint
                .metrics()
                .inc_production_connection_authority_ended();
            self.connection
                .close(1u32.into(), b"member authority ended");
        }
        QuicError::AdmissionAuthority(Box::new(error))
    }

    pub(crate) fn ensure_usable(&self) -> Result<(), QuicError> {
        if self.is_retired() {
            return Err(QuicError::ConnectionRetired);
        }
        #[cfg(feature = "admission-trust")]
        if let Some(validity) = &self.admission_validity {
            validity
                .check_deadline()
                .map_err(|error| self.end_admission(error))?;
        }
        Ok(())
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
    /// already-signed bytes, ready to wire-frame. Carried over a
    /// reliable QUIC uni stream (the hybrid signature exceeds the
    /// datagram MTU); the routing layer is still self-healing — peers
    /// re-derive state from subsequent announcements (`MESH_ROUTING
    /// §4.1`).
    ///
    /// Synchronous per the [`crate::transport::PeerDelivery`] contract:
    /// the canonical frame is built here (so encode errors return
    /// inline) and the async uni-stream send is spawned best-effort.
    /// The per-FrameKind sent / send-failed counters are bumped in the
    /// spawned task.
    pub fn send_root_announcement(&self, envelope_bytes: &[u8]) -> Result<(), QuicError> {
        self.ensure_usable()?;
        let framed = encode_root_announcement_frame(envelope_bytes)?;
        self.spawn_control_send(framed, FrameKind::RootAnnouncement);
        Ok(())
    }

    /// Send a hybrid-signed `PeerAdvertisement` envelope over a uni
    /// stream (see [`Self::send_root_announcement`] for the carrier +
    /// best-effort-spawn rationale).
    pub fn send_peer_advertisement(&self, envelope_bytes: &[u8]) -> Result<(), QuicError> {
        self.ensure_usable()?;
        let framed = encode_peer_advertisement_frame(envelope_bytes)?;
        self.spawn_control_send(framed, FrameKind::PeerAdvertisement);
        Ok(())
    }

    /// Send an encapsulated IPv6 datagram. `ipv6_payload` must begin
    /// with a valid IPv6 header (40-byte floor enforced by
    /// [`encode_data_frame`]).
    pub fn send_data(&self, ipv6_payload: &[u8]) -> Result<(), QuicError> {
        self.ensure_usable()?;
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
        self.ensure_usable()?;
        let framed = prudent_core::routing::framing::encode_aem_pinsketch_frame(body)?;
        self.spawn_control_send(framed, FrameKind::AemPinSketch);
        Ok(())
    }

    /// Send a raw Negentropy v1 message frame (Phase 3F, ADR-0066).
    ///
    /// `body` is the binary message produced by
    /// `prudent_mesh::aem::NegentropyReconciler::initiate` or
    /// `step_inbound`. The framing layer treats it as opaque.
    pub fn send_aem_negentropy(&self, body: &[u8]) -> Result<(), QuicError> {
        self.ensure_usable()?;
        let framed = prudent_core::routing::framing::encode_aem_negentropy_frame(body)?;
        self.spawn_control_send(framed, FrameKind::AemNegentropy);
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
        self.ensure_usable()?;
        let framed = prudent_core::routing::framing::encode_revocation_mutation_frame(body)?;
        self.spawn_control_send(framed, FrameKind::RevocationMutation);
        Ok(())
    }

    /// Send a `GroupFrame` control frame (ADR-0078).
    ///
    /// `body` is the dCBOR-encoded
    /// [`prudent_core::routing::group::GroupFrame`] envelope; the framing
    /// layer treats it as opaque. Group frames ride **uni streams** (not
    /// datagrams) because MLS handshake messages can exceed the datagram
    /// MTU and are reliability-critical (ADR-0076 control-class carrier).
    pub fn send_group(&self, body: &[u8]) -> Result<(), QuicError> {
        self.ensure_usable()?;
        let framed = prudent_core::routing::framing::encode_group_frame(body)?;
        self.spawn_control_send(framed, FrameKind::Group);
        Ok(())
    }

    /// Spawn the async uni-stream send of an already-framed control
    /// frame, one stream per frame.
    ///
    /// The [`crate::transport::PeerDelivery`] send path is synchronous
    /// and best-effort (ADR-0070: "accepted for delivery", not
    /// "delivered"), but a uni-stream send is async — so we spawn it and
    /// return. The per-FrameKind `inter_peer_frame_sent` counter bumps
    /// on success; on failure both the dedicated
    /// `quic_stream_send_failed_total` and the per-FrameKind
    /// `inter_peer_frame_*_send_failed_total` bump and the cause is
    /// logged (L11 / L28 — no silent drop). Spawned tasks are bounded in
    /// practice by the steady-state control-frame cadence + quinn's
    /// per-connection concurrent-uni-stream flow control.
    fn spawn_control_send(&self, framed: Vec<u8>, kind: FrameKind) {
        let connection = self.clone();
        let metrics = self.endpoint.metrics().clone();
        tokio::spawn(async move {
            match connection.send_framed_uni(&framed).await {
                Ok(()) => metrics.inc_inter_peer_frame_sent(kind),
                Err(e) => {
                    metrics.inc_quic_stream_send_failed();
                    metrics.inc_inter_peer_frame_send_failed(kind);
                    tracing::warn!(error = %e, frame_kind = ?kind, "uni-stream control-frame send failed");
                }
            }
        });
    }

    /// Accept the next inbound control-frame uni stream.
    ///
    /// Split from [`Self::read_control_frame`] so the inbound loop can
    /// use *only this* as a `tokio::select!` await point: `accept_uni`
    /// is cancel-safe to drop, whereas a combined accept-then-read
    /// future would lose an accepted stream if cancelled mid-read.
    /// `Ok(None)` on clean peer close.
    pub async fn accept_control_stream(&self) -> Result<Option<quinn::RecvStream>, QuicError> {
        match self.connection.accept_uni().await {
            Ok(stream) => Ok(Some(stream)),
            Err(quinn::ConnectionError::ApplicationClosed(_)) => Ok(None),
            Err(quinn::ConnectionError::LocallyClosed) => Ok(None),
            Err(e) => Err(QuicError::Connection(e)),
        }
    }

    /// Read + decode one control frame from an accepted uni stream.
    ///
    /// Reads to end (capped at `MAX_CONTROL_FRAME_BYTES`, L7) and
    /// decodes the same leading-tag framing as [`Self::recv_frame`].
    /// Call this AFTER [`Self::accept_control_stream`] resolves, outside
    /// any `select!` arm, so the read can't be cancelled mid-frame.
    pub async fn read_control_frame(
        &self,
        stream: &mut quinn::RecvStream,
    ) -> Result<ReceivedFrame, QuicError> {
        let raw = stream.read_to_end(MAX_CONTROL_FRAME_BYTES).await?;
        self.decode_inbound(Bytes::from(raw))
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
        time: prudent_core::clock::DecisionTime,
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
                    time,
                )
                .await
            }
            TrustMode::Disaster {
                verifier,
                cached_snapshot,
            } => {
                if !cached_snapshot
                    .is_valid_at(time.now_ms().map_err(|_| TrustError::PeerVcInvalid)?)
                {
                    return Err(TrustError::PeerVcInvalid);
                }
                // ADR-0065: `mesh.peer` is the required scope under disaster
                // mode (not a fallback). See DISASTER_REQUIRED_SCOPE doc above.
                let snapshot_deadline = cached_snapshot
                    .captured_at_ms
                    .checked_add(crate::trust::disaster::CachedSnapshot::MAX_AGE_MS)
                    .ok_or(TrustError::PeerVcInvalid)?;
                let claim = negotiate_vc(
                    &self.connection,
                    is_initiator,
                    local_vc,
                    verifier,
                    &DISASTER_REQUIRED_SCOPE,
                    time,
                )
                .await?;
                claim
                    .restrict_valid_until(snapshot_deadline)
                    .map_err(|_| TrustError::PeerVcInvalid)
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
            Ok(bytes) => self.decode_inbound(bytes).map(Some),
            Err(quinn::ConnectionError::ApplicationClosed(_)) => Ok(None),
            Err(quinn::ConnectionError::LocallyClosed) => Ok(None),
            Err(e) => Err(QuicError::Connection(e)),
        }
    }

    /// Decode one inbound frame's bytes (datagram body OR uni-stream
    /// read-to-end) into a [`ReceivedFrame`], bumping the matching
    /// `inter_peer_frame_*_received` counter on success or the
    /// `unknown_tag` / `decode_failed` counter on failure. Shared by
    /// [`Self::recv_frame`] (datagram) and [`Self::read_control_frame`]
    /// (uni stream) — the framing is carrier-independent.
    fn decode_inbound(&self, bytes: Bytes) -> Result<ReceivedFrame, QuicError> {
        match decode_frame(&bytes) {
            Ok(frame) => Ok(received_from_decoded(
                frame,
                &bytes,
                self.endpoint.metrics(),
            )),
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
        }
    }

    /// Recheck authority after waiting for an available stream, before handing
    /// any bytes off. The idle watcher closes other in-flight stream work.
    async fn send_framed_uni(&self, framed: &[u8]) -> Result<(), QuicError> {
        self.ensure_usable()?;
        let mut uni = self.connection.open_uni().await?;
        self.ensure_usable()?;
        uni.write_all(framed).await?;
        uni.finish()?;
        Ok(())
    }
}

/// Map a decoded [`InterPeerDatagram`] to its owned [`ReceivedFrame`],
/// slicing the body out of the carrier `bytes` and bumping the matching
/// `inter_peer_frame_*_received` counter. Carrier-independent (datagram
/// or uni stream).
fn received_from_decoded(
    frame: InterPeerDatagram<'_>,
    bytes: &Bytes,
    metrics: &MeshMetrics,
) -> ReceivedFrame {
    match frame {
        InterPeerDatagram::RootAnnouncement(body) => {
            metrics.inc_inter_peer_frame_received(FrameKind::RootAnnouncement);
            ReceivedFrame::RootAnnouncement(bytes.slice_ref(body))
        }
        InterPeerDatagram::PeerAdvertisement(body) => {
            metrics.inc_inter_peer_frame_received(FrameKind::PeerAdvertisement);
            ReceivedFrame::PeerAdvertisement(bytes.slice_ref(body))
        }
        InterPeerDatagram::Data(body) => {
            metrics.inc_inter_peer_frame_received(FrameKind::Data);
            ReceivedFrame::Data(bytes.slice_ref(body))
        }
        InterPeerDatagram::RevocationMutation(body) => {
            metrics.inc_inter_peer_frame_received(FrameKind::RevocationMutation);
            ReceivedFrame::RevocationMutation(bytes.slice_ref(body))
        }
        InterPeerDatagram::AemPinSketch(body) => {
            metrics.inc_inter_peer_frame_received(FrameKind::AemPinSketch);
            ReceivedFrame::AemPinSketch(bytes.slice_ref(body))
        }
        InterPeerDatagram::AemNegentropy(body) => {
            metrics.inc_inter_peer_frame_received(FrameKind::AemNegentropy);
            ReceivedFrame::AemNegentropy(bytes.slice_ref(body))
        }
        InterPeerDatagram::Group(body) => {
            metrics.inc_inter_peer_frame_received(FrameKind::Group);
            ReceivedFrame::Group(bytes.slice_ref(body))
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
    /// ADR-0078: dCBOR-encoded `GroupFrame` envelope. The QUIC receive
    /// path passes this to the runner's mailbox for group-channel
    /// dispatch (rides uni streams — group frames can be large).
    Group(Bytes),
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
            Self::Group(_) => FrameKind::Group,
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
            | Self::AemNegentropy(b)
            | Self::Group(b) => b,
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
            | Self::AemNegentropy(b)
            | Self::Group(b) => b,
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
            match PeerConnection::from_quinn(connection, endpoint.clone()) {
                Ok(peer) => {
                    endpoint.metrics().inc_quic_handshake_succeeded();
                    Ok(peer)
                }
                Err(error) => {
                    endpoint.metrics().inc_quic_handshake_failed();
                    Err(error)
                }
            }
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
            match PeerConnection::from_quinn(connection, endpoint.clone()) {
                Ok(peer) => {
                    endpoint.metrics().inc_quic_handshake_succeeded();
                    Ok(Some(peer))
                }
                Err(error) => {
                    endpoint.metrics().inc_quic_handshake_failed();
                    Err(error)
                }
            }
        }
        Err(e) => {
            endpoint.metrics().inc_quic_handshake_failed();
            Err(QuicError::Connection(e))
        }
    }
}

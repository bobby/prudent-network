//! Discriminated errors for the `prudent_mesh::quic` module
//! (Phase 2C.4, ADR-0051).
//!
//! Every silent-drop path in the QUIC layer corresponds to one
//! variant (L11). The variants are NOT tagged metrics labels — the
//! [`crate::metrics::MeshMetrics`] counters are deliberately coarse
//! (`quic_handshakes_failed_total` is a single counter); the
//! discriminated cause lives in operator error logs.

use thiserror::Error;

use crate::tls::TlsConfigError;

/// Errors surfaced by `prudent_mesh::quic`.
#[derive(Debug, Error)]
pub enum QuicError {
    #[error("completed TLS connection cannot produce its selection identifier")]
    ConnectionSelection,
    #[error("connection was retired")]
    ConnectionRetired,
    #[cfg(feature = "admission-trust")]
    #[error("connection admission authority ended: {0}")]
    AdmissionAuthority(#[source] Box<prudent_admission::verifier::VerifierError>),
    /// Building the prudent-mesh hybrid TLS config (`prudent_mesh::tls`)
    /// rejected the inputs.
    #[error("tls config error: {0}")]
    Tls(#[from] TlsConfigError),

    /// Wrapping a `rustls::ClientConfig` into a `QuicClientConfig`
    /// failed — typically `NoInitialCipherSuite` because the
    /// configured `CryptoProvider` did not expose
    /// `TLS13_AES_128_GCM_SHA256` (the QUIC initial-keys suite).
    /// `prudent_mesh::tls::provider_hybrid_only` always includes it,
    /// so a real-world hit here means a non-default provider got
    /// plugged in upstream.
    #[error("no QUIC-compatible initial cipher suite in provider")]
    NoInitialCipherSuite,

    /// Building the cert via [`crate::tls::build_self_signed_hybrid_cert`]
    /// failed.
    #[error("hybrid cert build failed: {0}")]
    CertBuild(#[from] crate::tls::CertBuildError),

    /// Binding the `quinn::Endpoint` to a UDP socket failed (port
    /// in use, permission denied, etc.).
    #[error("endpoint bind / IO error: {0}")]
    Io(#[from] std::io::Error),

    /// `quinn::Endpoint::connect` rejected the connect parameters
    /// (e.g., malformed `server_name`). Wrapping is verbatim so
    /// operators see quinn's discriminated cause.
    #[error("quinn connect setup error: {0}")]
    Connect(#[from] quinn::ConnectError),

    /// The QUIC connection's handshake / running state failed.
    #[error("quinn connection error: {0}")]
    Connection(#[from] quinn::ConnectionError),

    /// `Connection::send_datagram` returned a transport-side error
    /// (datagram too big for negotiated max-size, connection closed
    /// underneath the send, etc.).
    #[error("send_datagram error: {0}")]
    SendDatagram(#[from] quinn::SendDatagramError),

    /// `SendStream::write_all` on a control-frame uni stream failed
    /// (peer reset the stream, connection closed underneath, etc.).
    /// Control frames (hybrid-signed RootAnnouncement / PeerAdvertisement
    /// and the AEM / RevocationMutation bodies) ride reliable uni
    /// streams rather than datagrams because their ML-DSA signatures
    /// exceed the QUIC DATAGRAM size on real (≤1500-MTU) links.
    #[error("uni-stream write error: {0}")]
    StreamWrite(#[from] quinn::WriteError),

    /// `SendStream::finish` on a control-frame uni stream failed
    /// because the stream was already closed / reset.
    #[error("uni-stream finish on closed stream: {0}")]
    StreamClosed(#[from] quinn::ClosedStream),

    /// `RecvStream::read_to_end` on an inbound control-frame uni stream
    /// failed — peer reset mid-frame, exceeded the
    /// `MAX_CONTROL_FRAME_BYTES` cap (L7), or the connection dropped.
    #[error("uni-stream read error: {0}")]
    StreamRead(#[from] quinn::ReadToEndError),

    /// `framing::decode_frame` rejected an inbound datagram.
    /// Operator logs the variant; the counter side bumps
    /// `inter_peer_frame_decode_failed_total` /
    /// `inter_peer_frame_unknown_tag_total` per cause.
    #[error("inter-peer datagram decode failed: {0}")]
    Framing(#[from] prudent_core::routing::framing::FramingError),

    /// `quinn::Connection::peer_identity()` returned `None` or a value
    /// whose dynamic type was not the expected
    /// `Vec<CertificateDer<'static>>`. Should be unreachable on a
    /// successfully-handshaken hybrid-cert connection; surfaced as a
    /// discriminated error rather than panicked per L11 so a
    /// configuration regression (e.g. wrong rustls config) at the
    /// production boundary fails with a useful operator log.
    #[error("peer identity missing or wrong type on verified connection")]
    PeerIdentityMissing,

    /// Re-parsing the peer's already-verified cert failed in
    /// `crate::tls::verifier::extract_long_term_thumbprint_from_cert`.
    /// In-principle unreachable because the same cert passed
    /// [`crate::tls::HybridCertVerifier`] at handshake time; surfaced
    /// rather than panicked.
    #[error("peer cert re-parse failed: {0}")]
    PeerCertParse(#[from] crate::tls::VerifyRejection),
}

//! Strict mutual ML-DSA TLS certificate verification (ADR-0108/0109).
//! The standard live proof uses a dedicated ML-DSA-44 key. Both long-term
//! signing keys authenticate its bounded COSE delegation and complete L15
//! identity/network/time binding. Admission is a separate post-handshake gate.

use std::sync::Arc;

use der::Encode as _;
use prudent_core::address::{AddressError, Ipv6Address, NetworkGid};
use prudent_core::cert::{TlsDelegationError, TlsKeyDelegation, MAX_TLS_DELEGATION_ENVELOPE_BYTES};
use prudent_core::crypto::primitives::{verify_mldsa44, VerifyError, MLDSA44_SIG_LEN};
use prudent_core::identity::{
    KeySetBytes, PubkeyThumbprint, ThumbprintError, ED25519_PUBKEY_LEN, MLDSA44_PUBKEY_LEN,
    MLKEM768_PUBKEY_LEN, X25519_PUBKEY_LEN,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::DistinguishedName;
use rustls::{DigitallySignedStruct, SignatureScheme};
use thiserror::Error;
use x509_cert::Certificate;

use super::oid::{
    OID_MLDSA44, OID_PRUDENT_TLS_EXT_KEY_DELEGATION, OID_PRUDENT_TLS_EXT_LONG_TERM_ED25519_PUB,
    OID_PRUDENT_TLS_EXT_LONG_TERM_MLDSA44_PUB, OID_PRUDENT_TLS_EXT_LONG_TERM_MLKEM768_PUB,
    OID_PRUDENT_TLS_EXT_LONG_TERM_X25519_PUB,
};

/// L7 cap on the inbound cert DER. A hybrid prudent-mesh cert is
/// roughly 11 KiB; the cap is generous to allow for future small
/// extensions but tight enough to reject any obvious attack.
pub const MAX_CERT_DER_LEN: usize = 16 * 1024;

/// Re-export so code that was importing `tls::verifier::TrustMode`
/// continues to compile unchanged after the type moved to `trust::TrustMode`
/// (Phase 3A, ADR-0059).
pub use crate::trust::TrustMode;

/// Custom `ServerCertVerifier` that walks the prudent-mesh hybrid
/// cert's five custom extensions and validates the L15 binding +
/// hybrid delegation.
///
/// Holds an [`Arc<ArcSwap<TrustMode>>`] (shared with the
/// [`crate::quic::endpoint::PeerEndpoint`]) so a Phase 3E (ADR-0063)
/// disaster-mode swap on the endpoint reaches the TLS verifier path
/// on the next handshake without re-binding the endpoint.
#[derive(Debug)]
pub struct HybridCertVerifier {
    network_gid: NetworkGid,
    mode: crate::quic::endpoint::TrustModeHandle,
    provider: Arc<CryptoProvider>,
}

impl HybridCertVerifier {
    /// Construct a verifier rooted at the supplied `NetworkGid` +
    /// shared trust-mode handle. Uses [`super::provider_hybrid_only`]
    /// as the underlying CryptoProvider for TLS 1.3 signature verification.
    ///
    /// Most callers should obtain the handle via
    /// [`crate::quic::endpoint::PeerEndpoint::trust_mode_handle`].
    /// Tests that want a fresh, never-swapped handle can build one
    /// via [`Self::with_owned_mode`].
    pub fn new(network_gid: NetworkGid, mode: crate::quic::endpoint::TrustModeHandle) -> Self {
        Self {
            network_gid,
            mode,
            provider: super::provider_hybrid_only(),
        }
    }

    /// Convenience constructor for callers (mostly tests) that hold an
    /// owned [`TrustMode`] and want the verifier to wrap it in a fresh,
    /// independent [`ArcSwap`](arc_swap::ArcSwap) cell.
    pub fn with_owned_mode(network_gid: NetworkGid, mode: TrustMode) -> Self {
        Self::new(network_gid, Arc::new(arc_swap::ArcSwap::from_pointee(mode)))
    }

    /// Construct with a caller-supplied CryptoProvider — escape hatch
    /// for tests that want to verify against a non-prudent-mesh
    /// provider (e.g., to validate that the cert structure is portable
    /// across providers).
    pub fn with_provider(
        network_gid: NetworkGid,
        mode: crate::quic::endpoint::TrustModeHandle,
        provider: Arc<CryptoProvider>,
    ) -> Self {
        Self {
            network_gid,
            mode,
            provider,
        }
    }

    /// Borrow the network GID this verifier checks against.
    pub fn network_gid(&self) -> NetworkGid {
        self.network_gid
    }

    /// Snapshot of the trust mode currently configured.
    pub fn mode(&self) -> Arc<TrustMode> {
        self.mode.load_full()
    }
}

/// Discriminated reasons a hybrid cert can fail validation (L11).
///
/// Every silent-drop path corresponds to one variant. The verifier's
/// `verify_server_cert` wraps these into `rustls::Error::Other(...)`
/// with a descriptive message so operator logs surface the cause.
#[derive(Debug, Error)]
pub enum VerifyRejection {
    #[error("cert DER size {size} exceeds L7 cap {max}")]
    CertTooLarge { size: usize, max: usize },
    #[error("X.509 parse failure: {0}")]
    DerParse(#[from] der::Error),
    #[error("certificate profile rejected {0}")]
    CertificateProfile(&'static str),
    #[error("missing prudent-mesh custom extension at OID {oid}")]
    MissingExtension { oid: String },
    #[error("extension {oid}: expected {expected} bytes, got {actual}")]
    WrongExtensionLength {
        oid: String,
        expected: usize,
        actual: usize,
    },
    #[error("extension {oid}: {actual} bytes exceeds {max}")]
    ExtensionTooLarge {
        oid: String,
        actual: usize,
        max: usize,
    },
    #[error("duplicate certificate extension {oid}")]
    DuplicateExtension { oid: String },
    #[error("certificate extension count {actual} exceeds {MAX_CERT_EXTENSIONS}")]
    ExtensionCount { actual: usize },
    #[error("cert SPKI is not an ML-DSA-44 key ({actual} bytes)")]
    InvalidTlsSpki { actual: usize },
    #[error("address derive from extensions failed: {0}")]
    AddressDerive(#[from] AddressError),
    #[error("cert SubjectCN {cn:?} is not IPv6")]
    SubjectCnNotIpv6 { cn: String },
    #[error("L15 address mismatch: cert claims {cn}, expected {expected}")]
    AddressMismatch { cn: String, expected: String },
    #[error("certificate has no SubjectCommonName")]
    MissingSubjectCn,
    #[error("TLS identity delegation rejected: {0}")]
    Delegation(#[from] TlsDelegationError),
    #[error("ML-DSA certificate self-signature rejected: {0}")]
    SelfSignature(#[from] VerifyError),
    #[error("cert starts in the future: {now} < {not_before}")]
    CertNotYetValid { not_before: u64, now: u64 },
    #[error("cert expired: {now} >= {not_after}")]
    CertExpired { not_after: u64, now: u64 },
    #[error("thumbprint compute failed: {0}")]
    ThumbprintCompute(#[from] ThumbprintError),
    #[error("TLS signature scheme {0:?} is not ML-DSA-44")]
    UnsupportedSignatureScheme(SignatureScheme),
}
pub const MAX_CERT_EXTENSIONS: usize = 16;
const MAX_SUBJECT_RDNS: usize = 8;
const MAX_SUBJECT_ATTRIBUTES: usize = 8;
const MAX_CN_BYTES: usize = 64;
const MAX_SAN_BYTES: usize = 64;
const MAX_TLS_PROOF_BYTES: usize = 512;

impl From<VerifyRejection> for rustls::Error {
    fn from(rejection: VerifyRejection) -> Self {
        rustls::Error::Other(rustls::OtherError(std::sync::Arc::new(rejection)))
    }
}

impl HybridCertVerifier {
    /// Internal verify path returning the discriminated
    /// [`VerifyRejection`] type. `verify_server_cert` wraps this and
    /// preserves the typed error in `rustls::Error::Other`.
    ///
    /// `now_secs` is the current time as UNIX seconds, forwarded from
    /// the rustls `UnixTime` parameter. It is used for the cert-expiry
    /// check (step 5a) before the expensive delegation-sig verify.
    fn verify_server_cert_inner(
        &self,
        end_entity: &CertificateDer<'_>,
        now_secs: u64,
    ) -> Result<(), VerifyRejection> {
        let cert = parse_certificate(end_entity)?;
        let tls_public = tls_public_key(&cert)?;
        if cert.tbs_certificate.version != x509_cert::certificate::Version::V3
            || cert.tbs_certificate.issuer != cert.tbs_certificate.subject
        {
            return Err(VerifyRejection::CertificateProfile(
                "single self-signed X.509 v3",
            ));
        }
        let before = cert
            .tbs_certificate
            .validity
            .not_before
            .to_unix_duration()
            .as_secs();
        let after = cert
            .tbs_certificate
            .validity
            .not_after
            .to_unix_duration()
            .as_secs();
        if now_secs < before {
            return Err(VerifyRejection::CertNotYetValid {
                not_before: before,
                now: now_secs,
            });
        }
        if now_secs >= after {
            return Err(VerifyRejection::CertExpired {
                not_after: after,
                now: now_secs,
            });
        }
        let extensions = cert.tbs_certificate.extensions.as_ref().ok_or_else(|| {
            VerifyRejection::MissingExtension {
                oid: "<no extensions>".into(),
            }
        })?;
        validate_extensions(extensions)?;
        let identity = keyset_from_extensions(extensions)?;
        let expected =
            TlsKeyDelegation::for_identity(&identity, self.network_gid, tls_public, before, after)?;
        let expected_address = expected.address();
        let cn = pull_subject_common_name(&cert)?;
        let address: std::net::Ipv6Addr = cn
            .parse()
            .map_err(|_| VerifyRejection::SubjectCnNotIpv6 { cn: cn.clone() })?;
        if address.octets() != expected_address.0 {
            return Err(VerifyRejection::AddressMismatch {
                cn,
                expected: std::net::Ipv6Addr::from(expected_address.0).to_string(),
            });
        }
        validate_san(extensions, &expected_address)?;
        let encoded = pull_extension_capped(
            extensions,
            &OID_PRUDENT_TLS_EXT_KEY_DELEGATION,
            MAX_TLS_DELEGATION_ENVELOPE_BYTES,
        )?;
        let envelope = TlsKeyDelegation::decode_envelope(&encoded)?;
        expected.verify_bound(&envelope, &identity, now_secs)?;
        // The outer self-signature is ordinary RFC 9881 ML-DSA, under the
        // dedicated key. Root signatures remain in the standard COSE envelope.
        let signature = cert
            .signature
            .as_bytes()
            .ok_or(VerifyRejection::CertificateProfile(
                "non-byte-aligned self-signature",
            ))?;
        if signature.len() != MLDSA44_SIG_LEN {
            return Err(VerifyRejection::CertificateProfile("self-signature length"));
        }
        for algorithm in [&cert.signature_algorithm, &cert.tbs_certificate.signature] {
            if algorithm.oid != OID_MLDSA44 || algorithm.parameters.is_some() {
                return Err(VerifyRejection::CertificateProfile(
                    "self-signature algorithm",
                ));
            }
        }
        let encoded_key =
            ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa44>::try_from(tls_public.as_slice())
                .map_err(|_| VerifyRejection::InvalidTlsSpki {
                    actual: tls_public.len(),
                })?;
        let public = ml_dsa::VerifyingKey::<ml_dsa::MlDsa44>::decode(&encoded_key);
        verify_mldsa44(&public, &cert.tbs_certificate.to_der()?, signature)?;

        // 6. Trust-mode gate. TofuOpen accepts any L15-consistent cert.
        //    AdmissionGated and Disaster also accept here — the admission
        //    VC check is the post-handshake protocol (trust::vc_present),
        //    NOT in the TLS cert verifier. Do NOT move admission checks
        //    into this function; see ADR-0059 §Design.
        //
        //    The mode is loaded fresh per call (lock-free via ArcSwap) so a
        //    runner-initiated Disaster Mode swap reaches this path on the
        //    next handshake.
        let mode = self.mode.load();
        match &**mode {
            TrustMode::TofuOpen => Ok(()),
            #[cfg(feature = "admission-trust")]
            TrustMode::AdmissionGated { .. } | TrustMode::Disaster { .. } => Ok(()),
        }
    }
}

impl ServerCertVerifier for HybridCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if !intermediates.is_empty() {
            return Err(VerifyRejection::CertificateProfile(
                "intermediate certificates unsupported",
            )
            .into());
        }
        self.verify_server_cert_inner(end_entity, now.as_secs())?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        // prudent-mesh TLS configs restrict to TLS 1.3 only; a TLS
        // 1.2 signature should never reach the verifier. If it does,
        // surface a discriminated rustls error rather than panicking.
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOfferedOrEnabled,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verify_handshake_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        // Only the dedicated ML-DSA-44 key may prove possession.
        vec![SignatureScheme::ML_DSA_44]
    }
}

/// Symmetric mTLS — the server side of an inbound connection runs the
/// same L15 + delegation-sig validation against the client's
/// hybrid cert that the client side ran against the server's.
///
/// Required for `crate::daemon::runtime::accept_loop` to recover the
/// connecting peer's `PubkeyThumbprint` via
/// `quinn::Connection::peer_identity()`. Without `with_client_cert_
/// verifier(...)` on the server config, peer_identity() returns None
/// on the server-side connection and the accept loop has no L15
/// identity to key the peer with.
///
/// Both `offer_client_auth()` and `client_auth_mandatory()` return
/// `true`: prudent-mesh peers MUST present an L15-bound hybrid cert
/// (no anonymous clients). `root_hint_subjects()` returns the empty
/// slice because every cert is self-signed against the L15-bound
/// identity — there is no CA root list to advertise.
impl ClientCertVerifier for HybridCertVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        // Self-signed certs — no CA root subjects to hint.
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        // Identical validation to `verify_server_cert`: same hybrid
        // cert structure, same L15 binding, same delegation-sig
        // verify, same trust-mode gate.
        if !intermediates.is_empty() {
            return Err(VerifyRejection::CertificateProfile(
                "intermediate certificates unsupported",
            )
            .into());
        }
        self.verify_server_cert_inner(end_entity, now.as_secs())?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOfferedOrEnabled,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verify_handshake_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ML_DSA_44]
    }
}

impl HybridCertVerifier {
    fn verify_handshake_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if dss.scheme != SignatureScheme::ML_DSA_44 {
            return Err(VerifyRejection::UnsupportedSignatureScheme(dss.scheme).into());
        }
        if message.len() > MAX_TLS_PROOF_BYTES || dss.signature().len() != MLDSA44_SIG_LEN {
            return Err(VerifyRejection::CertificateProfile(
                "CertificateVerify input/signature budget",
            )
            .into());
        }
        validate_tls_spki(cert)?;
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }
}
fn parse_certificate(cert: &CertificateDer<'_>) -> Result<Certificate, VerifyRejection> {
    use der::Decode as _;
    if cert.len() > MAX_CERT_DER_LEN {
        return Err(VerifyRejection::CertTooLarge {
            size: cert.len(),
            max: MAX_CERT_DER_LEN,
        });
    }
    Ok(Certificate::from_der(cert.as_ref())?)
}
fn tls_public_key(cert: &Certificate) -> Result<[u8; MLDSA44_PUBKEY_LEN], VerifyRejection> {
    let spki = &cert.tbs_certificate.subject_public_key_info;
    let bytes = spki
        .subject_public_key
        .as_bytes()
        .ok_or(VerifyRejection::InvalidTlsSpki { actual: 0 })?;
    if spki.algorithm.oid != OID_MLDSA44 || spki.algorithm.parameters.is_some() {
        return Err(VerifyRejection::InvalidTlsSpki {
            actual: bytes.len(),
        });
    }
    bytes
        .try_into()
        .map_err(|_| VerifyRejection::InvalidTlsSpki {
            actual: bytes.len(),
        })
}
pub(crate) fn validate_tls_spki(cert: &CertificateDer<'_>) -> Result<(), VerifyRejection> {
    tls_public_key(&parse_certificate(cert)?).map(|_| ())
}
fn validate_extensions(extensions: &[x509_cert::ext::Extension]) -> Result<(), VerifyRejection> {
    if extensions.len() > MAX_CERT_EXTENSIONS {
        return Err(VerifyRejection::ExtensionCount {
            actual: extensions.len(),
        });
    }
    for (index, extension) in extensions.iter().enumerate() {
        if extension.critical {
            return Err(VerifyRejection::CertificateProfile(
                "critical extensions unsupported in private profile",
            ));
        }
        if extensions[..index]
            .iter()
            .any(|other| other.extn_id == extension.extn_id)
        {
            return Err(VerifyRejection::DuplicateExtension {
                oid: extension.extn_id.to_string(),
            });
        }
    }
    Ok(())
}
fn validate_san(
    extensions: &[x509_cert::ext::Extension],
    address: &Ipv6Address,
) -> Result<(), VerifyRejection> {
    use der::Decode as _;
    use x509_cert::ext::pkix::{name::GeneralName, SubjectAltName};
    let extension = extensions
        .iter()
        .find(|value| value.extn_id == der::oid::ObjectIdentifier::new_unwrap("2.5.29.17"))
        .ok_or(VerifyRejection::CertificateProfile("missing SAN"))?;
    if extension.extn_value.as_bytes().len() > MAX_SAN_BYTES {
        return Err(VerifyRejection::CertificateProfile("SAN budget"));
    }
    let names = SubjectAltName::from_der(extension.extn_value.as_bytes())?;
    if names.0.len() != 1
        || !matches!(&names.0[0], GeneralName::IpAddress(bytes) if bytes.as_bytes() == address.0)
    {
        return Err(VerifyRejection::CertificateProfile("single L15 IPv6 SAN"));
    }
    Ok(())
}

/// Extract the long-term [`PubkeyThumbprint`] from a peer's already-
/// verified X.509 cert.
///
/// # Trust precondition (load-bearing)
///
/// **This helper does NOT re-run the L15 address-vs-thumbprint
/// cross-check, the delegation-signature check, or any other
/// HybridCertVerifier validation.** It is intended ONLY for the
/// post-handshake path that recovers the L15 identity of a peer
/// whose cert has already passed [`HybridCertVerifier`] at the
/// rustls handshake-time boundary (i.e., on `quinn::Connection::
/// peer_identity()` of an established connection). Calling it on an
/// unverified cert returns a thumbprint that binds to nothing
/// admission-relevant.
///
/// `pub(crate)` to enforce that precondition by visibility: the
/// only legitimate caller is
/// [`crate::quic::PeerConnection::peer_thumbprint`], which gates
/// access on `peer_identity()` (only populated for handshaken
/// connections). Crate-external callers MUST NOT skip the verifier.
///
/// # Errors
///
/// Returns [`VerifyRejection`] for any of: cert DER over the L7 cap,
/// X.509 parse failure, missing or wrong-length pubkey extension,
/// or thumbprint compute failure. The latter is in-principle
/// unreachable because [`pull_extension`] pins each extension's
/// length to the canonical pubkey size before this code runs.
pub(crate) fn extract_long_term_thumbprint_from_cert(
    cert: &CertificateDer<'_>,
) -> Result<PubkeyThumbprint, VerifyRejection> {
    extract_long_term_keyset_from_cert(cert)
        .and_then(|k| k.thumbprint().map_err(VerifyRejection::ThumbprintCompute))
}

/// Extract both the [`PubkeyThumbprint`] and the L15-derived
/// [`prudent_core::address::Ipv6Address`] from a peer's verified
/// X.509 cert under the supplied `network_gid`.
///
/// Same trust precondition as
/// [`extract_long_term_thumbprint_from_cert`]: caller MUST be the
/// post-handshake path with a cert that already passed
/// [`HybridCertVerifier`]. The IPv6 address is derived from the
/// four-pubkey [`KeySetBytes`] + `network_gid` via
/// [`prudent_core::address::derive_address_rfc4193`] — i.e., the
/// same L15 derivation the verifier itself runs at handshake
/// time to validate the cert's SubjectCN. The address returned
/// here is therefore guaranteed to match what
/// [`HybridCertVerifier`] saw at handshake time.
///
/// Used by [`crate::quic::PeerConnection::peer_thumbprint_and_address`]
/// to drive both the control-plane (thumbprint-keyed
/// `QuicPeerLinks`) and data-plane (IPv6-keyed
/// `data_plane::forwarder::PeerConnections`) registry indexes from
/// a single cert parse.
pub(crate) fn extract_long_term_address_and_thumbprint_from_cert(
    cert: &CertificateDer<'_>,
    network_gid: prudent_core::address::NetworkGid,
) -> Result<(PubkeyThumbprint, prudent_core::address::Ipv6Address), VerifyRejection> {
    let keyset = extract_long_term_keyset_from_cert(cert)?;
    let address = prudent_core::address::derive_address_rfc4193(network_gid, &keyset)?;
    let thumb = keyset
        .thumbprint()
        .map_err(VerifyRejection::ThumbprintCompute)?;
    Ok((thumb, address))
}

/// Inner helper: parse the cert + extract the four long-term pubkey
/// bytes + assemble a [`KeySetBytes`]. Shared by both extractors so
/// the DER parse + extension-pull is done once per cert read.
fn extract_long_term_keyset_from_cert(
    cert: &CertificateDer<'_>,
) -> Result<KeySetBytes, VerifyRejection> {
    let parsed = parse_certificate(cert)?;
    let extensions = parsed.tbs_certificate.extensions.as_ref().ok_or_else(|| {
        VerifyRejection::MissingExtension {
            oid: "<no extensions>".into(),
        }
    })?;
    validate_extensions(extensions)?;
    keyset_from_extensions(extensions)
}
fn keyset_from_extensions(
    extensions: &[x509_cert::ext::Extension],
) -> Result<KeySetBytes, VerifyRejection> {
    let ed_bytes = pull_extension(
        extensions,
        &OID_PRUDENT_TLS_EXT_LONG_TERM_ED25519_PUB,
        ED25519_PUBKEY_LEN,
    )?;
    let mldsa_bytes = pull_extension(
        extensions,
        &OID_PRUDENT_TLS_EXT_LONG_TERM_MLDSA44_PUB,
        MLDSA44_PUBKEY_LEN,
    )?;
    let x_bytes = pull_extension(
        extensions,
        &OID_PRUDENT_TLS_EXT_LONG_TERM_X25519_PUB,
        X25519_PUBKEY_LEN,
    )?;
    let mlkem_bytes = pull_extension(
        extensions,
        &OID_PRUDENT_TLS_EXT_LONG_TERM_MLKEM768_PUB,
        MLKEM768_PUBKEY_LEN,
    )?;

    let mut ed_arr = [0u8; ED25519_PUBKEY_LEN];
    ed_arr.copy_from_slice(&ed_bytes);
    let mut x_arr = [0u8; X25519_PUBKEY_LEN];
    x_arr.copy_from_slice(&x_bytes);
    Ok(KeySetBytes {
        ed25519: ed_arr,
        mldsa: mldsa_bytes,
        x25519: x_arr,
        mlkem: mlkem_bytes,
    })
}

/// Walk the cert's extensions and return the inner OCTET STRING bytes
/// for `target_oid`, asserting the unwrapped length matches
/// `expected_len`.
///
/// The X.509 extnValue field is itself an OCTET STRING whose contents
/// are an ASN.1 value (`OCTET STRING { <raw bytes> }` in our case).
/// `x509_cert::Certificate` already strips the outer X.509 OCTET
/// STRING wrapper, so `extn.extn_value.as_bytes()` is the inner DER
/// encoding, decoded with the strict DER OCTET STRING parser.
fn pull_extension(
    extensions: &[x509_cert::ext::Extension],
    target_oid: &der::oid::ObjectIdentifier,
    expected_len: usize,
) -> Result<Vec<u8>, VerifyRejection> {
    let bytes = pull_extension_capped(extensions, target_oid, expected_len)?;
    if bytes.len() != expected_len {
        return Err(VerifyRejection::WrongExtensionLength {
            oid: target_oid.to_string(),
            expected: expected_len,
            actual: bytes.len(),
        });
    }
    Ok(bytes)
}
fn pull_extension_capped(
    extensions: &[x509_cert::ext::Extension],
    target_oid: &der::oid::ObjectIdentifier,
    max: usize,
) -> Result<Vec<u8>, VerifyRejection> {
    use der::Decode as _;
    validate_extensions(extensions)?;
    let extension = extensions
        .iter()
        .find(|ext| ext.extn_id == *target_oid)
        .ok_or_else(|| VerifyRejection::MissingExtension {
            oid: target_oid.to_string(),
        })?;
    let encoded = extension.extn_value.as_bytes();
    if encoded.len() > max + 4 {
        return Err(VerifyRejection::ExtensionTooLarge {
            oid: target_oid.to_string(),
            actual: encoded.len(),
            max,
        });
    }
    let octets = der::asn1::OctetStringRef::from_der(encoded)?;
    let bytes = octets.as_bytes();
    if bytes.len() > max {
        return Err(VerifyRejection::ExtensionTooLarge {
            oid: target_oid.to_string(),
            actual: bytes.len(),
            max,
        });
    }
    Ok(bytes.to_vec())
}
/// Find the SubjectCommonName attribute in the cert's Subject DN.
fn pull_subject_common_name(cert: &Certificate) -> Result<String, VerifyRejection> {
    use der::asn1::{PrintableStringRef, Utf8StringRef};
    use der::oid::db::rfc4519::COMMON_NAME;
    let subject = &cert.tbs_certificate.subject.0;
    if subject.len() > MAX_SUBJECT_RDNS {
        return Err(VerifyRejection::CertificateProfile("subject RDN count"));
    }
    let mut found = None;
    for rdn in subject {
        if rdn.0.len() > MAX_SUBJECT_ATTRIBUTES {
            return Err(VerifyRejection::CertificateProfile(
                "subject attribute count",
            ));
        }
        for value in rdn.0.iter() {
            if value.oid != COMMON_NAME {
                continue;
            }
            if found.is_some() || value.value.value().len() > MAX_CN_BYTES {
                return Err(VerifyRejection::CertificateProfile("single bounded CN"));
            }
            let text = if let Ok(text) = value.value.decode_as::<Utf8StringRef<'_>>() {
                text.as_str().to_string()
            } else if let Ok(text) = value.value.decode_as::<PrintableStringRef<'_>>() {
                text.as_str().to_string()
            } else {
                return Err(VerifyRejection::CertificateProfile("CN string type"));
            };
            found = Some(text);
        }
    }
    found.ok_or(VerifyRejection::MissingSubjectCn)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::cert::{build_self_signed_hybrid_cert, HybridCertParams};
    use prudent_core::identity::derive_keyset_from_seed;
    use rustls::pki_types::ServerName;

    fn build_default_bundle() -> (crate::tls::cert::HybridCertBundle, NetworkGid) {
        let gid = NetworkGid::new([0xAB, 0xCD, 0xEF, 0x01, 0x02]);
        let (keyset, secrets) = derive_keyset_from_seed([0x42; 32]);
        let now: u64 = 1_900_000_000;
        let params = HybridCertParams {
            not_before_unix_secs: now,
            not_after_unix_secs: now + 365 * 24 * 60 * 60,
            serial_number: [0x77; 20],
            tls_mldsa_seed: [0x33; 32],
        };
        let bundle = build_self_signed_hybrid_cert(&keyset, &secrets, gid, params).unwrap();
        (bundle, gid)
    }

    fn dummy_unix_time() -> UnixTime {
        UnixTime::since_unix_epoch(std::time::Duration::from_secs(1_900_000_000))
    }

    fn dummy_server_name() -> ServerName<'static> {
        ServerName::try_from("fdab:cdef:102::").unwrap()
    }

    #[test]
    fn round_trip_cert_verifies() {
        let (bundle, gid) = build_default_bundle();
        let verifier = HybridCertVerifier::with_owned_mode(gid, TrustMode::TofuOpen);
        verifier
            .verify_server_cert(
                &bundle.cert,
                &[],
                &dummy_server_name(),
                &[],
                dummy_unix_time(),
            )
            .expect("hybrid cert built by our own builder must verify");
    }

    /// L15: a verifier rooted at a DIFFERENT NetworkGid rejects a
    /// cert built for another GID, because the derived IPv6 address
    /// won't match the cert's SubjectCN.
    #[test]
    fn wrong_network_gid_is_rejected() {
        let (bundle, _gid) = build_default_bundle();
        let wrong_gid = NetworkGid::new([0xDE, 0xAD, 0xBE, 0xEF, 0xFE]);
        let verifier = HybridCertVerifier::with_owned_mode(wrong_gid, TrustMode::TofuOpen);
        let err = verifier
            .verify_server_cert(
                &bundle.cert,
                &[],
                &dummy_server_name(),
                &[],
                dummy_unix_time(),
            )
            .unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("L15 address mismatch") || msg.contains("address"),
            "expected L15 mismatch, got: {msg}",
        );
    }

    /// L4 / L25: surgically locate the hybrid delegation signature
    /// extension by its DER OID prefix, flip one byte inside the
    /// signature payload, and confirm verify rejects.
    ///
    /// Locating the extension by OID prefix (not by byte offset)
    /// makes the test robust to rcgen reordering extensions or
    /// changing the cert envelope's framing.
    #[test]
    fn tampered_delegation_sig_is_rejected() {
        let (bundle, gid) = build_default_bundle();

        use der::{Decode as _, Encode as _};
        let mut cert = Certificate::from_der(bundle.cert.as_ref()).unwrap();
        let extensions = cert.tbs_certificate.extensions.as_mut().unwrap();
        let extension = extensions
            .iter_mut()
            .find(|value| value.extn_id == OID_PRUDENT_TLS_EXT_KEY_DELEGATION)
            .unwrap();
        let octets = der::asn1::OctetStringRef::from_der(extension.extn_value.as_bytes()).unwrap();
        let mut envelope = TlsKeyDelegation::decode_envelope(octets.as_bytes()).unwrap();
        envelope.signature.mldsa[0] ^= 1;
        let encoded = envelope.encode().unwrap();
        extension.extn_value = der::asn1::OctetString::new(
            der::asn1::OctetStringRef::new(&encoded)
                .unwrap()
                .to_der()
                .unwrap(),
        )
        .unwrap();
        // An owner of the delegated TLS key can re-sign the outer certificate,
        // but cannot repair a broken long-term identity signature.
        let key = ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(&[0x33; 32].into());
        cert.signature =
            der::asn1::BitString::from_bytes(&prudent_core::crypto::primitives::sign_mldsa44(
                &key,
                &cert.tbs_certificate.to_der().unwrap(),
            ))
            .unwrap();
        let encoded = CertificateDer::from(cert.to_der().unwrap());
        let verifier = HybridCertVerifier::with_owned_mode(gid, TrustMode::TofuOpen);
        assert!(matches!(
            verifier.verify_server_cert_inner(&encoded, dummy_unix_time().as_secs()),
            Err(VerifyRejection::Delegation(_))
        ));
    }

    /// L7: cert DER over the cap is rejected before any parse.
    #[test]
    fn oversize_cert_is_rejected_l7() {
        let huge = vec![0u8; MAX_CERT_DER_LEN + 1];
        let cert = CertificateDer::from(huge);
        let gid = NetworkGid::new([0xAB, 0xCD, 0xEF, 0x01, 0x02]);
        let verifier = HybridCertVerifier::with_owned_mode(gid, TrustMode::TofuOpen);
        let err = verifier
            .verify_server_cert(&cert, &[], &dummy_server_name(), &[], dummy_unix_time())
            .unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("L7 cap") || msg.contains("size"), "{msg}");
    }

    /// L11: missing all extensions surfaces a discriminated rejection.
    #[test]
    fn invalid_der_is_rejected() {
        let trash = vec![0u8; 64];
        let cert = CertificateDer::from(trash);
        let gid = NetworkGid::new([0xAB, 0xCD, 0xEF, 0x01, 0x02]);
        let verifier = HybridCertVerifier::with_owned_mode(gid, TrustMode::TofuOpen);
        let err = verifier
            .verify_server_cert(&cert, &[], &dummy_server_name(), &[], dummy_unix_time())
            .unwrap_err();
        // Just confirms verify_server_cert returns an error rather
        // than panicking on malformed input.
        let _ = format!("{err}");
    }

    /// Cert expired: a `now` one second past `not_after` is rejected
    /// with `CertExpired` before the delegation-sig verify runs.
    ///
    /// The bundle is built with `not_after = 1_900_000_000 + 31_536_000`.
    /// Passing `now = not_after + 1` triggers the expiry check.
    #[test]
    fn expired_cert_is_rejected() {
        let (bundle, gid) = build_default_bundle();
        let not_after: u64 = 1_900_000_000 + 365 * 24 * 60 * 60;
        let past_expiry = UnixTime::since_unix_epoch(std::time::Duration::from_secs(not_after + 1));
        let verifier = HybridCertVerifier::with_owned_mode(gid, TrustMode::TofuOpen);
        let err = verifier
            .verify_server_cert(&bundle.cert, &[], &dummy_server_name(), &[], past_expiry)
            .unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("expired"),
            "expected cert expired rejection, got: {msg}",
        );
    }

    /// The private profile uses the same half-open interval as its delegation.
    #[test]
    fn cert_at_exact_not_after_is_rejected() {
        let (bundle, gid) = build_default_bundle();
        let not_after: u64 = 1_900_000_000 + 365 * 24 * 60 * 60;
        let at_expiry = UnixTime::since_unix_epoch(std::time::Duration::from_secs(not_after));
        let verifier = HybridCertVerifier::with_owned_mode(gid, TrustMode::TofuOpen);
        assert!(matches!(
            verifier.verify_server_cert_inner(&bundle.cert, at_expiry.as_secs()),
            Err(VerifyRejection::CertExpired { .. })
        ));
    }

    /// The standard ML-DSA-44 live proof is mandatory on both
    /// the `ServerCertVerifier` and `ClientCertVerifier` impls
    /// (3-D.3a.2.5: mTLS — both directions implemented).
    #[test]
    fn supported_verify_schemes_are_only_mldsa44() {
        let gid = NetworkGid::new([0u8; 5]);
        let verifier = HybridCertVerifier::with_owned_mode(gid, TrustMode::TofuOpen);
        let server_schemes =
            <HybridCertVerifier as ServerCertVerifier>::supported_verify_schemes(&verifier);
        assert_eq!(server_schemes, vec![SignatureScheme::ML_DSA_44]);
        let client_schemes =
            <HybridCertVerifier as ClientCertVerifier>::supported_verify_schemes(&verifier);
        assert_eq!(client_schemes, vec![SignatureScheme::ML_DSA_44]);
    }

    fn mutated_certificate(
        mutate: impl FnOnce(&mut Certificate),
    ) -> (CertificateDer<'static>, NetworkGid) {
        let (bundle, gid) = build_default_bundle();
        let mut cert = parse_certificate(&bundle.cert).unwrap();
        mutate(&mut cert);
        // Repair only the ordinary self-signature: this models a TLS-key owner,
        // without granting the ability to repair the hybrid identity delegation.
        let key = ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(&[0x33; 32].into());
        cert.signature =
            der::asn1::BitString::from_bytes(&prudent_core::crypto::primitives::sign_mldsa44(
                &key,
                &cert.tbs_certificate.to_der().unwrap(),
            ))
            .unwrap();
        (CertificateDer::from(cert.to_der().unwrap()), gid)
    }

    fn rejected(cert: &CertificateDer<'_>, gid: NetworkGid) -> VerifyRejection {
        HybridCertVerifier::with_owned_mode(gid, TrustMode::TofuOpen)
            .verify_server_cert_inner(cert, dummy_unix_time().as_secs())
            .unwrap_err()
    }

    #[test]
    fn validity_start_is_inclusive_and_future_start_is_rejected() {
        let (bundle, gid) = build_default_bundle();
        let verifier = HybridCertVerifier::with_owned_mode(gid, TrustMode::TofuOpen);
        verifier
            .verify_server_cert_inner(&bundle.cert, 1_900_000_000)
            .unwrap();
        assert!(matches!(
            verifier.verify_server_cert_inner(&bundle.cert, 1_899_999_999),
            Err(VerifyRejection::CertNotYetValid { .. })
        ));
    }

    #[test]
    fn delegated_tls_key_cannot_extend_its_authorized_validity() {
        let (cert, gid) = mutated_certificate(|cert| {
            cert.tbs_certificate.validity.not_after = x509_cert::time::Time::try_from(
                std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(2_000_000_000),
            )
            .unwrap();
        });
        assert!(matches!(
            rejected(&cert, gid),
            VerifyRejection::Delegation(_)
        ));
    }

    #[test]
    fn both_identity_signature_legs_are_required_even_with_valid_outer_signature() {
        use der::Decode as _;
        for classical_leg in [true, false] {
            let (cert, gid) = mutated_certificate(|cert| {
                let ext = cert
                    .tbs_certificate
                    .extensions
                    .as_mut()
                    .unwrap()
                    .iter_mut()
                    .find(|ext| ext.extn_id == OID_PRUDENT_TLS_EXT_KEY_DELEGATION)
                    .unwrap();
                let octets =
                    der::asn1::OctetStringRef::from_der(ext.extn_value.as_bytes()).unwrap();
                let mut envelope = TlsKeyDelegation::decode_envelope(octets.as_bytes()).unwrap();
                if classical_leg {
                    envelope.signature.ed25519[0] ^= 1;
                } else {
                    envelope.signature.mldsa[0] ^= 1;
                }
                ext.extn_value = der::asn1::OctetString::new(
                    der::asn1::OctetStringRef::new(&envelope.encode().unwrap())
                        .unwrap()
                        .to_der()
                        .unwrap(),
                )
                .unwrap();
            });
            assert!(
                matches!(rejected(&cert, gid), VerifyRejection::Delegation(_)),
                "classical leg {classical_leg}"
            );
        }
    }

    #[test]
    fn outer_mldsa_self_signature_is_verified_independently() {
        let (bundle, gid) = build_default_bundle();
        let mut cert = parse_certificate(&bundle.cert).unwrap();
        let mut signature = cert.signature.as_bytes().unwrap().to_vec();
        signature[0] ^= 1;
        cert.signature = der::asn1::BitString::from_bytes(&signature).unwrap();
        assert!(matches!(
            rejected(&CertificateDer::from(cert.to_der().unwrap()), gid),
            VerifyRejection::SelfSignature(_)
        ));
    }

    #[test]
    fn spki_and_certificate_signature_identifiers_require_absent_parameters() {
        let (cert, gid) = mutated_certificate(|cert| {
            cert.tbs_certificate
                .subject_public_key_info
                .algorithm
                .parameters = Some(der::asn1::Any::null());
        });
        assert!(matches!(
            rejected(&cert, gid),
            VerifyRejection::InvalidTlsSpki { .. }
        ));
        let (cert, gid) = mutated_certificate(|cert| {
            cert.signature_algorithm.parameters = Some(der::asn1::Any::null());
        });
        assert!(matches!(
            rejected(&cert, gid),
            VerifyRejection::CertificateProfile("self-signature algorithm")
        ));
    }

    #[test]
    fn duplicate_critical_and_excessive_extensions_are_rejected() {
        let (cert, gid) = mutated_certificate(|cert| {
            let extensions = cert.tbs_certificate.extensions.as_mut().unwrap();
            extensions.push(extensions[0].clone());
        });
        assert!(matches!(
            rejected(&cert, gid),
            VerifyRejection::DuplicateExtension { .. }
        ));
        let (cert, gid) = mutated_certificate(|cert| {
            cert.tbs_certificate.extensions.as_mut().unwrap()[0].critical = true;
        });
        assert!(matches!(
            rejected(&cert, gid),
            VerifyRejection::CertificateProfile(
                "critical extensions unsupported in private profile"
            )
        ));
        let (cert, gid) = mutated_certificate(|cert| {
            let extensions = cert.tbs_certificate.extensions.as_mut().unwrap();
            while extensions.len() <= MAX_CERT_EXTENSIONS {
                extensions.push(extensions[0].clone());
            }
        });
        assert!(matches!(
            rejected(&cert, gid),
            VerifyRejection::ExtensionCount { .. }
        ));
    }

    #[test]
    fn san_is_required_unique_bounded_and_bound_to_l15() {
        let san_oid = der::oid::ObjectIdentifier::new_unwrap("2.5.29.17");
        let (cert, gid) = mutated_certificate(|cert| {
            cert.tbs_certificate
                .extensions
                .as_mut()
                .unwrap()
                .retain(|ext| ext.extn_id != san_oid);
        });
        assert!(matches!(
            rejected(&cert, gid),
            VerifyRejection::CertificateProfile("missing SAN")
        ));
        let (cert, gid) = mutated_certificate(|cert| {
            let ext = cert
                .tbs_certificate
                .extensions
                .as_mut()
                .unwrap()
                .iter_mut()
                .find(|ext| ext.extn_id == san_oid)
                .unwrap();
            let mut value = ext.extn_value.as_bytes().to_vec();
            *value.last_mut().unwrap() ^= 1;
            ext.extn_value = der::asn1::OctetString::new(value).unwrap();
        });
        assert!(matches!(
            rejected(&cert, gid),
            VerifyRejection::CertificateProfile("single L15 IPv6 SAN")
        ));
        let (cert, gid) = mutated_certificate(|cert| {
            let ext = cert
                .tbs_certificate
                .extensions
                .as_mut()
                .unwrap()
                .iter_mut()
                .find(|ext| ext.extn_id == san_oid)
                .unwrap();
            ext.extn_value = der::asn1::OctetString::new(vec![0; MAX_SAN_BYTES + 1]).unwrap();
        });
        assert!(matches!(
            rejected(&cert, gid),
            VerifyRejection::CertificateProfile("SAN budget")
        ));
    }

    #[test]
    fn delegation_extension_budget_is_checked_before_cbor_decode() {
        let (cert, gid) = mutated_certificate(|cert| {
            let ext = cert
                .tbs_certificate
                .extensions
                .as_mut()
                .unwrap()
                .iter_mut()
                .find(|ext| ext.extn_id == OID_PRUDENT_TLS_EXT_KEY_DELEGATION)
                .unwrap();
            ext.extn_value = der::asn1::OctetString::new(
                der::asn1::OctetStringRef::new(&vec![0; MAX_TLS_DELEGATION_ENVELOPE_BYTES + 1])
                    .unwrap()
                    .to_der()
                    .unwrap(),
            )
            .unwrap();
        });
        assert!(matches!(
            rejected(&cert, gid),
            VerifyRejection::ExtensionTooLarge { .. }
        ));
    }

    #[test]
    fn both_public_verifiers_reject_intermediate_chains() {
        let (bundle, gid) = build_default_bundle();
        let verifier = HybridCertVerifier::with_owned_mode(gid, TrustMode::TofuOpen);
        let intermediates = [bundle.cert.clone()];
        assert!(verifier
            .verify_server_cert(
                &bundle.cert,
                &intermediates,
                &dummy_server_name(),
                &[],
                dummy_unix_time()
            )
            .is_err());
        assert!(verifier
            .verify_client_cert(&bundle.cert, &intermediates, dummy_unix_time())
            .is_err());
    }
}

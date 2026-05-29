//! `rustls::client::danger::ServerCertVerifier` impl for the
//! prudent-mesh hybrid cert (Phase 2C.3, ADR-0050).
//!
//! The verifier walks the cert presented by an inter-peer server,
//! reconstructs the L15 binding from the five custom extensions
//! (see [`super::oid`] — non-critical, by deliberate choice
//! documented there), and accepts only when every consistency check
//! holds:
//!
//! 1. **Structure.** All five extensions present at the expected OIDs,
//!    each with the expected length (Ed25519: 32 B, ML-DSA-44: 1312 B,
//!    X25519: 32 B, ML-KEM-768: 1184 B, hybrid delegation: 2484 B).
//! 2. **L15 address binding.** Compute the four-pubkey thumbprint
//!    from the long-term pubkeys in extensions; derive the expected
//!    IPv6 address via [`prudent_core::address::derive_address_rfc4193`]
//!    against the verifier's `NetworkGid`; assert the cert's
//!    SubjectCommonName parses to that exact IPv6 address.
//! 3. **Hybrid delegation.** Reconstruct the delegation signing
//!    input via [`prudent_core::cert::tls_cert_delegation_signing_input`]
//!    over `(tls_ed25519_pub from SPKI, ipv6_address bytes,
//!    not_after_unix_secs)`; verify the
//!    [`prudent_core::crypto::hybrid::HybridSignature44`] in the
//!    delegation extension against the long-term Ed25519+ML-DSA-44
//!    pubkeys (L4 stripping defence in the verify helper).
//!
//! Any drift fails the cert with a discriminated [`VerifyRejection`]
//! variant (L11). The TLS handshake aborts before user data flows.

use std::sync::Arc;

use prudent_core::address::{derive_address_rfc4193, AddressError, Ipv6Address, NetworkGid};
use prudent_core::cert::tls_cert_delegation_signing_input;
use prudent_core::crypto::hybrid::{
    verify_hybrid_44_bytes, HybridSigError, HybridSignature44, HybridVerifyBytesError,
};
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
    HYBRID_DELEGATION_SIG_LEN, OID_PRUDENT_TLS_EXT_HYBRID_DELEGATION_SIG,
    OID_PRUDENT_TLS_EXT_LONG_TERM_ED25519_PUB, OID_PRUDENT_TLS_EXT_LONG_TERM_MLDSA44_PUB,
    OID_PRUDENT_TLS_EXT_LONG_TERM_MLKEM768_PUB, OID_PRUDENT_TLS_EXT_LONG_TERM_X25519_PUB,
};

/// L7 cap on the inbound cert DER. A hybrid prudent-mesh cert is
/// roughly 5.5 KiB; the cap is generous to allow for future small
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
    /// The cert DER exceeded the L7 cap (`MAX_CERT_DER_LEN`).
    #[error("cert DER size {size} exceeds L7 cap {max}")]
    CertTooLarge { size: usize, max: usize },

    /// The cert DER did not parse as X.509.
    #[error("X.509 parse failure: {0}")]
    DerParse(#[from] der::Error),

    /// A required custom extension was missing from the cert.
    #[error("missing prudent-mesh custom extension at OID {oid}")]
    MissingExtension { oid: String },

    /// A custom-extension byte length did not match the expected pin.
    #[error("wrong length for extension at OID {oid}: expected {expected}, got {actual}")]
    WrongExtensionLength {
        oid: String,
        expected: usize,
        actual: usize,
    },

    /// The cert's `SubjectPublicKeyInfo` did not contain the expected
    /// 32-byte Ed25519 raw key.
    #[error("cert SPKI is not a 32-byte Ed25519 key (got {actual} bytes)")]
    InvalidTlsSpki { actual: usize },

    /// The four-pubkey identity → IPv6 derivation failed (a long-term
    /// pubkey extension carried wrong-length bytes).
    #[error("address derive from extensions failed: {0}")]
    AddressDerive(#[from] AddressError),

    /// The cert's SubjectCommonName did not parse to a valid IPv6.
    #[error("cert SubjectCN {cn:?} did not parse as an IPv6 address")]
    SubjectCnNotIpv6 { cn: String },

    /// The cert's SubjectCommonName parsed to an IPv6 but it did not
    /// match the L15-derived expected address (the most security-
    /// relevant rejection — it means the cert is claiming an
    /// identity inconsistent with its embedded four-pubkey set).
    #[error(
        "L15 address mismatch: cert claims SubjectCN {cn}, four-pubkey thumbprint derives {expected}"
    )]
    AddressMismatch { cn: String, expected: String },

    /// The cert was missing a SubjectCommonName entirely.
    #[error("cert has no SubjectCommonName")]
    MissingSubjectCn,

    /// The hybrid delegation signature failed to construct (e.g.,
    /// the bytes in the extension did not decode as
    /// [`HybridSignature44`]).
    #[error("hybrid delegation signature decode failed: {0}")]
    DelegationSigDecode(#[from] HybridSigError),

    /// The hybrid delegation signature did not verify.
    #[error("hybrid delegation signature verify failed: {0}")]
    DelegationSigVerify(#[from] HybridVerifyBytesError),

    /// The cert's `not_after` timestamp is unrepresentable as a
    /// non-negative u64 of seconds since epoch.
    #[error("cert not_after timestamp out of range")]
    NotAfterOutOfRange,

    /// The cert's validity window has passed (`now > not_after`). In
    /// TOFU mode, cert expiry is the primary revocation tool — an
    /// expired cert must be rejected even when its hybrid delegation
    /// signature is still valid.
    #[error("cert expired: not_after {not_after} < now {now} (UNIX seconds)")]
    CertExpired { not_after: u64, now: u64 },

    /// `KeySetBytes::thumbprint()` rejected the four extracted pubkey
    /// byte arrays. In principle unreachable from
    /// `extract_long_term_thumbprint_from_cert` because
    /// `pull_extension` already pins the byte lengths to the canonical
    /// values; surfaced as a discriminated variant rather than
    /// `expect`-panicked per L11.
    #[error("thumbprint compute failed: {0}")]
    ThumbprintCompute(#[from] ThumbprintError),
}

impl From<VerifyRejection> for rustls::Error {
    fn from(rejection: VerifyRejection) -> Self {
        rustls::Error::General(format!("prudent-mesh cert rejected: {rejection}"))
    }
}

impl HybridCertVerifier {
    /// Internal verify path returning the discriminated
    /// [`VerifyRejection`] type. `verify_server_cert` wraps this and
    /// erases the error into `rustls::Error::General`.
    ///
    /// `now_secs` is the current time as UNIX seconds, forwarded from
    /// the rustls `UnixTime` parameter. It is used for the cert-expiry
    /// check (step 5a) before the expensive delegation-sig verify.
    fn verify_server_cert_inner(
        &self,
        end_entity: &CertificateDer<'_>,
        now_secs: u64,
    ) -> Result<(), VerifyRejection> {
        // L7 — cap the cert DER before any allocation-heavy parse.
        if end_entity.as_ref().len() > MAX_CERT_DER_LEN {
            return Err(VerifyRejection::CertTooLarge {
                size: end_entity.as_ref().len(),
                max: MAX_CERT_DER_LEN,
            });
        }

        // 1. Parse the X.509 DER.
        use der::Decode;
        let cert = Certificate::from_der(end_entity.as_ref())?;

        // 2. Extract the SPKI (must be a 32-byte raw Ed25519).
        let tls_ed25519_pub: [u8; ED25519_PUBKEY_LEN] = {
            let spki_bytes = cert
                .tbs_certificate
                .subject_public_key_info
                .subject_public_key
                .as_bytes()
                .ok_or(VerifyRejection::InvalidTlsSpki { actual: 0 })?;
            if spki_bytes.len() != ED25519_PUBKEY_LEN {
                return Err(VerifyRejection::InvalidTlsSpki {
                    actual: spki_bytes.len(),
                });
            }
            let mut out = [0u8; ED25519_PUBKEY_LEN];
            out.copy_from_slice(spki_bytes);
            out
        };

        // 3. Extract the five custom extensions.
        let extensions = cert.tbs_certificate.extensions.as_ref().ok_or_else(|| {
            VerifyRejection::MissingExtension {
                oid: "<no extensions>".into(),
            }
        })?;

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
        let delegation_bytes = pull_extension(
            extensions,
            &OID_PRUDENT_TLS_EXT_HYBRID_DELEGATION_SIG,
            HYBRID_DELEGATION_SIG_LEN,
        )?;

        // 4. L15 — reconstruct the four-pubkey identity, derive
        //    expected IPv6, compare against cert SubjectCN.
        let mut ed_arr = [0u8; ED25519_PUBKEY_LEN];
        ed_arr.copy_from_slice(&ed_bytes);
        let mut x_arr = [0u8; X25519_PUBKEY_LEN];
        x_arr.copy_from_slice(&x_bytes);
        let keyset_bytes = KeySetBytes {
            ed25519: ed_arr,
            mldsa: mldsa_bytes,
            x25519: x_arr,
            mlkem: mlkem_bytes,
        };
        let expected_address: Ipv6Address =
            derive_address_rfc4193(self.network_gid, &keyset_bytes)?;

        let cn = pull_subject_common_name(&cert)?;
        let cn_parsed: std::net::Ipv6Addr = cn
            .parse()
            .map_err(|_| VerifyRejection::SubjectCnNotIpv6 { cn: cn.clone() })?;
        if cn_parsed.octets() != expected_address.0 {
            return Err(VerifyRejection::AddressMismatch {
                cn: cn.clone(),
                expected: std::net::Ipv6Addr::from(expected_address.0).to_string(),
            });
        }

        // 5a. Expiry check — before the expensive delegation-sig verify.
        //     In TOFU mode, cert expiry is the primary revocation tool:
        //     an expired cert MUST be rejected even though its hybrid
        //     delegation signature remains cryptographically valid.
        let not_after_unix = cert
            .tbs_certificate
            .validity
            .not_after
            .to_unix_duration()
            .as_secs();
        if now_secs > not_after_unix {
            return Err(VerifyRejection::CertExpired {
                not_after: not_after_unix,
                now: now_secs,
            });
        }

        // 5b. Hybrid delegation signature verify (L4 — both legs).
        let mut ed_sig = [0u8; 64];
        ed_sig.copy_from_slice(&delegation_bytes[..64]);
        let mldsa_sig = delegation_bytes[64..].to_vec();
        let delegation = HybridSignature44::new(ed_sig, mldsa_sig)?;

        let signing_input = tls_cert_delegation_signing_input(
            &tls_ed25519_pub,
            &expected_address.0,
            not_after_unix,
        );
        verify_hybrid_44_bytes(
            &keyset_bytes.ed25519,
            &keyset_bytes.mldsa,
            &signing_input,
            &delegation,
        )?;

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
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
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
        // Delegate to the rustls helper: it verifies `dss` against the
        // cert's SPKI using the supplied CryptoProvider's TLS-1.3
        // signature schemes. SPKI is the dedicated TLS Ed25519 key
        // (per ADR-0050); the long-term Ed25519 is not consulted at
        // this layer, so L25 is preserved.
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        // The dedicated TLS Ed25519 key in SPKI signs the TLS 1.3
        // CertificateVerify with `ed25519` only.
        vec![SignatureScheme::ED25519]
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
        _intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        // Identical validation to `verify_server_cert`: same hybrid
        // cert structure, same L15 binding, same delegation-sig
        // verify, same trust-mode gate.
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
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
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
    use der::Decode as _;

    if cert.as_ref().len() > MAX_CERT_DER_LEN {
        return Err(VerifyRejection::CertTooLarge {
            size: cert.as_ref().len(),
            max: MAX_CERT_DER_LEN,
        });
    }

    let parsed = Certificate::from_der(cert.as_ref())?;
    let extensions = parsed.tbs_certificate.extensions.as_ref().ok_or_else(|| {
        VerifyRejection::MissingExtension {
            oid: "<no extensions>".into(),
        }
    })?;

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
/// encoding — i.e., `04 LL <raw bytes>`. We hand-decode that.
fn pull_extension(
    extensions: &[x509_cert::ext::Extension],
    target_oid: &der::oid::ObjectIdentifier,
    expected_len: usize,
) -> Result<Vec<u8>, VerifyRejection> {
    let mut found = None;
    for ext in extensions {
        if &ext.extn_id == target_oid {
            found = Some(ext);
            break;
        }
    }
    let ext = found.ok_or_else(|| VerifyRejection::MissingExtension {
        oid: target_oid.to_string(),
    })?;

    let inner = ext.extn_value.as_bytes();
    let raw =
        strip_octet_string_wrapper(inner).ok_or_else(|| VerifyRejection::WrongExtensionLength {
            oid: target_oid.to_string(),
            expected: expected_len,
            actual: inner.len(),
        })?;
    if raw.len() != expected_len {
        return Err(VerifyRejection::WrongExtensionLength {
            oid: target_oid.to_string(),
            expected: expected_len,
            actual: raw.len(),
        });
    }
    Ok(raw.to_vec())
}

/// Strip the leading `04 LL` OCTET STRING DER wrapper and return the
/// inner bytes. Returns `None` on malformed input.
///
/// Supports short-form (`< 128`), 1-byte long-form (`0x81 LL`),
/// 2-byte long-form (`0x82 LH LL`), and 3-byte long-form
/// (`0x83 LH LM LL`). The largest prudent-mesh extension (2484-byte
/// delegation sig) needs 2-byte long-form; 3-byte is reserve for any
/// future extension up to ~16 MiB.
fn strip_octet_string_wrapper(bytes: &[u8]) -> Option<&[u8]> {
    if bytes.first().copied()? != 0x04 {
        return None;
    }
    let (start, len) = match bytes.get(1).copied()? {
        l if l < 0x80 => (2, l as usize),
        0x81 => (3, *bytes.get(2)? as usize),
        0x82 => (
            4,
            ((*bytes.get(2)? as usize) << 8) | (*bytes.get(3)? as usize),
        ),
        0x83 => (
            5,
            ((*bytes.get(2)? as usize) << 16)
                | ((*bytes.get(3)? as usize) << 8)
                | (*bytes.get(4)? as usize),
        ),
        _ => return None,
    };
    let inner = bytes.get(start..start + len)?;
    Some(inner)
}

/// Find the SubjectCommonName attribute in the cert's Subject DN.
fn pull_subject_common_name(cert: &Certificate) -> Result<String, VerifyRejection> {
    use der::asn1::Utf8StringRef;
    use der::oid::db::rfc4519::COMMON_NAME;

    for rdn in cert.tbs_certificate.subject.0.iter() {
        for atv in rdn.0.iter() {
            if atv.oid == COMMON_NAME {
                // CN can be encoded as UTF8String / PrintableString.
                if let Ok(s) = atv.value.decode_as::<Utf8StringRef<'_>>() {
                    return Ok(s.as_str().to_string());
                }
                if let Ok(s) = atv.value.decode_as::<der::asn1::PrintableStringRef<'_>>() {
                    return Ok(s.as_str().to_string());
                }
            }
        }
    }
    Err(VerifyRejection::MissingSubjectCn)
}

// Helper retained for the `aws_lc_rs` re-export inside `provider_hybrid_only`.
#[allow(dead_code)]
fn _re_export_provider() -> Arc<CryptoProvider> {
    super::provider_hybrid_only()
}

#[cfg(all(test, not(madsim)))]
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
            tls_ed25519_seed: [0x33; 32],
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

        // BER OID encoding of `1.3.6.1.4.1.99999.1.1.5` with the
        // ASN.1 OID tag + length prefix:
        // `06 0b 2b 06 01 04 01 86 8d 1f 01 01 05`. We search for the
        // 13-byte sequence in the cert DER — unambiguous, since
        // 99999 only appears in our OID arc.
        let needle: &[u8] = &[
            0x06, 0x0b, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x86, 0x8d, 0x1f, 0x01, 0x01, 0x05,
        ];
        let mut tampered = bundle.cert.as_ref().to_vec();
        let idx = tampered
            .windows(needle.len())
            .position(|w| w == needle)
            .expect("delegation OID needle present in cert DER");

        // After the OID + the X.509 outer OCTET STRING wrapper + our
        // inner OCTET STRING tag (`04 82 LH LL`), the payload starts.
        // Skip forward a generous amount and flip a byte that lies
        // safely inside the ML-DSA-44 signature region (the largest
        // portion of the delegation payload).
        let tamper_at = idx + needle.len() + 64 + 1000;
        assert!(
            tamper_at < tampered.len(),
            "tamper position outside cert bounds — needle search misaligned",
        );
        tampered[tamper_at] ^= 0xFF;
        let tampered_cert = CertificateDer::from(tampered);

        let verifier = HybridCertVerifier::with_owned_mode(gid, TrustMode::TofuOpen);
        let result = verifier.verify_server_cert(
            &tampered_cert,
            &[],
            &dummy_server_name(),
            &[],
            dummy_unix_time(),
        );
        assert!(
            result.is_err(),
            "tampering inside the hybrid delegation signature must break verify",
        );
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

    /// Cert at exactly `not_after` is still valid (`now == not_after`
    /// is NOT expired — X.509 validity is inclusive on both bounds).
    #[test]
    fn cert_at_exact_not_after_is_valid() {
        let (bundle, gid) = build_default_bundle();
        let not_after: u64 = 1_900_000_000 + 365 * 24 * 60 * 60;
        let at_expiry = UnixTime::since_unix_epoch(std::time::Duration::from_secs(not_after));
        let verifier = HybridCertVerifier::with_owned_mode(gid, TrustMode::TofuOpen);
        verifier
            .verify_server_cert(&bundle.cert, &[], &dummy_server_name(), &[], at_expiry)
            .expect("cert at exact not_after boundary must still be valid");
    }

    /// Sanity: `supported_verify_schemes` includes ED25519 on both
    /// the `ServerCertVerifier` and `ClientCertVerifier` impls
    /// (3-D.3a.2.5: mTLS — both directions implemented).
    #[test]
    fn supported_verify_schemes_includes_ed25519() {
        let gid = NetworkGid::new([0u8; 5]);
        let verifier = HybridCertVerifier::with_owned_mode(gid, TrustMode::TofuOpen);
        let server_schemes =
            <HybridCertVerifier as ServerCertVerifier>::supported_verify_schemes(&verifier);
        assert!(server_schemes.contains(&SignatureScheme::ED25519));
        let client_schemes =
            <HybridCertVerifier as ClientCertVerifier>::supported_verify_schemes(&verifier);
        assert!(client_schemes.contains(&SignatureScheme::ED25519));
    }
}

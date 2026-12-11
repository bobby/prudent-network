//! Deterministic ML-DSA TLS certificates with hybrid COSE identity delegation.
//! Dedicated TLS keys never replace or reuse the long-term identity keys.
use super::{oid::*, verifier::MAX_CERT_DER_LEN};
use der::Encode as _;
use ml_dsa::{Keypair as _, MlDsa44, SigningKey};
use prudent_core::{
    address::{Ipv6Address, NetworkGid},
    cert::{TlsDelegationError, TlsKeyDelegation, MAX_TLS_DELEGATION_ENVELOPE_BYTES},
    codec::{
        cose::{EnvelopeError, HybridEnvelope44},
        CosePurpose,
    },
    crypto::primitives::sign_mldsa44,
    identity::{KeySetBytes, KeySetTyped, SecretKeyBundle, MLDSA44_PUBKEY_LEN},
};
use rcgen::{
    CertificateParams, CustomExtension, DistinguishedName, DnType, PublicKeyData, SanType,
    SerialNumber, SignatureAlgorithm, PKCS_ML_DSA_44,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use thiserror::Error;
use time::OffsetDateTime;
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// All nondeterministic material is supplied by the caller. Seed bytes are
/// zeroized on every return path, including construction failures (L10/L26).
#[derive(ZeroizeOnDrop)]
pub struct HybridCertParams {
    pub not_before_unix_secs: u64,
    pub not_after_unix_secs: u64,
    pub serial_number: [u8; 20],
    pub tls_mldsa_seed: [u8; 32],
}
impl std::fmt::Debug for HybridCertParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HybridCertParams")
            .field("not_before_unix_secs", &self.not_before_unix_secs)
            .field("not_after_unix_secs", &self.not_after_unix_secs)
            .field("tls_mldsa_seed", &"<redacted>")
            .finish_non_exhaustive()
    }
}
#[derive(Debug)]
pub struct HybridCertBundle {
    pub cert: CertificateDer<'static>,
    pub tls_private_key: Zeroizing<PrivateKeyDer<'static>>,
    pub ipv6_address: Ipv6Address,
    pub tls_mldsa_pub: [u8; MLDSA44_PUBKEY_LEN],
}
#[derive(Debug, Error)]
pub enum CertBuildError {
    #[error(transparent)]
    Delegation(#[from] TlsDelegationError),
    #[error(transparent)]
    Envelope(#[from] EnvelopeError),
    #[error("rcgen build failed: {0}")]
    Rcgen(#[from] rcgen::Error),
    #[error("X.509 DER encoding failed: {0}")]
    Der(#[from] der::Error),
    #[error("invalid certificate timestamp")]
    InvalidTimestamp,
    #[error("TLS private/public-key encoding failed: {0}")]
    KeyEncoding(String),
    #[error("certificate has {actual} bytes, exceeding {MAX_CERT_DER_LEN}")]
    CertificateTooLarge { actual: usize },
    #[error("extension has {actual} bytes, exceeding {MAX_TLS_DELEGATION_ENVELOPE_BYTES}")]
    ExtensionTooLarge { actual: usize },
}

/// rcgen's standard signing interface; deterministic pure FIPS 204 signing.
/// The same key is loaded by the stock rustls provider for CertificateVerify.
#[derive(ZeroizeOnDrop)]
struct TlsSigningKey {
    secret: SigningKey<MlDsa44>,
    public: [u8; MLDSA44_PUBKEY_LEN],
}
impl PublicKeyData for TlsSigningKey {
    fn der_bytes(&self) -> &[u8] {
        &self.public
    }
    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ML_DSA_44
    }
}
impl rcgen::SigningKey for TlsSigningKey {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        if message.len() > MAX_CERT_DER_LEN {
            return Err(rcgen::Error::RemoteKeyError);
        }
        Ok(sign_mldsa44(&self.secret, message))
    }
}

/// Construct the single ML-DSA certificate profile. No classical/legacy path.
/// Dedicated-key rotation preserves the full long-term identity and address.
pub fn build_self_signed_hybrid_cert(
    long_term_keyset: &KeySetTyped,
    long_term_secrets: &SecretKeyBundle,
    gid: NetworkGid,
    params: HybridCertParams,
) -> Result<HybridCertBundle, CertBuildError> {
    use ml_dsa::pkcs8::EncodePrivateKey as _;
    let seed: Zeroizing<ml_dsa::Seed> = Zeroizing::new(params.tls_mldsa_seed.into());
    let secret = SigningKey::<MlDsa44>::from_seed(&seed);
    let public = secret
        .verifying_key()
        .encode()
        .as_slice()
        .try_into()
        .map_err(|_| CertBuildError::KeyEncoding("ML-DSA-44 public-key length".into()))?;
    let signer = TlsSigningKey { secret, public };
    let identity = KeySetBytes::from(long_term_keyset);
    let delegation = TlsKeyDelegation::for_identity(
        &identity,
        gid,
        public,
        params.not_before_unix_secs,
        params.not_after_unix_secs,
    )?;
    let signed = HybridEnvelope44::sign(
        delegation.encode_payload(),
        CosePurpose::TlsKeyDelegation,
        &long_term_secrets.ed25519,
        &long_term_secrets.mldsa,
    )?
    .encode()?;
    let address = delegation.address();
    let mut name = DistinguishedName::new();
    name.push(
        DnType::CommonName,
        std::net::Ipv6Addr::from(address.0).to_string(),
    );
    let mut certificate = CertificateParams::default();
    certificate.distinguished_name = name;
    certificate.subject_alt_names =
        vec![SanType::IpAddress(std::net::IpAddr::V6(address.0.into()))];
    certificate.not_before = OffsetDateTime::from_unix_timestamp(
        i64::try_from(params.not_before_unix_secs).map_err(|_| CertBuildError::InvalidTimestamp)?,
    )
    .map_err(|_| CertBuildError::InvalidTimestamp)?;
    certificate.not_after = OffsetDateTime::from_unix_timestamp(
        i64::try_from(params.not_after_unix_secs).map_err(|_| CertBuildError::InvalidTimestamp)?,
    )
    .map_err(|_| CertBuildError::InvalidTimestamp)?;
    certificate.serial_number = Some(SerialNumber::from_slice(&params.serial_number));
    certificate.custom_extensions = vec![
        extension(
            &OID_PRUDENT_TLS_EXT_LONG_TERM_ED25519_PUB,
            &identity.ed25519,
        )?,
        extension(&OID_PRUDENT_TLS_EXT_LONG_TERM_MLDSA44_PUB, &identity.mldsa)?,
        extension(&OID_PRUDENT_TLS_EXT_LONG_TERM_X25519_PUB, &identity.x25519)?,
        extension(&OID_PRUDENT_TLS_EXT_LONG_TERM_MLKEM768_PUB, &identity.mlkem)?,
        extension(&OID_PRUDENT_TLS_EXT_KEY_DELEGATION, &signed)?,
    ];
    let certificate = certificate.self_signed(&signer)?;
    let cert = certificate.der().clone();
    if cert.len() > MAX_CERT_DER_LEN {
        return Err(CertBuildError::CertificateTooLarge { actual: cert.len() });
    }
    // SecretDocument and the final managed DER both zeroize on drop. No
    // unprotected serialized key is kept in the returned certificate bundle.
    let document = signer
        .secret
        .to_pkcs8_der()
        .map_err(|e| CertBuildError::KeyEncoding(e.to_string()))?;
    let tls_private_key = Zeroizing::new(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        document.as_bytes().to_vec(),
    )));
    Ok(HybridCertBundle {
        cert,
        tls_private_key,
        ipv6_address: address,
        tls_mldsa_pub: public,
    })
}
fn extension(
    oid: &der::oid::ObjectIdentifier,
    bytes: &[u8],
) -> Result<CustomExtension, CertBuildError> {
    if bytes.len() > MAX_TLS_DELEGATION_ENVELOPE_BYTES {
        return Err(CertBuildError::ExtensionTooLarge {
            actual: bytes.len(),
        });
    }
    let arcs: Vec<u64> = oid.arcs().map(u64::from).collect();
    let content = der::asn1::OctetStringRef::new(bytes)?.to_der()?;
    Ok(CustomExtension::from_oid_content(&arcs, content))
}
impl HybridCertBundle {
    pub fn ipv6_address_as_server_name(&self) -> rustls::pki_types::ServerName<'static> {
        rustls::pki_types::ServerName::IpAddress(
            std::net::IpAddr::V6(self.ipv6_address.0.into()).into(),
        )
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use prudent_core::identity::derive_keyset_from_seed;
    fn build(identity: u8, tls: u8) -> HybridCertBundle {
        let (keys, secret) = derive_keyset_from_seed([identity; 32]);
        build_self_signed_hybrid_cert(
            &keys,
            &secret,
            NetworkGid([0xAB, 0xCD, 0xEF, 1, 2]),
            HybridCertParams {
                not_before_unix_secs: 1_600_000_000,
                not_after_unix_secs: 4_102_444_800,
                serial_number: [0x77; 20],
                tls_mldsa_seed: [tls; 32],
            },
        )
        .unwrap()
    }
    #[test]
    fn deterministic_certificate_stays_within_receiver_budget() {
        let first = build(0x42, 0x33);
        let second = build(0x42, 0x33);
        assert_eq!(first.cert.as_ref(), second.cert.as_ref());
        assert!((9_000..MAX_CERT_DER_LEN).contains(&first.cert.len()));
    }
    #[test]
    fn tls_rotation_preserves_identity_address_but_changes_dedicated_key() {
        let first = build(0x42, 0x11);
        let rotated = build(0x42, 0x22);
        assert_eq!(first.ipv6_address, rotated.ipv6_address);
        assert_ne!(first.tls_mldsa_pub, rotated.tls_mldsa_pub);
        assert_ne!(first.ipv6_address, build(0x43, 0x11).ipv6_address);
        assert_eq!(&first.ipv6_address.0[..6], &[0xFD, 0xAB, 0xCD, 0xEF, 1, 2]);
    }
    #[test]
    fn seed_debug_output_is_redacted() {
        let params = HybridCertParams {
            not_before_unix_secs: 0,
            not_after_unix_secs: 1,
            serial_number: [0; 20],
            tls_mldsa_seed: [0x5A; 32],
        };
        let debug = format!("{params:?}");
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("90, 90"));
    }
}

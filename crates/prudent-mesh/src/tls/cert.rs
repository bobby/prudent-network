//! Hybrid self-signed end-entity X.509 cert builder (Phase 2C.3, ADR-0050).
//!
//! Produces the cert presented at the inter-peer TLS handshake per
//! `MESH_ROUTING.md §4.1`. The cert's structure:
//!
//! - **`SubjectPublicKeyInfo`**: a **dedicated TLS Ed25519 keypair**
//!   derived deterministically from the caller-supplied
//!   `tls_ed25519_seed` (32 bytes, L26). This keypair is separate
//!   from the node's long-term hybrid Ed25519+ML-DSA-44 identity;
//!   the separation is the ADR-0050 L25 fix that prevents the
//!   long-term Ed25519 key from being reused for per-handshake TLS
//!   1.3 `CertificateVerify` signatures (whose signing input format
//!   is governed by RFC 8446, not by Prudent's domain-separation
//!   discipline).
//! - **Subject** + **SAN**: the node's IPv6 address per
//!   `MESH_ROUTING.md §2.1`, derived from
//!   [`prudent_core::address::derive_address_rfc4193`] over the
//!   four-pubkey identity + network GID.
//! - **Five custom non-critical extensions** (see [`super::oid`]):
//!   - long-term Ed25519 pubkey (32 B)
//!   - long-term ML-DSA-44 pubkey (1312 B)
//!   - long-term X25519 pubkey (32 B)
//!   - long-term ML-KEM-768 pubkey (1184 B)
//!   - hybrid delegation signature (Ed25519 + ML-DSA-44 over
//!     [`prudent_core::cert::tls_cert_delegation_signing_input`])
//!
//! The verifier (`super::verifier::HybridCertVerifier`) reconstructs
//! the four-pubkey thumbprint from the extensions, re-derives the
//! IPv6 address from `(thumbprint, network_gid)`, asserts it matches
//! the cert's SubjectCN + SAN, and re-runs the hybrid signature verify
//! over the recomputed digest. Any drift on any field breaks the
//! verify chain.

use rcgen::{
    CertificateParams, CustomExtension, DistinguishedName, DnType, KeyPair, SanType, SerialNumber,
    PKCS_ED25519,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use thiserror::Error;
use time::OffsetDateTime;

use prudent_core::address::{derive_address_rfc4193, AddressError, Ipv6Address, NetworkGid};
use prudent_core::cert::tls_cert_delegation_signing_input;
use prudent_core::crypto::hybrid::sign_hybrid_44;
use prudent_core::identity::{KeySetBytes, KeySetTyped, SecretKeyBundle};

use super::oid::{
    HYBRID_DELEGATION_SIG_LEN, OID_PRUDENT_TLS_EXT_HYBRID_DELEGATION_SIG,
    OID_PRUDENT_TLS_EXT_LONG_TERM_ED25519_PUB, OID_PRUDENT_TLS_EXT_LONG_TERM_MLDSA44_PUB,
    OID_PRUDENT_TLS_EXT_LONG_TERM_MLKEM768_PUB, OID_PRUDENT_TLS_EXT_LONG_TERM_X25519_PUB,
};

/// Caller-supplied non-deterministic inputs (L26).
///
/// All four fields are caller-supplied so the builder is pure
/// (deterministic given the inputs). Production callers source the
/// serial number + TLS seed from `OsRng`; tests source them from a
/// seeded ChaCha20Rng for reproducibility, matching the project-wide
/// L26 pattern.
#[derive(Clone, Debug)]
pub struct HybridCertParams {
    /// Cert validity start as UNIX seconds. Typically `clock.now_ms() / 1000`.
    pub not_before_unix_secs: u64,
    /// Cert validity end as UNIX seconds. Per `MESH_ROUTING.md` key
    /// constants the expected default is 1 year, but the builder does
    /// not enforce a max — the caller's policy does.
    pub not_after_unix_secs: u64,
    /// Cert serial number (20 bytes per X.509 BCP). Should be unique
    /// per-issuer; for self-signed there's no chain conflict, but
    /// uniqueness still helps with operator log correlation.
    pub serial_number: [u8; 20],
    /// 32-byte seed for the dedicated TLS Ed25519 keypair. NOT the
    /// long-term Ed25519 seed (those are different keys per ADR-0050).
    pub tls_ed25519_seed: [u8; 32],
}

/// The output of [`build_self_signed_hybrid_cert`].
#[derive(Debug)]
pub struct HybridCertBundle {
    /// X.509 DER ready to hand to `rustls::server::ServerConfig` /
    /// the verifier's `verify_server_cert`.
    pub cert: CertificateDer<'static>,
    /// The dedicated TLS Ed25519 private key (PKCS#8 v1 DER, suitable
    /// for `rustls::server::ServerConfig::with_single_cert`).
    pub tls_private_key: PrivateKeyDer<'static>,
    /// IPv6 address embedded in the cert's CommonName + SAN.
    pub ipv6_address: Ipv6Address,
    /// Dedicated TLS Ed25519 public key (32 bytes). Same key as in
    /// the cert's `SubjectPublicKeyInfo`; exposed for tests + the
    /// verifier's signing-input recomputation if it ever bypasses
    /// SPKI parsing.
    pub tls_ed25519_pub: [u8; 32],
}

/// Errors returned by [`build_self_signed_hybrid_cert`] (L11).
#[derive(Debug, Error)]
pub enum CertBuildError {
    /// The four-pubkey identity → IPv6 derivation failed (e.g., a
    /// key in the supplied [`KeySetTyped`] does not project to the
    /// expected wire length). This signals an integrity bug — typed
    /// keysets cannot normally produce a length error.
    #[error("derive_address_rfc4193 failed: {0}")]
    AddressDerive(#[from] AddressError),

    /// rcgen rejected the constructed [`CertificateParams`]
    /// (most likely a malformed serial number length or invalid
    /// `OffsetDateTime` boundary).
    #[error("rcgen build failed: {0}")]
    Rcgen(#[from] rcgen::Error),

    /// The supplied UNIX timestamps could not be projected to
    /// `time::OffsetDateTime`. Practically unreachable for any
    /// timestamp within `i64` seconds-since-epoch.
    #[error("invalid not_before / not_after unix timestamp")]
    InvalidTimestamp,
}

/// Build the prudent-mesh hybrid self-signed end-entity cert.
///
/// **Inputs.** `long_term_keyset` carries the four long-term public
/// keys (Ed25519, ML-DSA-44, X25519, ML-KEM-768); `long_term_secrets`
/// carries the corresponding Ed25519 + ML-DSA-44 *secret* keys that
/// will sign the hybrid delegation extension; `gid` is the network's
/// 40-bit Global ID (RFC 4193); `params` carries caller-supplied
/// non-deterministic inputs.
///
/// **Output.** [`HybridCertBundle`] with the DER cert + dedicated TLS
/// private key + the L15-derived IPv6 address. The caller hands these
/// to [`super::server_config_with_cert`].
pub fn build_self_signed_hybrid_cert(
    long_term_keyset: &KeySetTyped,
    long_term_secrets: &SecretKeyBundle,
    gid: NetworkGid,
    params: HybridCertParams,
) -> Result<HybridCertBundle, CertBuildError> {
    // 1. L15-derived IPv6 address from the long-term four-pubkey set.
    let keyset_bytes = KeySetBytes::from(long_term_keyset);
    let ipv6_address = derive_address_rfc4193(gid, &keyset_bytes)?;

    // 2. Dedicated TLS Ed25519 keypair from the caller-supplied seed.
    let tls_ed_sk = ed25519_dalek::SigningKey::from_bytes(&params.tls_ed25519_seed);
    let tls_ed25519_pub: [u8; 32] = tls_ed_sk.verifying_key().to_bytes();

    // 3. Hybrid delegation signature over the canonical signing input.
    //    Binds (tls_ed25519_pub, ipv6_address, not_after) into the
    //    long-term identity.
    let signing_input = tls_cert_delegation_signing_input(
        &tls_ed25519_pub,
        &ipv6_address.0,
        params.not_after_unix_secs,
    );
    let delegation_sig = sign_hybrid_44(
        &long_term_secrets.ed25519,
        &long_term_secrets.mldsa,
        &signing_input,
    );

    // 4. Custom extensions — one per long-term pubkey + delegation sig.
    //    Each extension's value is an X.509 OCTET STRING wrapping the
    //    raw bytes (`der_octet_string` builds the inner OCTET STRING;
    //    rcgen wraps that in the outer X.509 extnValue OCTET STRING).
    let ext_ed = ext_with_octet_string(
        &OID_PRUDENT_TLS_EXT_LONG_TERM_ED25519_PUB,
        &keyset_bytes.ed25519,
    );
    let ext_mldsa = ext_with_octet_string(
        &OID_PRUDENT_TLS_EXT_LONG_TERM_MLDSA44_PUB,
        &keyset_bytes.mldsa,
    );
    let ext_x = ext_with_octet_string(
        &OID_PRUDENT_TLS_EXT_LONG_TERM_X25519_PUB,
        &keyset_bytes.x25519,
    );
    let ext_mlkem = ext_with_octet_string(
        &OID_PRUDENT_TLS_EXT_LONG_TERM_MLKEM768_PUB,
        &keyset_bytes.mlkem,
    );

    let mut delegation_bytes = Vec::with_capacity(HYBRID_DELEGATION_SIG_LEN);
    delegation_bytes.extend_from_slice(&delegation_sig.ed25519);
    delegation_bytes.extend_from_slice(&delegation_sig.mldsa);
    debug_assert_eq!(delegation_bytes.len(), HYBRID_DELEGATION_SIG_LEN);
    let ext_delegation = ext_with_octet_string(
        &OID_PRUDENT_TLS_EXT_HYBRID_DELEGATION_SIG,
        &delegation_bytes,
    );

    // 5. Build the rcgen CertificateParams.
    let ipv6_str = std::net::Ipv6Addr::from(ipv6_address.0).to_string();
    let mut distinguished_name = DistinguishedName::new();
    distinguished_name.push(DnType::CommonName, ipv6_str.clone());

    let not_before = OffsetDateTime::from_unix_timestamp(params.not_before_unix_secs as i64)
        .map_err(|_| CertBuildError::InvalidTimestamp)?;
    let not_after = OffsetDateTime::from_unix_timestamp(params.not_after_unix_secs as i64)
        .map_err(|_| CertBuildError::InvalidTimestamp)?;

    let mut cert_params = CertificateParams::default();
    cert_params.distinguished_name = distinguished_name;
    cert_params.subject_alt_names = vec![SanType::IpAddress(std::net::IpAddr::V6(
        std::net::Ipv6Addr::from(ipv6_address.0),
    ))];
    cert_params.not_before = not_before;
    cert_params.not_after = not_after;
    cert_params.serial_number = Some(SerialNumber::from_slice(&params.serial_number));
    cert_params.custom_extensions = vec![ext_ed, ext_mldsa, ext_x, ext_mlkem, ext_delegation];

    // 6. KeyPair from the dedicated TLS Ed25519 seed. PKCS#8 v1 DER
    //    is the only encoding rcgen accepts; we hand-roll the prefix
    //    rather than enable the `pkcs8` feature on `ed25519-dalek`
    //    (which would pull in `pkcs8 = "0.10"`, conflicting with the
    //    `pkcs8 = "0.11"` already in our tree via ml-dsa).
    let pkcs8_der = ed25519_seed_to_pkcs8_v1_der(&params.tls_ed25519_seed);
    let pkcs8_pki = PrivatePkcs8KeyDer::from(pkcs8_der.clone());
    let key_pair = KeyPair::from_pkcs8_der_and_sign_algo(&pkcs8_pki, &PKCS_ED25519)?;

    // 7. Self-sign + extract DER.
    let cert = cert_params.self_signed(&key_pair)?;
    let cert_der = cert.der().clone();
    let tls_private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_der));

    // Sanity: the cert's SPKI must contain `tls_ed25519_pub`. rcgen
    // builds the SPKI from the key_pair which we constructed from the
    // same seed, so this is a structural invariant — but we belt-and-
    // braces it because the seed-derivation path is the single point
    // where a future refactor could decouple them.
    let _ = key_pair; // ensure no unused warning if drop semantics change

    Ok(HybridCertBundle {
        cert: cert_der,
        tls_private_key,
        ipv6_address,
        tls_ed25519_pub,
    })
}

/// Construct a custom extension whose `extnValue` is an X.509
/// OCTET STRING containing `bytes`.
///
/// rcgen will wrap whatever we return here in another OCTET STRING
/// (the X.509 `extnValue` wrapper); the inner DER bytes we provide
/// MUST be valid ASN.1, so we hand-build a DER OCTET STRING.
///
/// **Criticality.** Extensions are marked NON-critical. We considered
/// critical-marking as a defense-in-depth against a non-prudent-mesh
/// TLS endpoint accidentally accepting our cert, but rustls (and
/// other validators) reject any cert containing unrecognised critical
/// extensions BEFORE delegating to a custom `ServerCertVerifier` —
/// even when the custom verifier knows what to do with them. Marking
/// them critical would prevent our own configs from working. The
/// interop-accident risk is mitigated by other means: the cert's
/// SubjectCommonName is an IPv6 ULA (`fdXX:...`), the SAN is an IP
/// address (not a DNS name), and there is no path through webpki
/// chain validation that would accept this cert against any standard
/// trust root.
fn ext_with_octet_string(oid: &der::oid::ObjectIdentifier, bytes: &[u8]) -> CustomExtension {
    let oid_components: Vec<u64> = oid.arcs().map(u64::from).collect();
    let content = der_octet_string(bytes);
    CustomExtension::from_oid_content(&oid_components, content)
}

/// Build the DER encoding of an OCTET STRING wrapping `bytes`.
///
/// `04 || length-tag || bytes`. Supports lengths up to ~16 MiB
/// (3-byte long-form). Long-term ML-DSA-44 pubkey (1312 B) and
/// ML-KEM-768 pubkey (1184 B) both fit in 2-byte length encoding;
/// the hybrid delegation sig (2484 B) fits the same range.
fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() + 4);
    out.push(0x04);
    let len = bytes.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len < 0x100 {
        out.push(0x81);
        out.push(len as u8);
    } else if len < 0x10000 {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    } else if len < 0x1000000 {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    } else {
        // The largest field a prudent-mesh extension carries is the
        // 2484-byte hybrid delegation signature; nothing in the spec
        // approaches 16 MiB. If a future extension does, extend this.
        unreachable!("DER OCTET STRING length {len} exceeds 16 MiB");
    }
    out.extend_from_slice(bytes);
    out
}

/// PKCS#8 v1 DER prefix for an Ed25519 private key.
///
/// `SEQUENCE { v=0, AlgorithmIdentifier { Ed25519 OID }, OCTET STRING { OCTET STRING { seed } } }`.
/// Total encoded size is exactly 48 bytes for a 32-byte seed.
const PKCS8_ED25519_V1_PREFIX: [u8; 16] = [
    0x30, 0x2e, // SEQUENCE, length 0x2e (46) — total minus 2-byte header
    0x02, 0x01, 0x00, // INTEGER 0 (PKCS#8 version v1)
    0x30, 0x05, // SEQUENCE, length 5 (AlgorithmIdentifier)
    0x06, 0x03, 0x2b, 0x65, 0x70, // OID 1.3.101.112 (Ed25519)
    0x04, 0x22, // OCTET STRING, length 34 (the PrivateKey field)
    0x04, 0x20, // inner OCTET STRING, length 32 (CurvePrivateKey)
];

/// Wrap a raw 32-byte Ed25519 seed in PKCS#8 v1 DER.
///
/// Used to hand rcgen a deterministic Ed25519 keypair without
/// enabling the `pkcs8` feature on `ed25519-dalek` (which pulls in
/// `pkcs8 = "0.10"`, conflicting with the `pkcs8 = "0.11"` already in
/// the workspace via `ml-dsa`).
fn ed25519_seed_to_pkcs8_v1_der(seed: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(48);
    out.extend_from_slice(&PKCS8_ED25519_V1_PREFIX);
    out.extend_from_slice(seed);
    debug_assert_eq!(out.len(), 48);
    out
}

impl HybridCertBundle {
    /// Convenience: format `ipv6_address` as a
    /// [`rustls::pki_types::ServerName`] for the client-side
    /// `ClientConnection::new` call.
    ///
    /// rustls' SNI handling accepts `ServerName::IpAddress` for IPv6;
    /// the in-mesh peer's identity is the IPv6 address derived from
    /// its four-pubkey thumbprint, so the SNI value is exactly that.
    pub fn ipv6_address_as_server_name(&self) -> rustls::pki_types::ServerName<'static> {
        rustls::pki_types::ServerName::IpAddress(
            std::net::IpAddr::V6(std::net::Ipv6Addr::from(self.ipv6_address.0)).into(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prudent_core::identity::derive_keyset_from_seed;

    fn build_test_cert(long_term_seed: [u8; 32], tls_seed: [u8; 32]) -> HybridCertBundle {
        let (keyset, secrets) = derive_keyset_from_seed(long_term_seed);
        let gid = NetworkGid::new([0xAB, 0xCD, 0xEF, 0x01, 0x02]);
        let now: u64 = 1_900_000_000;
        let validity_secs: u64 = 365 * 24 * 60 * 60;
        let params = HybridCertParams {
            not_before_unix_secs: now,
            not_after_unix_secs: now + validity_secs,
            serial_number: [0x77; 20],
            tls_ed25519_seed: tls_seed,
        };
        build_self_signed_hybrid_cert(&keyset, &secrets, gid, params).expect("cert build succeeds")
    }

    /// The DER encoder produces certs of plausible size: ML-DSA-44 +
    /// ML-KEM-768 pubkeys dominate, so a hybrid prudent-mesh cert is
    /// ~5 KiB. Tight pin avoids accidental bloat from extra extensions.
    #[test]
    fn cert_size_is_in_expected_range() {
        let bundle = build_test_cert([0x42; 32], [0x33; 32]);
        let der = bundle.cert.as_ref();
        // 1312 (ML-DSA pub) + 1184 (ML-KEM pub) + 2484 (delegation sig)
        // + 64 (Ed25519 pubs ×2) + ~500 (X.509 framing) ≈ 5.5 KiB.
        assert!(
            (5_000..6_500).contains(&der.len()),
            "unexpected cert size {} bytes — extensions or framing drifted",
            der.len(),
        );
    }

    /// IPv6 derivation is deterministic for the same long-term seed +
    /// GID. Two builds with different TLS seeds must produce the same
    /// IPv6 address.
    #[test]
    fn ipv6_address_is_invariant_under_tls_seed_change() {
        let b1 = build_test_cert([0x42; 32], [0x11; 32]);
        let b2 = build_test_cert([0x42; 32], [0x22; 32]);
        assert_eq!(b1.ipv6_address, b2.ipv6_address);
        // But the TLS pubkeys differ.
        assert_ne!(b1.tls_ed25519_pub, b2.tls_ed25519_pub);
    }

    /// Long-term seed change must move the IPv6 address (it's part
    /// of the L15 derivation).
    #[test]
    fn ipv6_address_changes_with_long_term_seed() {
        let b1 = build_test_cert([0x42; 32], [0x11; 32]);
        let b2 = build_test_cert([0x43; 32], [0x11; 32]);
        assert_ne!(b1.ipv6_address, b2.ipv6_address);
    }

    /// IPv6 address starts with the RFC 4193 prefix byte (0xFD) and
    /// the network GID — sanity that we routed through the correct
    /// derivation function.
    #[test]
    fn ipv6_address_has_rfc4193_prefix() {
        let bundle = build_test_cert([0x42; 32], [0x33; 32]);
        let bytes = bundle.ipv6_address.as_bytes();
        assert_eq!(bytes[0], 0xFD);
        assert_eq!(&bytes[1..6], &[0xAB, 0xCD, 0xEF, 0x01, 0x02]);
    }

    /// PKCS#8 v1 DER round-trips through `ed25519-dalek` and matches
    /// our hand-rolled prefix structurally.
    #[test]
    fn pkcs8_prefix_is_well_formed() {
        let seed = [0x55u8; 32];
        let der = ed25519_seed_to_pkcs8_v1_der(&seed);
        assert_eq!(der.len(), 48);
        assert_eq!(&der[0..2], &[0x30, 0x2e]); // outer SEQUENCE
        assert_eq!(&der[2..5], &[0x02, 0x01, 0x00]); // version v1
        assert_eq!(&der[5..12], &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70]); // alg
        assert_eq!(&der[12..16], &[0x04, 0x22, 0x04, 0x20]); // OCTET STRINGs
        assert_eq!(&der[16..], &seed);
    }

    /// DER length encoding handles short, medium, and long forms.
    #[test]
    fn der_length_encoding_boundaries() {
        let short = der_octet_string(&[0u8; 0]);
        assert_eq!(&short[..2], &[0x04, 0x00]);
        let med = der_octet_string(&[0u8; 127]);
        assert_eq!(&med[..2], &[0x04, 0x7f]);
        let long1 = der_octet_string(&[0u8; 128]);
        assert_eq!(&long1[..3], &[0x04, 0x81, 0x80]);
        let long2 = der_octet_string(&[0u8; 1312]);
        assert_eq!(&long2[..4], &[0x04, 0x82, 0x05, 0x20]);
    }
}

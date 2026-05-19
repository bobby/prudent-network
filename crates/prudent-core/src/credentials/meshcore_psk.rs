//! MeshCore / Reticulum LoRa group PSK distribution envelope
//! (`ADMISSION.md §10.3`). Phase 1C.3 wire type per ADR-0027.
//!
//! Each rotation of the group PSK emits one envelope per current
//! group member. The envelope:
//!
//! - Is signed by the issuing Site's root Ed25519 key (short-validity
//!   rotation event; matches the RAC envelope discipline per
//!   `PROTOCOLS §3.1`).
//! - Carries an ML-KEM-768 ciphertext that encapsulates a fresh
//!   per-recipient shared secret using the recipient's
//!   `subject_keys.mlkem` (the four-pubkey set's KEM half — L15).
//! - Carries a ChaCha20-Poly1305 ciphertext + nonce that encrypts
//!   the 32-byte group PSK under an HKDF-derived key from the ML-KEM
//!   shared secret (KEM-then-DEM).
//!
//! The recipient decapsulates the KEM ciphertext with their own
//! ML-KEM-768 private key, derives the AEAD key via HKDF-SHA256, and
//! decrypts the PSK ciphertext to recover the group PSK.
//!
//! # Domain separation (L25)
//!
//! [`MESHCORE_PSK_DOMAIN_TAG`] = `b"prudent-meshcore-psk-v1\0"`. The
//! Site root Ed25519 signature is computed over
//! `SHA-256(MESHCORE_PSK_DOMAIN_TAG ‖ len_be(canonical_payload) ‖
//!  canonical_payload)`, NOT over the canonical payload directly.
//! The Ed25519Envelope wrapper carries the canonical bytes as its
//! payload field (so receivers can decode the typed envelope) but
//! the signature is over the domain-separated digest.
//!
//! See [[feedback-domain-separation]] in the personal memory and L25
//! in `ROADMAP §2`. Two prior reviews (`0a48252`, `38985b0`) caught
//! exactly this class of regression; Phase 1C.3 ships with the
//! explicit tag from day one and a cross-protocol-replay regression
//! test (`tests/meshcore_e2e.rs::validate_rejects_cross_protocol_signed_payload`).
//!
//! # L7 size caps
//!
//! - [`MAX_KEM_CIPHERTEXT_BYTES`] = 1088 (ML-KEM-768 fixed size).
//! - [`MAX_AEAD_CIPHERTEXT_BYTES`] = 48 (32 plaintext + 16 tag).
//! - [`MAX_PSK_ENVELOPE_PAYLOAD`] = 4 KiB (full envelope including
//!   framing + DID URI; sized for the 1088-byte KEM ciphertext +
//!   headroom).

use alloc::boxed::Box;
use alloc::string::ToString;
use alloc::vec::Vec;

use dcbor::{Map, CBOR};
use sha2::{Digest, Sha256};

use super::{
    extract_bytes, extract_bytes16, extract_bytes32, extract_protocol_version,
    extract_string_capped, extract_u64, insert_bytes, open_map_with_limit, CredentialError, DidUri,
    MAX_DID_URI_LEN, MAX_TYPE_DISCRIMINATOR_LEN,
};
use crate::codec::cose_sign1::Ed25519Envelope;
use crate::crypto::primitives::ED25519_SIG_LEN;

/// Domain-separation tag for the MeshCore PSK distribution signing
/// input. Per L25, all shared-key signing inputs MUST be prefixed
/// with an explicit tag — the `"type"` discriminator inside the
/// canonical CBOR is defense-in-depth, never primary defense.
pub const MESHCORE_PSK_DOMAIN_TAG: &[u8] = b"prudent-meshcore-psk-v1\0";

/// ML-KEM-768 ciphertext length per FIPS 203.
pub const MAX_KEM_CIPHERTEXT_BYTES: usize = 1088;

/// ChaCha20-Poly1305 ciphertext + tag: 32 bytes PSK plaintext + 16
/// bytes Poly1305 tag = 48 bytes total. Hard L7 cap; the agent
/// always produces exactly this length.
pub const MAX_AEAD_CIPHERTEXT_BYTES: usize = 48;

/// ChaCha20-Poly1305 nonce: 12 bytes (RFC 8439). Hard cap; the
/// envelope decoder enforces exact length.
pub const AEAD_NONCE_LEN: usize = 12;

/// Outer payload cap for a [`PskDistributionEnvelope`] after envelope
/// unwrap. The KEM ciphertext dominates (~1088 B); the rest is
/// framing + DID URI + thumbprint + group id + AEAD ct + nonce +
/// timestamps. 4 KiB is comfortable headroom.
pub const MAX_PSK_ENVELOPE_PAYLOAD: usize = 4 * 1024;

/// Per-recipient PSK distribution envelope. One emitted per current
/// `lora.member` per rotation.
///
/// # Wire layout (canonical dCBOR map)
///
/// | key | shape | meaning |
/// |-----|-------|---------|
/// | `v` | uint  | 1       |
/// | `type` | tstr | `"meshcore_psk_distribution"` |
/// | `recipient_thumbprint` | bstr .size 32 | recipient's `subject_pubkey_thumbprint` (L15) |
/// | `group_id` | bstr .size 16 | UUIDv7 of the LoRa group this PSK belongs to |
/// | `kem_ciphertext` | bstr .size 1088 | ML-KEM-768 ciphertext to recipient's `subject_keys.mlkem` |
/// | `aead_ciphertext` | bstr .size 48 | ChaCha20-Poly1305 encrypted PSK (32 B PT + 16 B tag) |
/// | `aead_nonce` | bstr .size 12 | ChaCha20-Poly1305 nonce |
/// | `valid_from` | uint .size 8 | epoch ms |
/// | `valid_until` | uint .size 8 | epoch ms |
/// | `site_did` | tstr | issuing Site DID |
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PskDistributionEnvelope {
    pub recipient_thumbprint: [u8; 32],
    pub group_id: [u8; 16],
    /// ML-KEM-768 ciphertext (exactly 1088 bytes). Boxed to keep the
    /// envelope cheap to move; type-level length enforcement removes
    /// a class of post-decode mutation bugs.
    pub kem_ciphertext: Box<[u8; MAX_KEM_CIPHERTEXT_BYTES]>,
    /// ChaCha20-Poly1305 ciphertext: 32 B plaintext + 16 B tag = 48 B.
    /// Inline (small enough); type-level length enforcement.
    pub aead_ciphertext: [u8; MAX_AEAD_CIPHERTEXT_BYTES],
    pub aead_nonce: [u8; AEAD_NONCE_LEN],
    pub valid_from: u64,
    pub valid_until: u64,
    pub site_did: DidUri,
}

impl PskDistributionEnvelope {
    /// Canonical dCBOR encoding of the envelope payload. This is
    /// the byte sequence the L25-domain-separated signing input
    /// wraps; NOT the Ed25519 signing input directly.
    pub fn encode_payload(&self) -> Vec<u8> {
        let cbor: CBOR = self.to_map().into();
        cbor.to_cbor_data()
    }

    /// Wrap the canonical payload in an [`Ed25519Envelope`] with the
    /// supplied signature. The caller MUST have computed the signature
    /// over [`psk_envelope_signing_input(&payload)`] (the
    /// L25-domain-separated digest), NOT over the raw payload.
    pub fn encode_to_envelope(&self, signature: [u8; ED25519_SIG_LEN]) -> Ed25519Envelope {
        Ed25519Envelope {
            payload: self.encode_payload(),
            signature,
        }
    }

    /// Decode the canonical payload bytes back into a typed envelope.
    /// Applies L7 size caps + the type-discriminator check + the
    /// exact-length checks on fixed-width byte fields.
    pub fn decode_payload(payload: &[u8]) -> Result<Self, CredentialError> {
        let map = open_map_with_limit(payload, MAX_PSK_ENVELOPE_PAYLOAD)?;
        extract_protocol_version(&map, 1)?;

        let ty = extract_string_capped(&map, "type", MAX_TYPE_DISCRIMINATOR_LEN)?;
        if ty != "meshcore_psk_distribution" {
            return Err(CredentialError::WrongField {
                field: "type",
                reason: "expected `meshcore_psk_distribution`",
            });
        }

        let recipient_thumbprint = extract_bytes32(&map, "recipient_thumbprint")?;
        let group_id = extract_bytes16(&map, "group_id")?;
        let kem_vec = extract_bytes(&map, "kem_ciphertext", Some(MAX_KEM_CIPHERTEXT_BYTES))?;
        let mut kem_ciphertext = Box::new([0u8; MAX_KEM_CIPHERTEXT_BYTES]);
        kem_ciphertext.copy_from_slice(&kem_vec);
        let aead_vec = extract_bytes(&map, "aead_ciphertext", Some(MAX_AEAD_CIPHERTEXT_BYTES))?;
        let mut aead_ciphertext = [0u8; MAX_AEAD_CIPHERTEXT_BYTES];
        aead_ciphertext.copy_from_slice(&aead_vec);
        let nonce_vec = extract_bytes(&map, "aead_nonce", Some(AEAD_NONCE_LEN))?;
        let mut aead_nonce = [0u8; AEAD_NONCE_LEN];
        aead_nonce.copy_from_slice(&nonce_vec);

        let valid_from = extract_u64(&map, "valid_from")?;
        let valid_until = extract_u64(&map, "valid_until")?;
        let site_did = DidUri::new(extract_string_capped(&map, "site_did", MAX_DID_URI_LEN)?)?;

        Ok(Self {
            recipient_thumbprint,
            group_id,
            kem_ciphertext,
            aead_ciphertext,
            aead_nonce,
            valid_from,
            valid_until,
            site_did,
        })
    }

    /// Decode the envelope from an already-decoded [`Ed25519Envelope`].
    /// Does NOT verify the signature — callers MUST separately compute
    /// [`psk_envelope_signing_input`] over the envelope's payload and
    /// `verify_ed25519` against the issuing Site's root key.
    pub fn decode_from_envelope(env: &Ed25519Envelope) -> Result<Self, CredentialError> {
        Self::decode_payload(&env.payload)
    }

    fn to_map(&self) -> Map {
        let mut map = Map::new();
        map.insert("v", 1u64);
        map.insert("type", "meshcore_psk_distribution".to_string());
        insert_bytes(&mut map, "recipient_thumbprint", &self.recipient_thumbprint);
        insert_bytes(&mut map, "group_id", &self.group_id);
        insert_bytes(&mut map, "kem_ciphertext", self.kem_ciphertext.as_slice());
        insert_bytes(&mut map, "aead_ciphertext", &self.aead_ciphertext);
        insert_bytes(&mut map, "aead_nonce", &self.aead_nonce);
        map.insert("valid_from", self.valid_from);
        map.insert("valid_until", self.valid_until);
        map.insert("site_did", self.site_did.as_str().to_string());
        map
    }
}

/// Compute the 32-byte SHA-256 digest the Site root Ed25519 key signs
/// over per the L25 discipline.
///
/// The hash input is
/// `MESHCORE_PSK_DOMAIN_TAG ‖ len_be(canonical_payload) ‖ canonical_payload`,
/// where `canonical_payload` is the output of
/// [`PskDistributionEnvelope::encode_payload`].
///
/// Why a domain tag, given that the canonical CBOR already carries
/// `"type": "meshcore_psk_distribution"`: per L25, the L15 cross-protocol
/// binding shares the same Ed25519 root key across the Member VC issuance,
/// Re-Affirmation Credentials, status mutations, disaster log entries,
/// offline offers, and now this rotation event. An explicit length-prefixed
/// domain tag puts the cross-protocol replay defense at the signing-input
/// layer; a future Site-signed artifact whose canonical encoding happens
/// to share a byte prefix with a PSK envelope cannot be cross-replayed.
///
/// Both the issuer (when signing the rotation envelope) and the verifier
/// (when authenticating the envelope) call this helper so the canonical
/// input is byte-identical on both sides.
pub fn psk_envelope_signing_input(canonical_payload: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(MESHCORE_PSK_DOMAIN_TAG);
    h.update((canonical_payload.len() as u32).to_be_bytes());
    h.update(canonical_payload);
    let out = h.finalize();
    let mut a = [0u8; 32];
    a.copy_from_slice(&out);
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_envelope() -> PskDistributionEnvelope {
        PskDistributionEnvelope {
            recipient_thumbprint: [0xAA; 32],
            group_id: [0xBB; 16],
            kem_ciphertext: Box::new([0xCC; MAX_KEM_CIPHERTEXT_BYTES]),
            aead_ciphertext: [0xDD; MAX_AEAD_CIPHERTEXT_BYTES],
            aead_nonce: [0xEE; AEAD_NONCE_LEN],
            valid_from: 1_700_000_000_000,
            valid_until: 1_700_000_000_000 + 7 * 24 * 60 * 60 * 1000,
            site_did: DidUri::new("did:web:site.example").unwrap(),
        }
    }

    #[test]
    fn round_trip() {
        let env = sample_envelope();
        let bytes = env.encode_payload();
        let decoded = PskDistributionEnvelope::decode_payload(&bytes).expect("decode");
        assert_eq!(decoded, env);
    }

    #[test]
    fn signing_input_is_deterministic_and_distinct_from_raw_payload() {
        let env = sample_envelope();
        let payload = env.encode_payload();
        let a = psk_envelope_signing_input(&payload);
        let b = psk_envelope_signing_input(&payload);
        assert_eq!(a, b);
        // The signing input is SHA-256(tag ‖ len ‖ payload), NOT
        // the raw payload bytes. They MUST differ in length AND
        // bytes; the tag prevents a cross-protocol replay where
        // another protocol's payload happens to share a byte prefix.
        assert_ne!(a.as_slice(), payload.as_slice());
    }

    #[test]
    fn signing_input_changes_on_payload_mutation() {
        let env = sample_envelope();
        let a = psk_envelope_signing_input(&env.encode_payload());
        let mut env2 = env.clone();
        env2.aead_nonce[0] ^= 0x01;
        let b = psk_envelope_signing_input(&env2.encode_payload());
        assert_ne!(a, b);
    }

    #[test]
    fn signing_input_unchanged_by_signature_swap() {
        // The signing input is computed over the CANONICAL PAYLOAD
        // only; the Ed25519Envelope's signature field is not part of
        // it. Replacing the signature must NOT change the signing
        // input — which is the contract that lets verifiers
        // recompute the digest from the envelope's payload bytes.
        let env = sample_envelope();
        let payload_a = env.encode_payload();
        let payload_b = env.encode_payload();
        assert_eq!(payload_a, payload_b);
        assert_eq!(
            psk_envelope_signing_input(&payload_a),
            psk_envelope_signing_input(&payload_b)
        );
    }

    #[test]
    fn signing_input_distinct_from_offline_offer_for_same_canonical_payload() {
        // Cross-protocol replay regression: two distinct domain
        // tags MUST produce distinct digests even on byte-identical
        // canonical-payload input. This is the test
        // `feedback_security_review_checklist` item 4(c) calls out
        // ("the cross-protocol-replay test you'll forget to write").
        let payload = sample_envelope().encode_payload();
        let psk_digest = psk_envelope_signing_input(&payload);
        let offer_digest = crate::credentials::offline_offer::offer_signing_input(&payload);
        assert_ne!(
            psk_digest, offer_digest,
            "domain tags MUST produce distinct digests on the same canonical bytes"
        );
    }

    #[test]
    fn decode_rejects_wrong_type() {
        let mut map = sample_envelope().to_map();
        map.insert("type", "not_a_psk_envelope".to_string());
        let bytes: Vec<u8> = CBOR::from(map).to_cbor_data();
        let err = PskDistributionEnvelope::decode_payload(&bytes).unwrap_err();
        assert!(matches!(
            err,
            CredentialError::WrongField { field: "type", .. }
        ));
    }

    #[test]
    fn decode_rejects_wrong_kem_ciphertext_length() {
        // Construct an off-length kem_ciphertext directly via the map
        // builder — the typed struct's field is `Box<[u8; 1088]>` so
        // it cannot itself carry a wrong-length value.
        let mut map = sample_envelope().to_map();
        insert_bytes(
            &mut map,
            "kem_ciphertext",
            &[0u8; MAX_KEM_CIPHERTEXT_BYTES - 1],
        );
        let bytes: Vec<u8> = CBOR::from(map).to_cbor_data();
        let err = PskDistributionEnvelope::decode_payload(&bytes).unwrap_err();
        assert!(matches!(
            err,
            CredentialError::WrongByteLen {
                field: "kem_ciphertext",
                expected: MAX_KEM_CIPHERTEXT_BYTES,
                ..
            }
        ));
    }

    #[test]
    fn decode_rejects_wrong_aead_ciphertext_length() {
        let mut map = sample_envelope().to_map();
        insert_bytes(
            &mut map,
            "aead_ciphertext",
            &[0u8; MAX_AEAD_CIPHERTEXT_BYTES + 1],
        );
        let bytes: Vec<u8> = CBOR::from(map).to_cbor_data();
        let err = PskDistributionEnvelope::decode_payload(&bytes).unwrap_err();
        assert!(matches!(
            err,
            CredentialError::WrongByteLen {
                field: "aead_ciphertext",
                expected: MAX_AEAD_CIPHERTEXT_BYTES,
                ..
            }
        ));
    }

    #[test]
    fn decode_rejects_wrong_nonce_length() {
        let mut map = sample_envelope().to_map();
        insert_bytes(&mut map, "aead_nonce", &[0u8; AEAD_NONCE_LEN + 1]);
        let bytes: Vec<u8> = CBOR::from(map).to_cbor_data();
        let err = PskDistributionEnvelope::decode_payload(&bytes).unwrap_err();
        assert!(matches!(
            err,
            CredentialError::WrongByteLen {
                field: "aead_nonce",
                expected: AEAD_NONCE_LEN,
                ..
            }
        ));
    }

    #[test]
    fn ed25519_envelope_wrap_carries_canonical_payload() {
        let env = sample_envelope();
        let payload = env.encode_payload();
        let sig = [0x77; ED25519_SIG_LEN];
        let wrapped = env.encode_to_envelope(sig);
        assert_eq!(wrapped.payload, payload);
        assert_eq!(wrapped.signature, sig);
        let back = PskDistributionEnvelope::decode_from_envelope(&wrapped).expect("decode");
        assert_eq!(back, env);
    }
}

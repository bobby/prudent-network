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
//! # COSE purpose binding
//!
//! The Site root authenticates the RFC 9052 Sign1 structure with expected
//! `CosePurpose::MeshcorePsk` (ADR-0090). Replay under another purpose fails
//! verification even if the payload bytes are identical. The external binding also
//! covers the expected Site, group, full recipient and approved rotation.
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
use thiserror::Error;

use super::{
    extract_bytes, extract_bytes16, extract_bytes32, extract_protocol_version,
    extract_string_capped, extract_u64, insert_bytes, open_map_with_limit, CredentialError, DidUri,
    MAX_DID_URI_LEN, MAX_TYPE_DISCRIMINATOR_LEN,
};
use crate::clock::TimeInterval;
use crate::codec::{
    cose_sign1::{CoseSign1Error, Ed25519Envelope},
    CoseContext,
};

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

/// Maximum lifetime of an Ed25519-only MeshCore envelope.
pub const MAX_PSK_VALIDITY_MS: u64 = 24 * 60 * 60 * 1_000;

const MAX_SIGNED_PSK_BYTES: usize = MAX_PSK_ENVELOPE_PAYLOAD + 256;

/// Fixed-width binding selected independently of a presented envelope.
#[derive(Eq, PartialEq)]
pub struct MeshCorePskBinding([u8; 112]);

impl MeshCorePskBinding {
    pub fn new(site: &DidUri, group: [u8; 16], recipient: [u8; 32], rotation: [u8; 32]) -> Self {
        let mut binding = [0; 112];
        binding[..32].copy_from_slice(&Sha256::digest(site.as_str().as_bytes()));
        binding[32..48].copy_from_slice(&group);
        binding[48..80].copy_from_slice(&recipient);
        binding[80..].copy_from_slice(&rotation);
        Self(binding)
    }

    pub fn context(&self) -> CoseContext<'_> {
        CoseContext::for_meshcore_psk(&self.0)
    }
}

#[derive(Debug, Error)]
pub enum MeshCorePskError {
    #[error(transparent)]
    Envelope(#[from] CoseSign1Error),
    #[error(transparent)]
    Credential(#[from] CredentialError),
    #[error("MeshCore PSK payload is not the canonical claim")]
    Noncanonical,
    #[error("MeshCore PSK claim does not match the configured Site, group, recipient or rotation")]
    Scope,
    #[error("MeshCore PSK validity is inverted, empty, or exceeds 24 hours")]
    Validity,
    #[error("MeshCore PSK envelope is outside the current decision interval")]
    Time,
}

/// Per-recipient PSK distribution envelope. One emitted per current
/// `lora.member` per rotation.
///
/// # Wire layout (canonical dCBOR map)
///
/// | key | shape | meaning |
/// |-----|-------|---------|
/// | `v` | uint  | 2       |
/// | `type` | tstr | `"meshcore_psk_distribution"` |
/// | `recipient_thumbprint` | bstr .size 32 | recipient's `subject_pubkey_thumbprint` (L15) |
/// | `group_id` | bstr .size 16 | UUIDv7 of the LoRa group this PSK belongs to |
/// | `rotation_id` | bstr .size 32 | independently approved rotation |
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
    /// Identifier of the rotation the operator must approve out of band.
    pub rotation_id: [u8; 32],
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
    /// Canonical dCBOR payload authenticated by the RFC COSE signing structure.
    pub fn encode_payload(&self) -> Vec<u8> {
        let cbor: CBOR = self.to_map().into();
        cbor.to_cbor_data()
    }

    /// Sign the full recipient envelope for this rotation.
    pub fn sign(&self, key: &ed25519_dalek::SigningKey) -> Result<Vec<u8>, MeshCorePskError> {
        self.check_validity()?;
        Ok(
            Ed25519Envelope::sign(self.encode_payload(), self.binding().context(), key)?
                .encode()?,
        )
    }

    /// Verify bounded, canonical bytes against the locally approved rotation.
    pub fn verify(
        wire: &[u8],
        binding: &MeshCorePskBinding,
        key: &ed25519_dalek::VerifyingKey,
        now: TimeInterval,
    ) -> Result<Self, MeshCorePskError> {
        let envelope = Ed25519Envelope::decode_with_limit(wire, MAX_SIGNED_PSK_BYTES)?;
        envelope.verify(binding.context(), key)?;
        let claim = Self::decode_payload(&envelope.payload)?;
        if claim.encode_payload() != envelope.payload {
            return Err(MeshCorePskError::Noncanonical);
        }
        if claim.binding() != *binding {
            return Err(MeshCorePskError::Scope);
        }
        claim.check_validity()?;
        if now.earliest_ms() < claim.valid_from || now.latest_ms() >= claim.valid_until {
            return Err(MeshCorePskError::Time);
        }
        Ok(claim)
    }

    fn binding(&self) -> MeshCorePskBinding {
        MeshCorePskBinding::new(
            &self.site_did,
            self.group_id,
            self.recipient_thumbprint,
            self.rotation_id,
        )
    }

    fn check_validity(&self) -> Result<(), MeshCorePskError> {
        if self.valid_from >= self.valid_until
            || self.valid_until - self.valid_from > MAX_PSK_VALIDITY_MS
        {
            return Err(MeshCorePskError::Validity);
        }
        Ok(())
    }

    /// Decode the canonical payload bytes back into a typed envelope.
    /// Applies L7 size caps + the type-discriminator check + the
    /// exact-length checks on fixed-width byte fields.
    pub fn decode_payload(payload: &[u8]) -> Result<Self, CredentialError> {
        let map = open_map_with_limit(payload, MAX_PSK_ENVELOPE_PAYLOAD)?;
        extract_protocol_version(&map, 2)?;

        let ty = extract_string_capped(&map, "type", MAX_TYPE_DISCRIMINATOR_LEN)?;
        if ty != "meshcore_psk_distribution" {
            return Err(CredentialError::WrongField {
                field: "type",
                reason: "expected `meshcore_psk_distribution`",
            });
        }

        let recipient_thumbprint = extract_bytes32(&map, "recipient_thumbprint")?;
        let group_id = extract_bytes16(&map, "group_id")?;
        let rotation_id = extract_bytes32(&map, "rotation_id")?;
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
            rotation_id,
            kem_ciphertext,
            aead_ciphertext,
            aead_nonce,
            valid_from,
            valid_until,
            site_did,
        })
    }

    fn to_map(&self) -> Map {
        let mut map = Map::new();
        map.insert("v", 2u64);
        map.insert("type", "meshcore_psk_distribution".to_string());
        insert_bytes(&mut map, "recipient_thumbprint", &self.recipient_thumbprint);
        insert_bytes(&mut map, "group_id", &self.group_id);
        insert_bytes(&mut map, "rotation_id", &self.rotation_id);
        insert_bytes(&mut map, "kem_ciphertext", self.kem_ciphertext.as_slice());
        insert_bytes(&mut map, "aead_ciphertext", &self.aead_ciphertext);
        insert_bytes(&mut map, "aead_nonce", &self.aead_nonce);
        map.insert("valid_from", self.valid_from);
        map.insert("valid_until", self.valid_until);
        map.insert("site_did", self.site_did.as_str().to_string());
        map
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_envelope() -> PskDistributionEnvelope {
        PskDistributionEnvelope {
            recipient_thumbprint: [0xAA; 32],
            group_id: [0xBB; 16],
            rotation_id: [0xCF; 32],
            kem_ciphertext: Box::new([0xCC; MAX_KEM_CIPHERTEXT_BYTES]),
            aead_ciphertext: [0xDD; MAX_AEAD_CIPHERTEXT_BYTES],
            aead_nonce: [0xEE; AEAD_NONCE_LEN],
            valid_from: 1_700_000_000_000,
            valid_until: 1_700_000_000_000 + MAX_PSK_VALIDITY_MS,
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
    fn signed_envelope_checks_both_time_bounds() {
        let claim = sample_envelope();
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x71; 32]);
        let wire = claim.sign(&key).unwrap();
        assert_eq!(
            wire,
            include_bytes!("../../../../spec/vectors/meshcore-psk/scoped.cbor")
        );
        let verify = |now| {
            PskDistributionEnvelope::verify(&wire, &claim.binding(), &key.verifying_key(), now)
        };
        assert_eq!(verify(TimeInterval::at(claim.valid_from)).unwrap(), claim);
        assert!(matches!(
            verify(TimeInterval::new(claim.valid_from - 1, claim.valid_from).unwrap()),
            Err(MeshCorePskError::Time)
        ));
        assert!(matches!(
            verify(TimeInterval::new(claim.valid_from, claim.valid_until).unwrap()),
            Err(MeshCorePskError::Time)
        ));
    }
}

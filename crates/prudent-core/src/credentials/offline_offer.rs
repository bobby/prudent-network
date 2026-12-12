//! Offline (QR-bound) Credential Offer wire type (`ADMISSION.md §6.2`).
//!
//! Used when the OID4VCI HTTPS endpoint is unreachable (offline event,
//! disaster). The offer carries a pre-issued [`super::MemberVC`]-shaped
//! credential payload — already wrapped in a
//! [`crate::codec::cose::HybridEnvelope44`] when handed to this layer
//! — and authenticates the offline delivery channel with the issuing
//! Site's Ed25519 root key so an attacker who swaps the embedded
//! credential bytes during the QR scan is detected.
//!
//! # At-rest wire form
//!
//! The payload is the canonical dCBOR map below. The Site signs the RFC 9052
//! `COSE_Sign1` signing structure with the authenticated `offline-offer` purpose
//! per `PROTOCOLS §3.1` and ADR-0090. The offer has one outer delivery envelope.
//!
//! # Threat model
//!
//! The offline channel is assumed adversarial: the QR bytes can be
//! captured, mutated, or substituted. The delivery proof guarantees
//! that *the issuing Site* authored these specific bytes, including
//! the embedded credential. A MITM swapping a different (validly
//! signed by another Site) credential into the offer will fail
//! verification because the delivery proof signs over the
//! `credential` byte string itself. Out-of-band defences against
//! capture-and-replay (offer reuse) come from the `offer_id` +
//! `expires_at` fields and the validator's caller-side replay cache.
//!
//! # L7 size caps
//!
//! - [`MAX_OFFER_PAYLOAD`] (48 KiB) — outer payload cap, bounded so a
//!   single QR / DataMatrix payload is realistic. A MemberVC envelope
//!   is ~10 KiB; the offer adds ~500 B of framing.
//! - [`MAX_OFFER_CREDENTIAL_BYTES`] (32 KiB) — per-field cap on the
//!   embedded `credential` byte string (the HybridEnvelope44 bytes).
//!   Defends against an adversary packing the full outer cap into the
//!   credential field alone (sharpens L7 per the per-field corollary).

use alloc::string::ToString;
use alloc::vec::Vec;

use dcbor::{Map, CBOR};

use super::{
    extract_bytes16, extract_bytes_capped, extract_protocol_version, extract_string_capped,
    extract_u64, insert_bytes, open_map_with_limit, CredentialError, DidUri, MAX_DID_URI_LEN,
    MAX_TYPE_DISCRIMINATOR_LEN,
};
use crate::codec::cose_sign1::Ed25519Envelope;
use crate::crypto::primitives::ED25519_SIG_LEN;

/// Maximum length of an embedded credential envelope inside an offer.
/// Sized for a `MemberVC` wrapped in [`crate::codec::cose::HybridEnvelope44`]
/// (≈10 KiB typical, 32 KiB ceiling with headroom). L7 per-field.
pub const MAX_OFFER_CREDENTIAL_BYTES: usize = 32 * 1024;

/// Maximum outer payload size for an offer (after envelope unwrap). L7.
///
/// 48 KiB = embedded credential ceiling (32 KiB) + headers (DID, IDs,
/// timestamps, framing). Tighter than [`super::MAX_CREDENTIAL_PAYLOAD`]
/// because an offline offer is bounded by QR / DataMatrix capacity in
/// practice and there's no good operational reason to ship a larger
/// payload over an out-of-band channel.
pub const MAX_OFFER_PAYLOAD: usize = 48 * 1024;

/// Offline (QR-bound) Credential Offer per `ADMISSION.md §6.2`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OfflineCredentialOffer {
    /// Issuing Site's DID (e.g., `did:web:site.example`).
    pub issuer_did: DidUri,
    /// Pre-issued credential bytes — typically the canonical
    /// [`crate::codec::cose::HybridEnvelope44`] encoding of a signed
    /// [`crate::credentials::MemberVC`]. This module treats the bytes
    /// as opaque; the receiver decodes them through the standard
    /// admission verifier surface.
    pub credential: Vec<u8>,
    /// UUIDv7 identifying this offer within the issuing Site. Receivers
    /// atomically claim the authenticated issuer and offer ID at redemption.
    pub offer_id: [u8; 16],
    /// Expiry (epoch ms). The validator rejects offers past this.
    pub expires_at: u64,
}

impl OfflineCredentialOffer {
    /// Canonical dCBOR payload authenticated by the RFC COSE signing structure.
    pub fn encode_payload(&self) -> Vec<u8> {
        let cbor: CBOR = self.to_map().into();
        cbor.to_cbor_data()
    }

    /// Wrap a signature produced by the COSE signer with `CosePurpose::OfflineOffer`.
    /// This structural helper does not sign or verify; prefer the envelope signing API.
    pub fn encode_to_envelope(&self, signature: [u8; ED25519_SIG_LEN]) -> Ed25519Envelope {
        Ed25519Envelope {
            payload: self.encode_payload(),
            signature,
        }
    }

    /// Decode the canonical payload bytes back into a typed offer.
    /// Applies the L7 caps and the type-discriminator check.
    pub fn decode_payload(payload: &[u8]) -> Result<Self, CredentialError> {
        let map = open_map_with_limit(payload, MAX_OFFER_PAYLOAD)?;
        extract_protocol_version(&map, 1)?;

        let ty = extract_string_capped(&map, "type", MAX_TYPE_DISCRIMINATOR_LEN)?;
        if ty != "offline_credential_offer" {
            return Err(CredentialError::WrongField {
                field: "type",
                reason: "expected `offline_credential_offer`",
            });
        }

        let issuer_did = DidUri::new(extract_string_capped(&map, "issuer_did", MAX_DID_URI_LEN)?)?;
        let credential = extract_bytes_capped(&map, "credential", MAX_OFFER_CREDENTIAL_BYTES)?;
        let offer_id = extract_bytes16(&map, "offer_id")?;
        let expires_at = extract_u64(&map, "expires_at")?;
        if map.len() != 6 {
            return Err(CredentialError::WrongField {
                field: "offline_offer",
                reason: "expected exactly six fields",
            });
        }

        Ok(Self {
            issuer_did,
            credential,
            offer_id,
            expires_at,
        })
    }

    /// Decode the typed payload only. Separately verify the envelope with
    /// `CosePurpose::OfflineOffer` and the expected signer before authorizing.
    pub fn decode_from_envelope(env: &Ed25519Envelope) -> Result<Self, CredentialError> {
        Self::decode_payload(&env.payload)
    }

    fn to_map(&self) -> Map {
        let mut map = Map::new();
        map.insert("v", 1u64);
        map.insert("type", "offline_credential_offer".to_string());
        map.insert("issuer_did", self.issuer_did.as_str().to_string());
        insert_bytes(&mut map, "credential", &self.credential);
        insert_bytes(&mut map, "offer_id", &self.offer_id);
        map.insert("expires_at", self.expires_at);
        map
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_offer() -> OfflineCredentialOffer {
        OfflineCredentialOffer {
            issuer_did: DidUri::new("did:web:site.example").unwrap(),
            credential: vec![0xAA; 4096], // simulated HybridEnvelope44 bytes
            offer_id: [0xC3; 16],
            expires_at: 1_700_000_000_000 + 24 * 60 * 60 * 1000, // 24 hours
        }
    }

    #[test]
    fn round_trip() {
        let offer = sample_offer();
        let bytes = offer.encode_payload();
        let decoded = OfflineCredentialOffer::decode_payload(&bytes).expect("decode");
        assert_eq!(decoded, offer);
    }

    #[test]
    fn decode_rejects_wrong_type_field() {
        let mut map = sample_offer().to_map();
        map.insert("type", "offline_credential_offer_v2".to_string());
        let bytes: Vec<u8> = CBOR::from(map).to_cbor_data();
        let err = OfflineCredentialOffer::decode_payload(&bytes).unwrap_err();
        assert!(matches!(
            err,
            CredentialError::WrongField { field: "type", .. }
        ));
    }

    #[test]
    fn decode_rejects_oversized_credential_field() {
        // Build an offer with a credential field at MAX + 1 bytes and
        // confirm the per-field L7 cap fires before the outer payload
        // cap.
        let bad = OfflineCredentialOffer {
            credential: vec![0xFE; MAX_OFFER_CREDENTIAL_BYTES + 1],
            ..sample_offer()
        };
        let bytes = bad.encode_payload();
        // The outer payload may already exceed MAX_OFFER_PAYLOAD here,
        // so we accept either L7 discriminator. What we're asserting
        // is "the decoder rejects" not "the decoder rejects with this
        // specific variant."
        let err = OfflineCredentialOffer::decode_payload(&bytes).unwrap_err();
        assert!(matches!(
            err,
            CredentialError::BytesTooLong {
                field: "credential",
                ..
            } | CredentialError::Cbor(_)
        ));
    }

    #[test]
    fn round_trip_through_envelope() {
        use crate::identity::derive_keyset_from_seed;

        let (ks, sks) = derive_keyset_from_seed([7u8; 32]);
        let offer = sample_offer();
        let payload = offer.encode_payload();
        // The COSE signing structure authenticates the offer purpose.

        let sig = crate::codec::cose_sign1::Ed25519Envelope::sign(
            payload.to_vec(),
            crate::codec::CosePurpose::OfflineOffer,
            &sks.ed25519,
        )
        .expect("COSE payload must fit the profile")
        .signature;
        let env = offer.encode_to_envelope(sig);
        (env)
            .verify(crate::codec::CosePurpose::OfflineOffer, &ks.ed25519)
            .expect("sig must verify against domain-separated input");

        let envelope_bytes = env.encode().expect("envelope encodes");
        let env2 = Ed25519Envelope::decode(&envelope_bytes).expect("envelope decodes");
        let decoded = OfflineCredentialOffer::decode_from_envelope(&env2).expect("offer decodes");

        (env2)
            .verify(crate::codec::CosePurpose::OfflineOffer, &ks.ed25519)
            .expect("sig still verifies");
        assert_eq!(decoded, offer);
    }

    #[test]
    fn decode_rejects_signed_unknown_field() {
        use crate::codec::{cose_sign1::Ed25519Envelope, CosePurpose};
        use crate::identity::derive_keyset_from_seed;

        let (keys, secrets) = derive_keyset_from_seed([7u8; 32]);
        let mut map = sample_offer().to_map();
        map.insert("delivery_proof", true);
        let payload = CBOR::from(map).to_cbor_data();
        let envelope =
            Ed25519Envelope::sign(payload, CosePurpose::OfflineOffer, &secrets.ed25519).unwrap();
        let wire = envelope.encode().unwrap();
        let parsed = Ed25519Envelope::decode(&wire).unwrap();
        parsed
            .verify(CosePurpose::OfflineOffer, &keys.ed25519)
            .unwrap();
        assert!(matches!(
            OfflineCredentialOffer::decode_from_envelope(&parsed),
            Err(CredentialError::WrongField {
                field: "offline_offer",
                ..
            })
        ));
    }

    #[test]
    fn decode_rejects_missing_offer_id() {
        // Build a map without offer_id (dcbor::Map has no remove API,
        // so we hand-construct the partial map).
        let offer = sample_offer();
        let mut map = Map::new();
        map.insert("v", 1u64);
        map.insert("type", "offline_credential_offer".to_string());
        map.insert("issuer_did", offer.issuer_did.as_str().to_string());
        insert_bytes(&mut map, "credential", &offer.credential);
        map.insert("expires_at", offer.expires_at);
        let bytes: Vec<u8> = CBOR::from(map).to_cbor_data();
        let err = OfflineCredentialOffer::decode_payload(&bytes).unwrap_err();
        assert!(matches!(err, CredentialError::MissingField("offer_id")));
    }

    #[test]
    fn decode_rejects_wrong_offer_id_length() {
        let mut map = sample_offer().to_map();
        insert_bytes(&mut map, "offer_id", &[0u8; 8][..]); // 8 instead of 16
        let bytes: Vec<u8> = CBOR::from(map).to_cbor_data();
        let err = OfflineCredentialOffer::decode_payload(&bytes).unwrap_err();
        assert!(matches!(
            err,
            CredentialError::WrongByteLen {
                field: "offer_id",
                expected: 16,
                actual: 8,
            }
        ));
    }
}

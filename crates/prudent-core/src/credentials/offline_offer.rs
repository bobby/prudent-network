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
//! Per `PROTOCOLS §3.1` ("Re-Affirmation (1–24 hour): Ed25519 only.
//! PQ resistance bounded by short validity; size matters at QR scale.")
//! and the Rac precedent, the offer at-rest is an
//! [`Ed25519Envelope`] (`COSE_Sign1`) whose payload is the canonical
//! dCBOR encoding of an [`OfflineCredentialOffer`] map. The site root's
//! Ed25519 signature over those payload bytes is the offer's delivery
//! proof.
//!
//! This deviates slightly from the spec's literal "delivery_proof:
//! COSE_Sign1" nested-field shape: the implementation collapses the
//! nested envelope into the outer envelope so the canonical signing
//! input is `canonical_cbor(offer fields)` rather than
//! `canonical_cbor(offer fields except delivery_proof)`. The deviation
//! is documented in `decisions/ADR-0020-offline-offer.md` and chosen
//! for consistency with [`crate::credentials::Rac`] and
//! [`crate::credentials::MemberVC`] which use the same envelope
//! discipline. Functionally identical security posture: the
//! `type = "offline_credential_offer"` discriminator inside the
//! signed payload provides domain separation, and the Site's Ed25519
//! root key is the trust anchor either way.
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
use sha2::{Digest, Sha256};

use super::{
    extract_bytes16, extract_bytes_capped, extract_protocol_version, extract_string_capped,
    extract_u64, insert_bytes, open_map_with_limit, CredentialError, DidUri, MAX_DID_URI_LEN,
    MAX_TYPE_DISCRIMINATOR_LEN,
};
use crate::codec::cose_sign1::Ed25519Envelope;
use crate::crypto::primitives::ED25519_SIG_LEN;

/// Domain-separation tag for the Site root Ed25519 signature on an
/// [`OfflineCredentialOffer`]. Prefixed in [`offer_signing_input`] so a
/// payload signed under this tag cannot be reinterpreted as a payload
/// for any other Site-signed artifact under the same Ed25519 root key
/// (L15 cross-protocol binding). The trailing NUL makes the tag
/// self-terminating against any future `prudent-offline-offer-v2`.
pub const OFFLINE_OFFER_DOMAIN_TAG: &[u8] = b"prudent-offline-offer-v1\0";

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
    /// UUIDv7 identifying this offer. Receivers SHOULD cache redeemed
    /// `offer_id`s to detect capture-and-replay of the QR.
    pub offer_id: [u8; 16],
    /// Expiry (epoch ms). The validator rejects offers past this.
    pub expires_at: u64,
}

impl OfflineCredentialOffer {
    /// Canonical dCBOR encoding of the offer fields. NOT the bytes
    /// signed by the Site root key — see [`offer_signing_input`].
    pub fn encode_payload(&self) -> Vec<u8> {
        let cbor: CBOR = self.to_map().into();
        cbor.to_cbor_data()
    }

    /// Wrap into a signed envelope using the supplied Ed25519 signature.
    /// The caller MUST compute the signature over the 32-byte digest
    /// returned by [`offer_signing_input`] (NOT directly over
    /// [`Self::encode_payload`]). The envelope's `payload` carries the
    /// canonical CBOR so receivers can decode the typed offer, but the
    /// signature is over the domain-separated digest.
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

        Ok(Self {
            issuer_did,
            credential,
            offer_id,
            expires_at,
        })
    }

    /// Decode an offer from an already-decoded [`Ed25519Envelope`].
    /// Does NOT verify the signature — callers should
    /// [`Ed25519Envelope::verify`] separately against the issuer's
    /// pinned root key.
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

/// Compute the canonical 32-byte SHA-256 digest the Site root Ed25519
/// key signs for an offer per `ADMISSION.md §6.2`.
///
/// The hash input is
/// `OFFLINE_OFFER_DOMAIN_TAG ‖ len_be(canonical_payload) ‖ canonical_payload`.
///
/// Why a domain tag, given that the canonical CBOR already carries a
/// `"type": "offline_credential_offer"` discriminator: the L15
/// cross-protocol binding shares the same Ed25519 root key across the
/// Member VC issuance, Re-Affirmation Credentials, status mutations,
/// disaster log entries, and now this offer. An explicit length-prefixed
/// domain tag puts the cross-protocol replay defense at the *signing
/// input* layer, not at the "decode-and-check-type" layer; a future
/// Site-signed artifact whose canonical encoding happens to share a
/// byte prefix with an offer cannot be cross-replayed.
///
/// Both the issuer (when signing) and the validator (when verifying)
/// call this helper so the canonical input is byte-identical on both
/// sides.
pub fn offer_signing_input(canonical_payload: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(OFFLINE_OFFER_DOMAIN_TAG);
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
        use crate::crypto::primitives::{sign_ed25519, verify_ed25519};
        use crate::identity::derive_keyset_from_seed;

        let (ks, sks) = derive_keyset_from_seed([7u8; 32]);
        let offer = sample_offer();
        let payload = offer.encode_payload();
        // Sign the domain-separated digest, NOT the raw payload — the
        // verifier checks the same digest, so a bare-payload signature
        // (the pre-domain-tag posture) would fail to verify here.
        let signing_input = offer_signing_input(&payload);
        let sig = sign_ed25519(&sks.ed25519, &signing_input);
        let env = offer.encode_to_envelope(sig);
        verify_ed25519(&ks.ed25519, &signing_input, &env.signature)
            .expect("sig must verify against domain-separated input");

        let envelope_bytes = env.encode().expect("envelope encodes");
        let env2 = Ed25519Envelope::decode(&envelope_bytes).expect("envelope decodes");
        let decoded = OfflineCredentialOffer::decode_from_envelope(&env2).expect("offer decodes");
        let recomputed = offer_signing_input(&env2.payload);
        verify_ed25519(&ks.ed25519, &recomputed, &env2.signature).expect("sig still verifies");
        assert_eq!(decoded, offer);
    }

    #[test]
    fn signing_input_is_deterministic() {
        let offer = sample_offer();
        let payload = offer.encode_payload();
        assert_eq!(offer_signing_input(&payload), offer_signing_input(&payload));
    }

    #[test]
    fn signing_input_distinguishes_bare_payload() {
        // The signing input MUST differ from the bare canonical payload
        // — i.e. a verifier that incorrectly checks the signature
        // against the raw payload bytes would reject every valid
        // signature.
        let offer = sample_offer();
        let payload = offer.encode_payload();
        let digest = offer_signing_input(&payload);
        // Sanity: 32 bytes, nonzero, different from any prefix of
        // payload (we don't strict-compare since payload starts with a
        // CBOR map header, but we do check the constant.)
        assert_eq!(digest.len(), 32);
        assert_ne!(digest, [0u8; 32]);
        assert_ne!(&digest[..], &payload[..32.min(payload.len())]);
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

    #[test]
    fn l25_domain_tag_is_load_bearing() {
        // OfflineOffer was the original L25 precedent (ADR-0020).
        // This regression guard locks the discipline at the helper
        // layer alongside the four ADR-0033 credential helpers: a
        // bare-payload Ed25519 signature MUST NOT verify against
        // `offer_signing_input(&payload)` and vice versa.
        use crate::crypto::primitives::{sign_ed25519, verify_ed25519};
        use crate::identity::derive_keyset_from_seed;
        let (ks, sks) = derive_keyset_from_seed([0x7B; 32]);
        let offer = sample_offer();
        let payload = offer.encode_payload();
        let digest = offer_signing_input(&payload);
        let bare_sig = sign_ed25519(&sks.ed25519, &payload);
        let domain_sig = sign_ed25519(&sks.ed25519, &digest);
        assert!(verify_ed25519(&ks.ed25519, &digest, &bare_sig).is_err());
        assert!(verify_ed25519(&ks.ed25519, &payload, &domain_sig).is_err());
        verify_ed25519(&ks.ed25519, &digest, &domain_sig)
            .expect("matched pair verifies");
    }
}

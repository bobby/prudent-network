//! End-to-end coverage for the offline (QR-bound) Credential Offer
//! flow (Phase 1B.3, ADR-0020).
//!
//! Each test exercises one specific attack class against the
//! [`build_offer`] → QR codec → [`validate_offer`] round trip. The
//! credential bytes carried by the offer are opaque from the
//! offline_offer module's perspective — these tests fill them with
//! a fixed byte pattern rather than re-deriving the full MemberVC
//! issuance flow (which is already covered by `verifier_e2e.rs`).

use ed25519_dalek::SigningKey;
use prudent_admission::issuer::offline_offer::{
    build_offer, decode_qr, encode_qr, validate_offer, InMemoryReplayCache, OfferError,
    ReplayCache, ReplayCacheError, MAX_REDEEMED_OFFERS,
};
use prudent_core::codec::cose_sign1::Ed25519Envelope;
use prudent_core::credentials::offline_offer::MAX_OFFER_CREDENTIAL_BYTES;
use prudent_core::credentials::{DidUri, OfflineCredentialOffer};
use prudent_core::identity::derive_keyset_from_seed;

const NOW_MS: u64 = 1_700_500_000_000;
const EXPIRES_MS: u64 = NOW_MS + 24 * 60 * 60 * 1000;

fn site_keys() -> (DidUri, ed25519_dalek::VerifyingKey, SigningKey) {
    let (ks, sks) = derive_keyset_from_seed([0x53; 32]);
    (
        DidUri::new("did:web:site.example").unwrap(),
        ks.ed25519,
        sks.ed25519.clone(),
    )
}

fn sample_offer() -> OfflineCredentialOffer {
    OfflineCredentialOffer {
        issuer_did: DidUri::new("did:web:site.example").unwrap(),
        credential: vec![0xCC; 4096],
        offer_id: [0x12; 16],
        expires_at: EXPIRES_MS,
    }
}

#[test]
fn happy_path_round_trip_through_qr() {
    let (did, root_pk, sk) = site_keys();
    let offer = sample_offer();
    let envelope = build_offer(&offer, &sk).expect("build test artifact");
    let envelope_bytes = envelope.encode().expect("envelope encodes");
    let qr_string = encode_qr(&envelope_bytes);
    assert!(qr_string
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));

    let decoded_envelope_bytes = decode_qr(&qr_string).expect("qr decodes");
    let replay = InMemoryReplayCache::new();
    let validated = validate_offer(&decoded_envelope_bytes, &did, &root_pk, NOW_MS, &replay)
        .expect("offer must validate");
    assert_eq!(validated.offer, offer);
    assert_eq!(validated.credential_bytes(), &offer.credential[..]);
    assert_eq!(replay.len().unwrap(), 1);
}

#[test]
fn validate_rejects_tampered_credential_bytes() {
    let (did, root_pk, sk) = site_keys();
    let offer = sample_offer();
    let envelope = build_offer(&offer, &sk).expect("build test artifact");
    let mut bytes = envelope.encode().expect("envelope encodes");

    // Flip a byte deep in the envelope payload — should land in the
    // CBOR-encoded `credential` field. The envelope signature is
    // over the full payload so any flip invalidates it.
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x01;

    let replay = InMemoryReplayCache::new();
    let err = validate_offer(&bytes, &did, &root_pk, NOW_MS, &replay).unwrap_err();
    // Either the CBOR re-decode fails (if we hit a structural byte)
    // or the Ed25519 verify fails (if we hit a payload byte). Both
    // are valid security responses; what we're asserting is "the
    // validator rejects."
    assert!(matches!(
        err,
        OfferError::EnvelopeDecode(_) | OfferError::PayloadDecode(_)
    ));
    assert!(
        replay.is_empty().unwrap(),
        "tampered offer must not burn replay slot"
    );
}

#[test]
fn validate_rejects_expired_offer() {
    let (did, root_pk, sk) = site_keys();
    let mut offer = sample_offer();
    offer.expires_at = NOW_MS - 1; // 1 ms in the past
    let envelope_bytes = build_offer(&offer, &sk)
        .expect("build test artifact")
        .encode()
        .expect("encode");

    let replay = InMemoryReplayCache::new();
    let err = validate_offer(&envelope_bytes, &did, &root_pk, NOW_MS, &replay).unwrap_err();
    assert!(matches!(err, OfferError::Expired { .. }));
    assert!(
        replay.is_empty().unwrap(),
        "expired offer must not burn replay slot"
    );
}

#[test]
fn validate_rejects_wrong_issuer_did() {
    let (_, root_pk, sk) = site_keys();
    let offer = sample_offer();
    let envelope_bytes = build_offer(&offer, &sk)
        .expect("build test artifact")
        .encode()
        .expect("encode");

    let unexpected = DidUri::new("did:web:attacker.example").unwrap();
    let replay = InMemoryReplayCache::new();
    let err = validate_offer(&envelope_bytes, &unexpected, &root_pk, NOW_MS, &replay).unwrap_err();
    assert!(matches!(err, OfferError::IssuerDidMismatch { .. }));
}

#[test]
fn validate_rejects_wrong_signing_key() {
    let (did, _, sk) = site_keys();
    let offer = sample_offer();
    let envelope_bytes = build_offer(&offer, &sk)
        .expect("build test artifact")
        .encode()
        .expect("encode");

    // Caller pins the WRONG site's Ed25519 root key.
    let (ks_other, _) = derive_keyset_from_seed([0xAB; 32]);
    let wrong_pk = ks_other.ed25519;

    let replay = InMemoryReplayCache::new();
    let err = validate_offer(&envelope_bytes, &did, &wrong_pk, NOW_MS, &replay).unwrap_err();
    assert!(matches!(err, OfferError::EnvelopeDecode(_)));
    assert!(
        replay.is_empty().unwrap(),
        "wrong-key offer must not burn replay slot"
    );
}

#[test]
fn validate_rejects_replayed_offer_id() {
    let (did, root_pk, sk) = site_keys();
    let offer = sample_offer();
    let envelope_bytes = build_offer(&offer, &sk)
        .expect("build test artifact")
        .encode()
        .expect("encode");

    let replay = InMemoryReplayCache::new();
    // First redemption succeeds.
    validate_offer(&envelope_bytes, &did, &root_pk, NOW_MS, &replay).expect("first redemption");

    // Second redemption must fail with the replay discriminator.
    let err = validate_offer(&envelope_bytes, &did, &root_pk, NOW_MS, &replay).unwrap_err();
    assert!(matches!(err, OfferError::Replayed));
}

#[test]
fn validate_rejects_qr_garbage() {
    // base64url 'aGVsbG8' decodes fine ("hello") but the resulting
    // bytes are not a COSE_Sign1 envelope.
    let bytes = decode_qr("aGVsbG8").expect("base64url decodes");
    let (did, root_pk, _) = site_keys();
    let replay = InMemoryReplayCache::new();
    let err = validate_offer(&bytes, &did, &root_pk, NOW_MS, &replay).unwrap_err();
    assert!(matches!(err, OfferError::EnvelopeDecode(_)));
}

#[test]
fn decode_qr_rejects_non_url_safe_alphabet() {
    let err = decode_qr("aGVsbG8+").unwrap_err();
    assert!(matches!(err, OfferError::QrDecode(_)));
}

#[test]
fn validate_rejects_oversized_credential_field() {
    let (did, root_pk, sk) = site_keys();
    let offer = OfflineCredentialOffer {
        credential: vec![0xEE; MAX_OFFER_CREDENTIAL_BYTES + 1],
        ..sample_offer()
    };
    let envelope_bytes = build_offer(&offer, &sk)
        .expect("build test artifact")
        .encode()
        .expect("encode");

    let replay = InMemoryReplayCache::new();
    let err = validate_offer(&envelope_bytes, &did, &root_pk, NOW_MS, &replay).unwrap_err();
    // The L7 per-field cap should reject the over-sized credential
    // at decode time — either as a CredentialError::BytesTooLong or
    // as an outer-payload cap miss, depending on which boundary the
    // overflow hits first. Both are valid responses.
    assert!(matches!(
        err,
        OfferError::PayloadDecode(_) | OfferError::EnvelopeDecode(_)
    ));
}

#[test]
fn validate_rejects_offer_with_swapped_credential_bytes() {
    // Attacker captures a valid envelope, decodes it, replaces the
    // credential bytes with their own, re-encodes — sig fails.
    let (did, root_pk, sk) = site_keys();
    let offer = sample_offer();
    let envelope = build_offer(&offer, &sk).expect("build test artifact");

    // Build a tampered offer (different credential, same offer_id)
    // and wrap with the ORIGINAL signature — simulates a MITM that
    // tries to swap bytes but doesn't have the site signing key.
    let mut tampered = offer.clone();
    tampered.credential = vec![0x99; tampered.credential.len()];
    let bad_envelope = Ed25519Envelope {
        payload: tampered.encode_payload(),
        signature: envelope.signature,
    };
    let bytes = bad_envelope.encode().expect("encode");

    let replay = InMemoryReplayCache::new();
    let err = validate_offer(&bytes, &did, &root_pk, NOW_MS, &replay).unwrap_err();
    assert!(matches!(err, OfferError::EnvelopeDecode(_)));
    assert!(replay.is_empty().unwrap());
    validate_offer(&envelope.encode().unwrap(), &did, &root_pk, NOW_MS, &replay)
        .expect("the authenticated offer can still be redeemed");
    assert!(matches!(
        validate_offer(&bytes, &did, &root_pk, NOW_MS, &replay),
        Err(OfferError::EnvelopeDecode(_))
    ));
    assert_eq!(replay.len().unwrap(), 1);
}

#[test]
fn validate_rejects_cross_protocol_signed_payload() {
    // Cross-protocol replay regression: feed an Ed25519Envelope whose
    // payload is a *different* artifact (here: arbitrary CBOR bytes)
    // signed under the same Site Ed25519 key, and assert the offer
    // validator rejects.
    //
    // Use the strict RFC COSE signing/verification API with the operation-selected
    // expected purpose/context (PROTOCOLS §3.1 / ADR-0090).
    //
    // This test exercises layer (a): we sign over the bare payload
    // (the pre-1B.3-follow-up posture) and confirm the validator
    // rejects.
    use prudent_core::crypto::primitives::sign_ed25519;

    let (did, root_pk, sk) = site_keys();
    let offer = sample_offer();

    // Sign the payload WITHOUT the domain tag — the pre-domain-tag
    // signing posture from before the 1B.3 follow-up.
    let payload = offer.encode_payload();
    let raw_sig = sign_ed25519(&sk, &payload);

    let env = Ed25519Envelope {
        payload,
        signature: raw_sig,
    };
    let envelope_bytes = env.encode().expect("envelope encodes");

    let replay = InMemoryReplayCache::new();
    let err = validate_offer(&envelope_bytes, &did, &root_pk, NOW_MS, &replay).unwrap_err();
    assert!(
        matches!(err, OfferError::EnvelopeDecode(_)),
        "bare-payload signature must be rejected by the domain-separated verifier; got {err:?}"
    );
    assert!(
        replay.is_empty().unwrap(),
        "cross-protocol-replayed offer must not burn replay slot"
    );
}

#[test]
fn validate_accepts_at_exact_expiry() {
    let (did, root_pk, sk) = site_keys();
    let offer = sample_offer();
    let envelope_bytes = build_offer(&offer, &sk)
        .expect("build test artifact")
        .encode()
        .expect("encode");

    let replay = InMemoryReplayCache::new();
    // now == expires_at must STILL be valid (the spec rejects only
    // when now > expires_at).
    validate_offer(&envelope_bytes, &did, &root_pk, offer.expires_at, &replay)
        .expect("offer valid exactly at expiry");
}

#[test]
fn concurrent_validation_returns_the_offer_to_exactly_one_caller() {
    use std::sync::Barrier;
    use std::thread;

    struct ContendedReplayCache {
        contenders: Barrier,
        store: InMemoryReplayCache,
    }

    impl ReplayCache for ContendedReplayCache {
        fn redeem_once(
            &self,
            issuer: &DidUri,
            offer_id: [u8; 16],
        ) -> Result<bool, ReplayCacheError> {
            self.contenders.wait();
            self.store.redeem_once(issuer, offer_id)
        }
    }

    const WORKERS: usize = 8;
    let (did, root_pk, sk) = site_keys();
    let offer = sample_offer();
    let wire = build_offer(&offer, &sk).unwrap().encode().unwrap();
    let replay = ContendedReplayCache {
        contenders: Barrier::new(WORKERS),
        store: InMemoryReplayCache::new(),
    };

    let mut winners = 0;
    thread::scope(|scope| {
        let workers: Vec<_> = (0..WORKERS)
            .map(|_| scope.spawn(|| validate_offer(&wire, &did, &root_pk, NOW_MS, &replay)))
            .collect();
        for worker in workers {
            match worker.join().unwrap() {
                Ok(validated) => {
                    assert_eq!(validated.offer, offer);
                    winners += 1;
                }
                Err(OfferError::Replayed) => {}
                Err(error) => panic!("unexpected validation result: {error}"),
            }
        }
    });
    assert_eq!(winners, 1);
    assert_eq!(replay.store.len().unwrap(), 1);
}

#[test]
fn offer_id_is_scoped_to_the_authenticated_issuer() {
    let (_, root_pk, sk) = site_keys();
    let offer = sample_offer();
    let other = OfflineCredentialOffer {
        issuer_did: DidUri::new("did:web:other.example").unwrap(),
        ..offer.clone()
    };
    let replay = InMemoryReplayCache::new();
    for offer in [offer, other] {
        let wire = build_offer(&offer, &sk).unwrap().encode().unwrap();
        let accepted = validate_offer(&wire, &offer.issuer_did, &root_pk, NOW_MS, &replay)
            .expect("first offer for this issuer");
        assert_eq!(accepted.offer, offer);
        assert!(matches!(
            validate_offer(&wire, &offer.issuer_did, &root_pk, NOW_MS, &replay),
            Err(OfferError::Replayed)
        ));
    }
    assert_eq!(replay.len().unwrap(), 2);
}

#[test]
fn full_replay_cache_rejects_new_claims_and_preserves_existing_claims() {
    let (did, root_pk, sk) = site_keys();
    let replay = InMemoryReplayCache::new();
    let offer = sample_offer();
    let wire = build_offer(&offer, &sk).unwrap().encode().unwrap();
    validate_offer(&wire, &did, &root_pk, NOW_MS, &replay).unwrap();
    for entry in 0..MAX_REDEEMED_OFFERS - 1 {
        assert!(replay
            .redeem_once(&did, (entry as u128).to_be_bytes())
            .unwrap());
    }
    let new_offer = OfflineCredentialOffer {
        offer_id: [0x55; 16],
        ..offer
    };
    let new_wire = build_offer(&new_offer, &sk).unwrap().encode().unwrap();
    assert!(matches!(
        validate_offer(&new_wire, &did, &root_pk, NOW_MS, &replay),
        Err(OfferError::ReplayCache(ReplayCacheError::AtCapacity))
    ));
    assert!(matches!(
        validate_offer(&wire, &did, &root_pk, NOW_MS, &replay),
        Err(OfferError::Replayed)
    ));
    assert_eq!(replay.len().unwrap(), MAX_REDEEMED_OFFERS);
}

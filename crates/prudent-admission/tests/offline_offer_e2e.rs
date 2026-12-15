//! End-to-end coverage for the offline (QR-bound) Credential Offer
//! flow (Phase 1B.3, ADR-0020).
//!
//! The deployed path verifies the scoped delivery and logged membership
//! before redemption. Historical delivery envelopes also supply locked inputs
//! for parser tests and storage-format tests.

#[path = "support/rac_world.rs"]
mod support;

use ed25519_dalek::SigningKey;
use prudent_admission::issuer::offline_offer::{
    build_offer_for_deployment, decode_qr, encode_qr, validate_offer_for_deployment,
    InMemoryReplayCache, OfferError, ReplayCache, ReplayCacheError, ValidatedOffer,
    MAX_REDEEMED_OFFERS,
};
use prudent_core::codec::cose_sign1::Ed25519Envelope;
use prudent_core::credentials::offline_offer::MAX_OFFER_CREDENTIAL_BYTES;
use prudent_core::credentials::{AdmissionAudience, DidUri, OfflineCredentialOffer};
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

// Keep historical wire and storage fingerprints reproducible without exposing
// an unscoped redemption entry point in the Admission crate.
fn sign_fixture_offer(
    offer: &OfflineCredentialOffer,
    key: &SigningKey,
) -> Result<Ed25519Envelope, OfferError> {
    Ok(Ed25519Envelope::sign(
        offer.encode_payload(),
        prudent_core::codec::CosePurpose::OfflineOffer,
        key,
    )?)
}

fn historical_fixture(
    wire: &[u8],
    issuer: &DidUri,
    key: &ed25519_dalek::VerifyingKey,
    check_expiry: impl FnOnce(u64) -> Result<(), OfferError>,
) -> Result<OfflineCredentialOffer, OfferError> {
    let envelope = Ed25519Envelope::decode_with_limit(
        wire,
        prudent_core::credentials::offline_offer::MAX_OFFER_PAYLOAD + 128,
    )?;
    let offer = OfflineCredentialOffer::decode_from_envelope(&envelope)?;
    if &offer.issuer_did != issuer {
        return Err(OfferError::IssuerDidMismatch {
            expected: issuer.as_str().into(),
            actual: offer.issuer_did.as_str().into(),
        });
    }
    check_expiry(offer.expires_at)?;
    envelope.verify(prudent_core::codec::CosePurpose::OfflineOffer, key)?;
    Ok(offer)
}

fn record_fixture(
    offer: OfflineCredentialOffer,
    replay: &dyn ReplayCache,
) -> Result<ValidatedOffer, OfferError> {
    if !replay.redeem_once(&offer.issuer_did, offer.offer_id)? {
        return Err(OfferError::Replayed);
    }
    Ok(ValidatedOffer { offer })
}

fn redeem_fixture(
    wire: &[u8],
    issuer: &DidUri,
    key: &ed25519_dalek::VerifyingKey,
    now: u64,
    replay: &dyn ReplayCache,
) -> Result<ValidatedOffer, OfferError> {
    let offer = historical_fixture(wire, issuer, key, |expires_at| {
        if now > expires_at {
            return Err(OfferError::Time(
                prudent_core::clock::DecisionTimeError::Expired {
                    now,
                    valid_until: expires_at,
                },
            ));
        }
        Ok(())
    })?;
    record_fixture(offer, replay)
}

#[test]
fn happy_path_round_trip_through_qr() {
    let (did, root_pk, sk) = site_keys();
    let offer = sample_offer();
    let envelope = sign_fixture_offer(&offer, &sk).expect("build test artifact");
    let envelope_bytes = envelope.encode().expect("envelope encodes");
    let qr_string = encode_qr(&envelope_bytes);
    assert!(qr_string
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));

    let decoded_envelope_bytes = decode_qr(&qr_string).expect("qr decodes");
    let replay = InMemoryReplayCache::new();
    let validated = redeem_fixture(&decoded_envelope_bytes, &did, &root_pk, NOW_MS, &replay)
        .expect("offer must validate");
    assert_eq!(validated.offer, offer);
    assert_eq!(validated.credential_bytes(), &offer.credential[..]);
    assert_eq!(replay.len().unwrap(), 1);
}

#[test]
fn scoped_offline_offer_authenticates_delivery_and_membership_before_redemption() {
    use prudent_core::{clock::FixedClock, codec::CosePurpose, identity::PubkeyThumbprint};

    let audience = AdmissionAudience::new([0x36; 32]).unwrap();
    let mut other = *audience.as_bytes();
    other[31] ^= 1;
    let other = AdmissionAudience::new(other).unwrap();
    let mut world = support::World::new(0);
    world.publish_for_audience(NOW_MS, Some(&audience));
    let site = &world.sites[0];
    let device = world.vc.subject_pubkey_thumbprint;
    let verifier = world.verifier.with_admission_audience(audience);
    let foreign = world.verifier.with_admission_audience(other);
    let replay = InMemoryReplayCache::new();
    let time = || FixedClock::new(NOW_MS).decision();
    let offer = OfflineCredentialOffer {
        issuer_did: site.did.clone(),
        credential: world.evidence.envelope.encode().unwrap(),
        offer_id: [0x73; 16],
        expires_at: EXPIRES_MS,
    };
    let wire = decode_qr(&encode_qr(
        &build_offer_for_deployment(&offer, &site.secret, &audience)
            .unwrap()
            .encode()
            .unwrap(),
    ))
    .unwrap();
    let historical = sign_fixture_offer(&offer, &site.secret.ed25519)
        .unwrap()
        .encode()
        .unwrap();
    assert!(matches!(
        validate_offer_for_deployment(&historical, &site.did, &device, &verifier, time(), &replay),
        Err(OfferError::EnvelopeDecode(_))
    ));
    assert!(matches!(
        validate_offer_for_deployment(&wire, &site.did, &device, &world.verifier, time(), &replay),
        Err(OfferError::DeploymentPolicy)
    ));
    assert!(matches!(
        validate_offer_for_deployment(&wire, &site.did, &device, &foreign, time(), &replay),
        Err(OfferError::EnvelopeDecode(_))
    ));
    assert!(matches!(
        validate_offer_for_deployment(
            &wire,
            &site.did,
            &device,
            &verifier,
            FixedClock::new(EXPIRES_MS).decision(),
            &replay,
        ),
        Err(OfferError::Time(
            prudent_core::clock::DecisionTimeError::Expired { .. }
        ))
    ));
    let mut wrong_device = device.0;
    wrong_device[31] ^= 1;
    assert!(matches!(
        validate_offer_for_deployment(
            &wire,
            &site.did,
            &PubkeyThumbprint(wrong_device),
            &verifier,
            time(),
            &replay,
        ),
        Err(OfferError::CredentialDeviceMismatch)
    ));
    assert!(matches!(
        build_offer_for_deployment(&offer, &site.secret, &other),
        Err(OfferError::MemberSignature(_))
    ));
    // An issuer can produce an internally inconsistent offer. Delivery
    // authentication alone does not authorize the embedded credential.
    let mismatched = Ed25519Envelope::sign(
        offer.encode_payload(),
        other.context(CosePurpose::OfflineOffer),
        &site.secret.ed25519,
    )
    .unwrap()
    .encode()
    .unwrap();
    assert!(matches!(
        validate_offer_for_deployment(&mismatched, &site.did, &device, &foreign, time(), &replay),
        Err(OfferError::Membership(_))
    ));
    let mut broken = world.evidence.envelope.clone();
    broken.receipt.inclusion.checkpoint.root_hash[31] ^= 1;
    let invalid = build_offer_for_deployment(
        &OfflineCredentialOffer {
            credential: broken.encode().unwrap(),
            ..offer.clone()
        },
        &site.secret,
        &audience,
    )
    .unwrap()
    .encode()
    .unwrap();
    assert!(matches!(
        validate_offer_for_deployment(&invalid, &site.did, &device, &verifier, time(), &replay),
        Err(OfferError::Membership(_))
    ));
    assert!(replay.is_empty().unwrap());
    let redeemed =
        validate_offer_for_deployment(&wire, &site.did, &device, &verifier, time(), &replay)
            .unwrap();
    assert_eq!(redeemed.credential_bytes(), offer.credential);
    assert!(matches!(
        validate_offer_for_deployment(&wire, &site.did, &device, &verifier, time(), &replay),
        Err(OfferError::Replayed)
    ));
    struct InterruptedReplay<'a> {
        store: &'a InMemoryReplayCache,
        clock: FixedClock,
    }
    impl ReplayCache for InterruptedReplay<'_> {
        fn redeem_once(
            &self,
            issuer: &DidUri,
            offer_id: [u8; 16],
        ) -> Result<bool, ReplayCacheError> {
            let recorded = self.store.redeem_once(issuer, offer_id)?;
            self.clock.set(NOW_MS - 1);
            Ok(recorded)
        }
    }
    let next = build_offer_for_deployment(
        &OfflineCredentialOffer {
            offer_id: [0x74; 16],
            ..offer.clone()
        },
        &site.secret,
        &audience,
    )
    .unwrap()
    .encode()
    .unwrap();
    let store = InterruptedReplay {
        store: &replay,
        clock: FixedClock::new(NOW_MS),
    };
    assert!(matches!(
        validate_offer_for_deployment(
            &next,
            &site.did,
            &device,
            &verifier,
            store.clock.decision(),
            &store
        ),
        Err(OfferError::Time(_)) | Err(OfferError::Membership(_))
    ));
    assert!(matches!(
        validate_offer_for_deployment(&next, &site.did, &device, &verifier, time(), &replay),
        Err(OfferError::Replayed)
    ));

    let mut cutover = support::World::new(0);
    cutover.publish_for_audience(NOW_MS, Some(&other));
    let reissued = OfflineCredentialOffer {
        credential: cutover.evidence.envelope.encode().unwrap(),
        ..offer
    };
    let reissued = build_offer_for_deployment(&reissued, &cutover.sites[0].secret, &other)
        .unwrap()
        .encode()
        .unwrap();
    let cutover_verifier = cutover.verifier.with_admission_audience(other);
    assert!(matches!(
        validate_offer_for_deployment(
            &reissued,
            &site.did,
            &device,
            &cutover_verifier,
            time(),
            &replay
        ),
        Err(OfferError::Replayed)
    ));
}

#[test]
fn validate_rejects_tampered_credential_bytes() {
    let (did, root_pk, sk) = site_keys();
    let offer = sample_offer();
    let envelope = sign_fixture_offer(&offer, &sk).expect("build test artifact");
    let mut bytes = envelope.encode().expect("envelope encodes");

    // Flip a byte deep in the envelope payload — should land in the
    // CBOR-encoded `credential` field. The envelope signature is
    // over the full payload so any flip invalidates it.
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x01;

    let replay = InMemoryReplayCache::new();
    let err = redeem_fixture(&bytes, &did, &root_pk, NOW_MS, &replay).unwrap_err();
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
    let envelope_bytes = sign_fixture_offer(&offer, &sk)
        .expect("build test artifact")
        .encode()
        .expect("encode");

    let replay = InMemoryReplayCache::new();
    let err = redeem_fixture(&envelope_bytes, &did, &root_pk, NOW_MS, &replay).unwrap_err();
    assert!(matches!(
        err,
        OfferError::Time(prudent_core::clock::DecisionTimeError::Expired { .. })
    ));
    assert!(
        replay.is_empty().unwrap(),
        "expired offer must not burn replay slot"
    );
}

#[test]
fn validate_rejects_wrong_issuer_did() {
    let (_, root_pk, sk) = site_keys();
    let offer = sample_offer();
    let envelope_bytes = sign_fixture_offer(&offer, &sk)
        .expect("build test artifact")
        .encode()
        .expect("encode");

    let unexpected = DidUri::new("did:web:attacker.example").unwrap();
    let replay = InMemoryReplayCache::new();
    let err = redeem_fixture(&envelope_bytes, &unexpected, &root_pk, NOW_MS, &replay).unwrap_err();
    assert!(matches!(err, OfferError::IssuerDidMismatch { .. }));
}

#[test]
fn validate_rejects_wrong_signing_key() {
    let (did, _, sk) = site_keys();
    let offer = sample_offer();
    let envelope_bytes = sign_fixture_offer(&offer, &sk)
        .expect("build test artifact")
        .encode()
        .expect("encode");

    // Caller pins the WRONG site's Ed25519 root key.
    let (ks_other, _) = derive_keyset_from_seed([0xAB; 32]);
    let wrong_pk = ks_other.ed25519;

    let replay = InMemoryReplayCache::new();
    let err = redeem_fixture(&envelope_bytes, &did, &wrong_pk, NOW_MS, &replay).unwrap_err();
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
    let envelope_bytes = sign_fixture_offer(&offer, &sk)
        .expect("build test artifact")
        .encode()
        .expect("encode");

    let replay = InMemoryReplayCache::new();
    // First redemption succeeds.
    redeem_fixture(&envelope_bytes, &did, &root_pk, NOW_MS, &replay).expect("first redemption");

    // Second redemption must fail with the replay discriminator.
    let err = redeem_fixture(&envelope_bytes, &did, &root_pk, NOW_MS, &replay).unwrap_err();
    assert!(matches!(err, OfferError::Replayed));
}

#[test]
fn validate_rejects_qr_garbage() {
    // base64url 'aGVsbG8' decodes fine ("hello") but the resulting
    // bytes are not a COSE_Sign1 envelope.
    let bytes = decode_qr("aGVsbG8").expect("base64url decodes");
    let (did, root_pk, _) = site_keys();
    let replay = InMemoryReplayCache::new();
    let err = redeem_fixture(&bytes, &did, &root_pk, NOW_MS, &replay).unwrap_err();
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
    let envelope_bytes = sign_fixture_offer(&offer, &sk)
        .expect("build test artifact")
        .encode()
        .expect("encode");

    let replay = InMemoryReplayCache::new();
    let err = redeem_fixture(&envelope_bytes, &did, &root_pk, NOW_MS, &replay).unwrap_err();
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
    let envelope = sign_fixture_offer(&offer, &sk).expect("build test artifact");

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
    let err = redeem_fixture(&bytes, &did, &root_pk, NOW_MS, &replay).unwrap_err();
    assert!(matches!(err, OfferError::EnvelopeDecode(_)));
    assert!(replay.is_empty().unwrap());
    redeem_fixture(&envelope.encode().unwrap(), &did, &root_pk, NOW_MS, &replay)
        .expect("the authenticated offer can still be redeemed");
    assert!(matches!(
        redeem_fixture(&bytes, &did, &root_pk, NOW_MS, &replay),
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
    let err = redeem_fixture(&envelope_bytes, &did, &root_pk, NOW_MS, &replay).unwrap_err();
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
    let envelope_bytes = sign_fixture_offer(&offer, &sk)
        .expect("build test artifact")
        .encode()
        .expect("encode");

    let replay = InMemoryReplayCache::new();
    // now == expires_at must STILL be valid (the spec rejects only
    // when now > expires_at).
    redeem_fixture(&envelope_bytes, &did, &root_pk, offer.expires_at, &replay)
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
    let wire = sign_fixture_offer(&offer, &sk).unwrap().encode().unwrap();
    let replay = ContendedReplayCache {
        contenders: Barrier::new(WORKERS),
        store: InMemoryReplayCache::new(),
    };

    let mut winners = 0;
    thread::scope(|scope| {
        let workers: Vec<_> = (0..WORKERS)
            .map(|_| scope.spawn(|| redeem_fixture(&wire, &did, &root_pk, NOW_MS, &replay)))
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
        let wire = sign_fixture_offer(&offer, &sk).unwrap().encode().unwrap();
        let accepted = redeem_fixture(&wire, &offer.issuer_did, &root_pk, NOW_MS, &replay)
            .expect("first offer for this issuer");
        assert_eq!(accepted.offer, offer);
        assert!(matches!(
            redeem_fixture(&wire, &offer.issuer_did, &root_pk, NOW_MS, &replay),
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
    let wire = sign_fixture_offer(&offer, &sk).unwrap().encode().unwrap();
    redeem_fixture(&wire, &did, &root_pk, NOW_MS, &replay).unwrap();
    for entry in 0..MAX_REDEEMED_OFFERS - 1 {
        assert!(replay
            .redeem_once(&did, (entry as u128).to_be_bytes())
            .unwrap());
    }
    let new_offer = OfflineCredentialOffer {
        offer_id: [0x55; 16],
        ..offer
    };
    let new_wire = sign_fixture_offer(&new_offer, &sk)
        .unwrap()
        .encode()
        .unwrap();
    assert!(matches!(
        redeem_fixture(&new_wire, &did, &root_pk, NOW_MS, &replay),
        Err(OfferError::ReplayCache(ReplayCacheError::AtCapacity))
    ));
    assert!(matches!(
        redeem_fixture(&wire, &did, &root_pk, NOW_MS, &replay),
        Err(OfferError::Replayed)
    ));
    assert_eq!(replay.len().unwrap(), MAX_REDEEMED_OFFERS);
}

#[cfg(all(feature = "durable-status", unix, not(madsim)))]
mod durable {
    use std::{
        fs,
        path::PathBuf,
        process::Command,
        sync::{Arc, Barrier, Mutex},
        thread,
    };

    use prudent_admission::issuer::offline_offer::{
        SqliteReplayCache, SqliteReplayCacheError, MAX_DURABLE_REDEEMED_OFFERS,
    };

    use prudent_core::clock::{DecisionTime, DecisionTimeError, IntervalClock, TimeInterval};

    use super::*;

    const STORE_ID: [u8; 32] = [0xB3; 32];
    const CHILD_PATH: &str = "PRUDENT_OFFLINE_REDEMPTION_CHILD_DATABASE";

    fn redeem_fixture_with_time(
        wire: &[u8],
        issuer: &DidUri,
        key: &ed25519_dalek::VerifyingKey,
        time: DecisionTime,
        replay: &dyn ReplayCache,
    ) -> Result<ValidatedOffer, OfferError> {
        let check = |expires_at| Ok(time.check_interval_until(expires_at).map(|_| ())?);
        let offer = historical_fixture(wire, issuer, key, check)?;
        check(offer.expires_at)?;
        let result = record_fixture(offer, replay)?;
        check(result.offer.expires_at)?;
        Ok(result)
    }

    #[test]
    fn persisted_claim_survives_worker_exit() {
        let audience = AdmissionAudience::new([0x36; 32]).unwrap();
        let mut world = support::World::new(0);
        world.publish_for_audience(NOW_MS, Some(&audience));
        let site = &world.sites[0];
        let device = world.vc.subject_pubkey_thumbprint;
        let verifier = world.verifier.with_admission_audience(audience);
        let offer = OfflineCredentialOffer {
            issuer_did: site.did.clone(),
            credential: world.evidence.envelope.encode().unwrap(),
            offer_id: sample_offer().offer_id,
            expires_at: EXPIRES_MS,
        };
        let wire = build_offer_for_deployment(&offer, &site.secret, &audience)
            .unwrap()
            .encode()
            .unwrap();
        let redeem = |store: &SqliteReplayCache| {
            validate_offer_for_deployment(
                &wire,
                &site.did,
                &device,
                &verifier,
                prudent_core::clock::FixedClock::new(NOW_MS).decision(),
                store,
            )
        };
        let historical = sign_fixture_offer(&offer, &site.secret.ed25519)
            .unwrap()
            .encode()
            .unwrap();

        if let Some(path) = std::env::var_os(CHILD_PATH) {
            let replay = SqliteReplayCache::open_existing(&PathBuf::from(path), STORE_ID).unwrap();
            assert!(matches!(
                validate_offer_for_deployment(
                    &historical,
                    &site.did,
                    &device,
                    &verifier,
                    prudent_core::clock::FixedClock::new(NOW_MS).decision(),
                    &replay,
                ),
                Err(OfferError::EnvelopeDecode(_))
            ));
            redeem(&replay).unwrap();
            // Leave the committed WAL in place without closing SQLite.
            std::process::exit(0);
        }

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("offline-offers.sqlite");
        SqliteReplayCache::initialize(&path, STORE_ID).unwrap();
        let worker = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "durable::persisted_claim_survives_worker_exit"])
            .env(CHILD_PATH, &path)
            .output()
            .unwrap();
        assert!(
            worker.status.success(),
            "child redemption failed: {} {}",
            String::from_utf8_lossy(&worker.stdout),
            String::from_utf8_lossy(&worker.stderr)
        );

        let replay = SqliteReplayCache::open_existing(&path, STORE_ID).unwrap();
        assert!(matches!(redeem(&replay), Err(OfferError::Replayed)));
        let other = DidUri::new("did:web:other.example").unwrap();
        assert!(replay.redeem_once(&other, offer.offer_id).unwrap());
    }

    #[test]
    fn durable_claim_matches_independent_digest() {
        let wire =
            include_bytes!("../../../spec/vectors/credentials/positive/offline-offer-001.cbor");
        let digest =
            include_str!("../../../spec/vectors/credentials/offline-offer-001-claim.sha256");
        let issuer = DidUri::new("did:web:site-a.example").unwrap();
        let (keys, _) = derive_keyset_from_seed([0x50; 32]);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("offline-offers.sqlite");
        SqliteReplayCache::initialize(&path, STORE_ID).unwrap();
        let store = SqliteReplayCache::open_existing(&path, STORE_ID).unwrap();
        redeem_fixture(wire, &issuer, &keys.ed25519, 1_700_000_000_000, &store).unwrap();
        let recorded: String = rusqlite::Connection::open(&path)
            .unwrap()
            .query_row(
                "SELECT lower(hex(claim)) FROM prudent_offline_claims",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(recorded, digest.trim());
        drop(store);
        let reopened = SqliteReplayCache::open_existing(&path, STORE_ID).unwrap();
        assert!(matches!(
            redeem_fixture(wire, &issuer, &keys.ed25519, 1_700_000_000_000, &reopened),
            Err(OfferError::Replayed)
        ));
    }

    #[test]
    fn supervised_restore_requires_the_exact_authenticated_claim_history() {
        const NOW: u64 = 1_700_000_000_000;
        let first =
            include_bytes!("../../../spec/vectors/credentials/positive/offline-offer-001.cbor");
        let second =
            include_bytes!("../../../spec/vectors/credentials/positive/offline-offer-002.cbor");
        let fresh =
            include_bytes!("../../../spec/vectors/credentials/positive/offline-offer-003.cbor");
        let witness =
            include_str!("../../../spec/vectors/credentials/offline-offer-recovery.sha256");
        #[derive(Debug)]
        struct Bounds(Result<TimeInterval, DecisionTimeError>);
        impl IntervalClock for Bounds {
            fn checked_interval(&self) -> Result<TimeInterval, DecisionTimeError> {
                self.0
            }
        }
        let clock = |early, late| {
            DecisionTime::from_interval_clock(Arc::new(Bounds(TimeInterval::new(early, late))))
        };
        let (keys, _) = derive_keyset_from_seed([0x50; 32]);
        let issuer = DidUri::new("did:web:site-a.example").unwrap();
        let redeem = |wire: &[u8], store: &SqliteReplayCache| {
            redeem_fixture_with_time(wire, &issuer, &keys.ed25519, clock(NOW, NOW + 1), store)
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("original.sqlite");
        let older = dir.path().join("older.sqlite");
        let current = dir.path().join("current.sqlite");
        SqliteReplayCache::initialize(&path, STORE_ID).unwrap();
        let store = SqliteReplayCache::open_existing(&path, STORE_ID).unwrap();
        redeem(first, &store).unwrap();
        drop(store);
        fs::copy(&path, &older).unwrap();
        let store = SqliteReplayCache::open_existing(&path, STORE_ID).unwrap();
        redeem(second, &store).unwrap();
        let digest = store.durable_fingerprint().unwrap();
        assert_eq!(
            digest
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>(),
            witness.trim(),
        );
        drop(store);
        fs::copy(&path, &current).unwrap();

        assert!(matches!(
            SqliteReplayCache::open_recovered(&older, STORE_ID, digest),
            Err(SqliteReplayCacheError::RecoveryMismatch)
        ));
        let fork = SqliteReplayCache::open_existing(&older, STORE_ID).unwrap();
        redeem(fresh, &fork).unwrap();
        drop(fork);
        assert!(matches!(
            SqliteReplayCache::open_recovered(&older, STORE_ID, digest),
            Err(SqliteReplayCacheError::RecoveryMismatch)
        ));
        let restored = SqliteReplayCache::open_recovered(&current, STORE_ID, digest).unwrap();
        for spent in [first.as_slice(), second.as_slice()] {
            assert!(matches!(
                redeem(spent, &restored),
                Err(OfferError::Replayed)
            ));
        }
        let envelope = Ed25519Envelope::decode(fresh).unwrap();
        let offer = OfflineCredentialOffer::decode_from_envelope(&envelope).unwrap();
        let unavailable = DecisionTime::from_interval_clock(Arc::new(Bounds(Err(
            DecisionTimeError::InvalidInterval,
        ))));
        let expiry = clock(offer.expires_at - 1, offer.expires_at);
        for time in [unavailable, expiry] {
            assert!(matches!(
                redeem_fixture_with_time(fresh, &issuer, &keys.ed25519, time, &restored),
                Err(OfferError::Time(_))
            ));
        }
        assert_eq!(restored.durable_fingerprint().unwrap(), digest);
        assert_eq!(
            redeem(fresh, &restored).unwrap().credential_bytes(),
            offer.credential
        );
        let next =
            include_bytes!("../../../spec/vectors/credentials/positive/offline-offer-004.cbor");
        #[derive(Debug)]
        struct Interrupted(Mutex<std::vec::IntoIter<Result<TimeInterval, DecisionTimeError>>>);
        impl IntervalClock for Interrupted {
            fn checked_interval(&self) -> Result<TimeInterval, DecisionTimeError> {
                self.0.lock().unwrap().next().unwrap()
            }
        }
        let time = DecisionTime::from_interval_clock(Arc::new(Interrupted(Mutex::new(
            vec![
                Ok(TimeInterval::at(NOW)),
                Ok(TimeInterval::at(NOW)),
                Ok(TimeInterval::at(NOW)),
                Err(DecisionTimeError::InvalidInterval),
            ]
            .into_iter(),
        ))));
        assert!(matches!(
            redeem_fixture_with_time(next, &issuer, &keys.ed25519, time, &restored),
            Err(OfferError::Time(_))
        ));
        assert!(matches!(redeem(next, &restored), Err(OfferError::Replayed)));
    }

    #[test]
    fn independent_connections_share_one_redemption() {
        let (issuer, public_key, signing_key) = site_keys();
        let wire = sign_fixture_offer(&sample_offer(), &signing_key)
            .unwrap()
            .encode()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("offline-offers.sqlite");
        SqliteReplayCache::initialize(&path, STORE_ID).unwrap();
        let first = SqliteReplayCache::open_existing(&path, STORE_ID).unwrap();
        let second = SqliteReplayCache::open_existing(&path, STORE_ID).unwrap();
        let start = Barrier::new(2);
        let results = thread::scope(|scope| {
            let handles = [&first, &second].map(|replay| {
                scope.spawn(|| {
                    start.wait();
                    redeem_fixture(&wire, &issuer, &public_key, NOW_MS, replay)
                })
            });
            handles.map(|worker| worker.join().unwrap())
        });
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        for (result, replay) in results.into_iter().zip([&first, &second]) {
            if let Err(error) = result {
                assert!(matches!(
                    error,
                    OfferError::Replayed | OfferError::ReplayCache(ReplayCacheError::Unavailable)
                ));
                assert!(matches!(
                    redeem_fixture(&wire, &issuer, &public_key, NOW_MS, replay),
                    Err(OfferError::Replayed)
                ));
            }
        }
    }

    #[test]
    fn durable_store_checks_identity_and_refuses_implicit_initialization() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("offline-offers.sqlite");
        assert!(SqliteReplayCache::open_existing(&path, STORE_ID).is_err());
        assert!(!path.exists());
        assert!(matches!(
            SqliteReplayCache::initialize(&path, [0; 32]),
            Err(SqliteReplayCacheError::EmptyId)
        ));
        assert!(!path.exists());
        SqliteReplayCache::initialize(&path, STORE_ID).unwrap();
        assert!(SqliteReplayCache::initialize(&path, STORE_ID).is_err());
        assert!(matches!(
            SqliteReplayCache::open_existing(&path, [0xC4; 32]),
            Err(SqliteReplayCacheError::StoreMismatch)
        ));

        rusqlite::Connection::open(&path)
            .unwrap()
            .execute("CREATE TABLE unexpected (x INTEGER)", [])
            .unwrap();
        assert!(matches!(
            SqliteReplayCache::open_existing(&path, STORE_ID),
            Err(SqliteReplayCacheError::Format("unexpected schema object"))
        ));
    }

    #[test]
    fn unavailable_writer_leaves_offer_available_for_retry() {
        let (issuer, public_key, signing_key) = site_keys();
        let wire = sign_fixture_offer(&sample_offer(), &signing_key)
            .unwrap()
            .encode()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("offline-offers.sqlite");
        SqliteReplayCache::initialize(&path, STORE_ID).unwrap();
        let replay = SqliteReplayCache::open_existing(&path, STORE_ID).unwrap();
        let mut other = rusqlite::Connection::open(&path).unwrap();
        let reservation = other
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .unwrap();

        assert!(matches!(
            redeem_fixture(&wire, &issuer, &public_key, NOW_MS, &replay),
            Err(OfferError::ReplayCache(ReplayCacheError::Unavailable))
        ));
        reservation.rollback().unwrap();
        redeem_fixture(&wire, &issuer, &public_key, NOW_MS, &replay)
            .expect("offer remains available after the writer lock is released");
    }

    #[test]
    fn durable_capacity_preserves_prior_claims() {
        let (issuer, public_key, signing_key) = site_keys();
        let offer = sample_offer();
        let wire = sign_fixture_offer(&offer, &signing_key)
            .unwrap()
            .encode()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("offline-offers.sqlite");
        SqliteReplayCache::initialize(&path, STORE_ID).unwrap();
        let replay = SqliteReplayCache::open_existing(&path, STORE_ID).unwrap();
        redeem_fixture(&wire, &issuer, &public_key, NOW_MS, &replay).unwrap();

        // Occupy the final sequence slot without writing all preceding rows.
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute(
                "INSERT INTO prudent_offline_claims (sequence, claim) VALUES (?1, ?2)",
                rusqlite::params![MAX_DURABLE_REDEEMED_OFFERS, [0xE2u8; 32].as_slice()],
            )
            .unwrap();
        let fresh = OfflineCredentialOffer {
            offer_id: [0xE4; 16],
            ..offer
        };
        let fresh_wire = sign_fixture_offer(&fresh, &signing_key)
            .unwrap()
            .encode()
            .unwrap();
        assert!(matches!(
            redeem_fixture(&fresh_wire, &issuer, &public_key, NOW_MS, &replay),
            Err(OfferError::ReplayCache(ReplayCacheError::AtCapacity))
        ));
        assert!(matches!(
            redeem_fixture(&wire, &issuer, &public_key, NOW_MS, &replay),
            Err(OfferError::Replayed)
        ));
    }
}

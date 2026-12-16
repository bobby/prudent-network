//! ADR-0105: independently revocable Deltas through production verification/RAC.
#[path = "support/rac_world.rs"]
mod support;

use prudent_admission::{
    issuer::rac::{ChallengeStore, InMemoryChallengeStore, RacError},
    verifier::{
        RawStatusBucketProvider, StatusBucketProvider, StatusError, StatusRollback, Verifier,
        VerifierError, VerifierInput,
    },
};
use prudent_core::{
    capability::{Scope, ScopeSet},
    clock::{DecisionTimeError, FixedClock},
    codec::{cose_sign1::Ed25519Envelope, CosePurpose},
    credentials::{CapabilityDelta, DidUri, StatusListRef},
    status_list::{StatusListBucket, StatusListBucketError},
};
use std::sync::Arc;
use support::{World, LOG, NOW};

const DELTA_ID: [u8; 16] = [0xD5; 16];
const DELTA_URL: &str = "https://site2.example/delta-status";

fn world(removal: bool) -> World {
    let mut w = World::scoped(2);
    if !removal {
        w.vc.capabilities = ScopeSet::from_strings(["audit.read"]).unwrap();
    }
    w.deltas.push(CapabilityDelta {
        delta_id: DELTA_ID,
        vc_id_ref: w.vc.vc_id,
        issuer: w.vc.issuer.clone(),
        added_capabilities: if removal {
            ScopeSet::new()
        } else {
            ScopeSet::from_strings(["mesh.peer"]).unwrap()
        },
        removed_capabilities: if removal {
            ScopeSet::from_strings(["audit.read"]).unwrap()
        } else {
            ScopeSet::new()
        },
        valid_from: NOW - 1,
        valid_until: NOW + 86_400_000,
        status_list_ref: StatusListRef::new(DELTA_URL, 0, 11).unwrap(),
    });
    w.publish_status(&w.deltas[0].status_list_ref, 2, None, NOW);
    w.publish(NOW);
    w
}

fn input(w: &World, time: prudent_core::clock::DecisionTime) -> VerifierInput {
    VerifierInput {
        evidence: w.evidence.clone(),
        required_capability: Scope::admission("mesh.peer").unwrap(),
        time,
    }
}

fn bucket(w: &World) -> StatusListBucket {
    StatusListBucket::decode_payload(&w.raw.fetch_envelope(DELTA_URL).unwrap().payload).unwrap()
}

fn put(w: &World, bucket: StatusListBucket, signer: usize) {
    w.raw.insert(
        DELTA_URL,
        Ed25519Envelope::sign(
            bucket.encode_payload(),
            CosePurpose::StatusBucket,
            &w.sites[signer].secret.ed25519,
        )
        .unwrap(),
    );
}

#[test]
fn fresh_unrevoked_addition_and_removal_keep_chain_and_group_ceilings() {
    for removal in [false, true] {
        let w = world(removal);
        let verified = w
            .verifier
            .verify(input(&w, FixedClock::new(NOW).decision()))
            .unwrap();
        assert!(verified
            .effective_capabilities
            .contains(&Scope::admission("mesh.peer").unwrap()));
        assert_eq!(
            verified
                .effective_capabilities
                .contains(&Scope::admission("audit.read").unwrap()),
            !removal
        );
        assert!(!verified
            .effective_capabilities
            .contains(&Scope::admission("admin.site").unwrap()));
    }
}

#[test]
fn revoked_addition_and_removal_reject_instead_of_silently_skipping() {
    for removal in [false, true] {
        let w = world(removal);
        w.publish_status(&w.deltas[0].status_list_ref, 2, Some(11), NOW);
        assert!(
            matches!(w.verifier.verify(input(&w, FixedClock::new(NOW).decision())),
            Err(VerifierError::DeltaRevoked { delta_id }) if delta_id == DELTA_ID)
        );
    }
}

#[test]
fn established_polling_withdraws_authority_from_a_revoked_delta() {
    use prudent_admission::agents::{PollerConfig, RevocationPoller};

    for removal in [false, true] {
        let w = world(removal);
        let clock = Arc::new(FixedClock::new(NOW));
        let verified = w.verifier.verify(input(&w, clock.decision())).unwrap();
        let (poller, _) =
            RevocationPoller::new(w.source.clone(), PollerConfig::default(), clock.clone());
        poller.register_verified_member(&verified).unwrap();
        assert_eq!(poller.tick(clock.decision()).unwrap().members.len(), 1);

        w.publish_status(&w.deltas[0].status_list_ref, 2, Some(11), NOW);
        let state = poller.tick(clock.decision()).unwrap();
        assert!(state.members.is_empty());
        assert!(state
            .revoked_thumbprints
            .contains(&verified.claim.subject_pubkey_thumbprint));
        assert!(
            verified.check_time().is_ok(),
            "original authority deadline is still in the future"
        );
    }
}

#[test]
fn missing_delta_bucket_is_a_discriminated_failure() {
    let w = world(false);
    w.raw.remove(DELTA_URL);
    assert!(matches!(
        w.verifier
            .verify(input(&w, FixedClock::new(NOW).decision())),
        Err(VerifierError::DeltaStatusFetch {
            delta_id: DELTA_ID,
            source: StatusError::NotFound(_)
        })
    ));
}

#[test]
fn signed_foreign_issuer_url_and_bucket_number_cannot_substitute_for_delta_status() {
    for field in ["issuer", "url", "number"] {
        let w = world(false);
        let mut b = bucket(&w);
        let signer = match field {
            "issuer" => {
                b.issuer_did = w.sites[0].did.clone();
                0
            }
            "url" => {
                b.bucket_url = "https://site2.example/another-list".into();
                2
            }
            _ => {
                b.bucket = 1;
                2
            }
        };
        put(&w, b, signer);
        let result = w
            .verifier
            .verify(input(&w, FixedClock::new(NOW).decision()));
        let Err(VerifierError::DeltaStatusFetch { delta_id, source }) = result else {
            panic!("{field}: {result:?}")
        };
        assert_eq!(delta_id, DELTA_ID);
        assert!(matches!(
            (field, source),
            ("issuer", StatusError::IssuerMismatch { .. })
                | ("url", StatusError::BucketUrlMismatch { .. })
                | ("number", StatusError::BucketMismatch { .. })
        ));
    }
}

#[test]
fn expired_future_malformed_and_out_of_range_delta_status_reject() {
    for kind in ["expired", "future", "malformed", "index"] {
        let mut w = world(false);
        let mut b = bucket(&w);
        match kind {
            "expired" => {
                b.issued_at = NOW - 1000;
                b.valid_until = NOW;
            }
            "future" => {
                b.issued_at = NOW + 1;
                b.valid_until = NOW + 1000;
            }
            "malformed" => b.bitstring = vec![1, 2, 3],
            _ => {
                w.deltas[0].status_list_ref.bucket_index = 32;
                w.publish(NOW);
            }
        }
        put(&w, b, 2);
        let result = w
            .verifier
            .verify(input(&w, FixedClock::new(NOW).decision()));
        let Err(VerifierError::DeltaStatusBucket { delta_id, source }) = result else {
            panic!("{kind}: {result:?}")
        };
        assert_eq!(delta_id, DELTA_ID);
        match kind {
            "expired" => assert!(matches!(source, StatusListBucketError::Expired { .. })),
            "future" => assert!(matches!(source, StatusListBucketError::NotYetValid { .. })),
            "index" => assert!(matches!(
                source,
                StatusListBucketError::IndexOutOfRange { index: 32, .. }
            )),
            _ => assert!(matches!(source, StatusListBucketError::GzipDecode(_))),
        }
    }
}

#[test]
fn forged_delta_bucket_signature_cannot_authorize_an_addition() {
    let w = world(false);
    let mut env = w.raw.fetch_envelope(DELTA_URL).unwrap();
    env.signature[0] ^= 1;
    w.raw.insert(DELTA_URL, env);
    assert!(matches!(
        w.verifier
            .verify(input(&w, FixedClock::new(NOW).decision())),
        Err(VerifierError::DeltaStatusFetch {
            delta_id: DELTA_ID,
            source: StatusError::SignatureRejected(_)
        })
    ));
}

#[test]
fn delta_status_queries_its_own_bit_on_a_shared_cached_bucket() {
    let mut w = world(false);
    let reference = StatusListRef::new(w.vc.status_list_ref.bucket_url.clone(), 0, 11).unwrap();
    w.deltas[0].status_list_ref = reference.clone();
    w.publish(NOW);
    w.publish_status(&reference, 2, Some(11), NOW);
    assert!(matches!(
        w.verifier
            .verify(input(&w, FixedClock::new(NOW).decision())),
        Err(VerifierError::DeltaRevoked { delta_id: DELTA_ID })
    ));
}

#[test]
fn observed_delta_revocation_cannot_be_erased_by_replaying_an_older_publication() {
    let w = world(false);
    let old = w.raw.fetch_envelope(DELTA_URL).unwrap();
    w.verifier
        .verify(input(&w, FixedClock::new(NOW).decision()))
        .unwrap();
    w.publish_status(&w.deltas[0].status_list_ref, 2, Some(11), NOW + 1);
    assert!(matches!(
        w.verifier
            .verify(input(&w, FixedClock::new(NOW + 1).decision())),
        Err(VerifierError::DeltaRevoked { .. })
    ));
    w.raw.insert(DELTA_URL, old);
    assert!(matches!(
        w.verifier
            .verify(input(&w, FixedClock::new(NOW + 2).decision())),
        Err(VerifierError::DeltaStatusFetch {
            delta_id: DELTA_ID,
            source: StatusError::Rollback(StatusRollback::Generation)
        })
    ));
}

#[test]
fn rac_proof_rechecks_delta_revocation_and_preserves_the_challenge() {
    let w = world(false);
    let store = Arc::new(InMemoryChallengeStore::new());
    let server = w.server(store.clone());
    let challenge = w.challenge(&server, NOW);
    let proof = w.proof(&challenge, NOW);
    w.publish_status(&w.deltas[0].status_list_ref, 2, Some(11), NOW + 1);
    assert!(matches!(
        server.handle_proof(
            &proof.encode(),
            &w.evidence,
            FixedClock::new(NOW + 1).decision(),
            [0; 16]
        ),
        Err(RacError::Membership(VerifierError::DeltaRevoked {
            delta_id: DELTA_ID
        }))
    ));
    assert!(store.get(&support::ID).unwrap().is_some());
}

#[test]
fn failed_delta_refresh_does_not_consume_a_challenge_and_valid_retry_succeeds() {
    let w = world(false);
    let store = Arc::new(InMemoryChallengeStore::new());
    let server = w.server(store.clone());
    let challenge = w.challenge(&server, NOW);
    let proof = w.proof(&challenge, NOW);
    let good = w.raw.remove(DELTA_URL).unwrap();
    assert!(matches!(
        server.handle_proof(
            &proof.encode(),
            &w.evidence,
            FixedClock::new(NOW + 1).decision(),
            [0; 16]
        ),
        Err(RacError::Membership(VerifierError::DeltaStatusFetch { .. }))
    ));
    assert!(store.get(&support::ID).unwrap().is_some());
    w.raw.insert(DELTA_URL, good);
    server
        .handle_proof(
            &proof.encode(),
            &w.evidence,
            FixedClock::new(NOW + 2).decision(),
            [0; 16],
        )
        .unwrap();
    assert!(store.get(&support::ID).unwrap().is_none());
}

#[test]
fn delta_status_expiry_caps_membership_challenge_and_issued_rac() {
    let w = world(false);
    let mut b = bucket(&w);
    b.valid_until = NOW + 20;
    put(&w, b, 2);
    let clock = FixedClock::new(NOW);
    let claim = w.verifier.verify(input(&w, clock.decision())).unwrap();
    assert_eq!(claim.valid_until(), NOW + 20);
    let server = w.server(Arc::new(InMemoryChallengeStore::new()));
    let challenge = w.challenge(&server, NOW);
    assert_eq!(
        World::decode_challenge(&challenge).authority_valid_until,
        NOW + 20
    );
    let issued = server
        .handle_proof(
            &w.proof(&challenge, NOW).encode(),
            &w.evidence,
            FixedClock::new(NOW + 10).decision(),
            [0; 16],
        )
        .unwrap();
    assert_eq!(issued.rac.valid_until, NOW + 20);
    clock.set(NOW + 20);
    assert!(matches!(
        claim.check_time(),
        Err(VerifierError::DecisionTime(
            DecisionTimeError::Expired { .. }
        ))
    ));
}

struct DelayingSource {
    source: Arc<support::Source>,
    clock: FixedClock,
}
impl StatusBucketProvider for DelayingSource {
    fn check_known(
        &self,
        references: &prudent_admission::verifier::KnownStatusReferences,
        now: u64,
    ) -> Result<prudent_admission::verifier::KnownStatusCeiling, StatusError> {
        self.source.check_known(references, now)
    }

    fn fetch(
        &self,
        issuer: &DidUri,
        reference: &StatusListRef,
        now: u64,
    ) -> Result<StatusListBucket, StatusError> {
        let bucket = self.source.fetch(issuer, reference, now)?;
        if reference.bucket_url == DELTA_URL {
            self.clock.set(NOW + 20);
        }
        Ok(bucket)
    }
}

#[cfg_attr(madsim, madsim::test)]
#[cfg_attr(not(madsim), tokio::test)]
async fn async_verification_rechecks_delta_status_after_source_delay() {
    let w = world(false);
    let mut b = bucket(&w);
    b.valid_until = NOW + 20;
    put(&w, b, 2);
    let clock = FixedClock::new(NOW);
    let verifier = Verifier::new(
        vec![w.sites[0].root()],
        Arc::new(DelayingSource {
            source: w.source.clone(),
            clock: clock.clone(),
        }),
        w.cache.clone(),
        LOG,
    )
    .with_admission_audience(support::rac_audience());
    assert!(matches!(
        verifier.verify_async(input(&w, clock.decision())).await,
        Err(VerifierError::DeltaStatusBucket {
            source: StatusListBucketError::Expired { .. },
            ..
        })
    ));
}

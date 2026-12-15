//! ADR-0100: full membership authority through the production RAC flow.
#[path = "support/rac_world.rs"]
mod support;
use prudent_admission::{
    issuer::rac::{ChallengeStore, InMemoryChallengeStore, NonceMaterial, RacError, RacServer},
    verifier::{Verifier, VerifierError, VerifierInput},
};
use prudent_core::{
    capability::{Scope, ScopeSet},
    codec::{cose_sign1::Ed25519Envelope, CosePurpose},
    credentials::{AdmissionAudience, CapabilityDelta},
    reaffirmation::{proof_signing_input_with_audience, ReAffirmError, ReAffirmProof},
};
use std::sync::{atomic::Ordering, Arc};
use support::*;

fn flow(world: &World) {
    let store = Arc::new(InMemoryChallengeStore::new());
    let server = world.server(store.clone());
    let envelope = world.challenge(&server, NOW);
    let proof = world.proof(&envelope, NOW);
    let issued = server
        .handle_proof(
            &proof.encode(),
            &world.evidence,
            prudent_core::clock::FixedClock::new(NOW + 1).decision(),
            [0x66; 16],
        )
        .unwrap();
    assert_eq!(
        issued.rac.credential_digest,
        world.request(NOW).credential_digest
    );
    let member = world
        .verifier
        .authenticate_member(
            &world.evidence,
            prudent_core::clock::FixedClock::new(NOW + 2).decision(),
        )
        .unwrap();
    let live = world
        .verifier
        .verify_rac(
            &issued.envelope,
            &member,
            &world.sites[0].did,
            prudent_core::clock::FixedClock::new(NOW + 2).decision(),
        )
        .unwrap();
    assert_eq!(live.claim(), &issued.rac);
    assert!(live.valid_until() <= member.authority_valid_until());
    assert!(store.get(&ID).unwrap().is_none());
    assert!(matches!(
        server.handle_proof(
            &proof.encode(),
            &world.evidence,
            prudent_core::clock::FixedClock::new(NOW + 2).decision(),
            [0; 16]
        ),
        Err(RacError::ChallengeNotFound)
    ));
}
#[test]
fn within_site_full_signed_round_trip() {
    flow(&World::scoped(0));
}

#[test]
fn unscoped_policy_cannot_issue_or_authenticate_reaffirmation() {
    use prudent_core::clock::FixedClock;

    let world = World::new(0);
    let site = &world.sites[0];
    assert!(matches!(
        RacServer::new(
            world.verifier.clone(),
            site.secret.ed25519.clone(),
            Arc::new(InMemoryChallengeStore::new())
        ),
        Err(RacError::DeploymentPolicy)
    ));

    let scoped = World::scoped(0);
    let server = scoped.server(Arc::new(InMemoryChallengeStore::new()));
    let challenge = scoped.challenge(&server, NOW);
    let proof = scoped.proof(&challenge, NOW);
    let time = || FixedClock::new(NOW + 1).decision();
    let issued = server
        .handle_proof(&proof.encode(), &scoped.evidence, time(), [0; 16])
        .unwrap();
    let member = world
        .verifier
        .authenticate_member(&world.evidence, time())
        .unwrap();
    assert!(matches!(
        world
            .verifier
            .verify_rac(&issued.envelope, &member, &site.did, time()),
        Err(VerifierError::RacDeploymentPolicy)
    ));

    let legacy_challenge = Ed25519Envelope::sign(
        World::decode_challenge(&challenge).encode_payload(),
        CosePurpose::ReaffirmationChallenge,
        &site.secret.ed25519,
    )
    .unwrap();
    assert!(matches!(
        ReAffirmProof::from_challenge_for_audience(
            &legacy_challenge,
            &site.did,
            &server.site_verifying_key(),
            &scoped.evidence.envelope.envelope,
            &scoped.member.secret.ed25519,
            NOW,
            &rac_audience(),
        ),
        Err(ReAffirmError::ChallengeSignature(_))
    ));
    let legacy_rac = Ed25519Envelope::sign(
        issued.rac.encode_payload(),
        CosePurpose::Reaffirmation,
        &site.secret.ed25519,
    )
    .unwrap();
    let member = scoped
        .verifier
        .authenticate_member(&scoped.evidence, time())
        .unwrap();
    assert!(matches!(
        scoped
            .verifier
            .verify_rac(&legacy_rac, &member, &site.did, time()),
        Err(VerifierError::CoseSign1(_))
    ));
}

#[test]
fn reaffirmation_authenticates_the_configured_deployment_at_every_step() {
    use ed25519_dalek::Signer;
    use prudent_core::clock::FixedClock;

    let a = AdmissionAudience::new([0x91; 32]).unwrap();
    let mut other = *a.as_bytes();
    other[31] ^= 1;
    let b = AdmissionAudience::new(other).unwrap();
    let mut world = World::scoped(1);
    world.publish_for_audience(NOW, Some(&a));
    world.verifier = world.verifier.with_admission_audience(a);
    let store = Arc::new(InMemoryChallengeStore::new());
    let server = world.server(store.clone());
    let challenge = world.challenge(&server, NOW);
    let fields = World::decode_challenge(&challenge);
    let site = &world.sites[0].did;
    let site_key = server.site_verifying_key();
    let proof_for = |audience| {
        ReAffirmProof::from_challenge_for_audience(
            &challenge,
            site,
            &site_key,
            &world.evidence.envelope.envelope,
            &world.member.secret.ed25519,
            NOW,
            audience,
        )
    };
    assert!(matches!(
        proof_for(&b),
        Err(ReAffirmError::ChallengeSignature(_))
    ));
    let proof = proof_for(&a).unwrap();
    let other_server = RacServer::new(
        world.verifier.with_admission_audience(b),
        world.sites[0].secret.ed25519.clone(),
        store.clone(),
    )
    .unwrap();
    let time = || FixedClock::new(NOW + 1).decision();
    assert!(matches!(
        other_server.handle_proof(&proof.encode(), &world.evidence, time(), [0; 16]),
        Err(RacError::ChallengeScopeMismatch)
    ));
    let other_input = proof_signing_input_with_audience(&fields, site_key.as_bytes(), &b);
    let foreign_proof = ReAffirmProof {
        challenge_id: fields.challenge_id,
        member_sig: world.member.secret.ed25519.sign(&other_input).to_bytes(),
    };
    assert!(matches!(
        server.handle_proof(&foreign_proof.encode(), &world.evidence, time(), [0; 16]),
        Err(RacError::MemberSignatureFailed)
    ));
    assert!(store.get(&ID).unwrap().is_some());
    let issued = server
        .handle_proof(&proof.encode(), &world.evidence, time(), [0; 16])
        .unwrap();
    assert!(store.get(&ID).unwrap().is_none());

    let member = world
        .verifier
        .authenticate_member(&world.evidence, time())
        .unwrap();
    world
        .verifier
        .verify_rac(&issued.envelope, &member, site, time())
        .unwrap();
    let wrong = Ed25519Envelope::sign(
        issued.rac.encode_payload(),
        b.context(CosePurpose::Reaffirmation),
        &world.sites[0].secret.ed25519,
    )
    .unwrap();
    assert!(matches!(
        world.verifier.verify_rac(&wrong, &member, site, time()),
        Err(VerifierError::CoseSign1(_))
    ));
}
#[test]
fn foreign_home_requires_and_accepts_full_one_hop_path() {
    flow(&World::scoped(1));
}
#[test]
fn foreign_home_accepts_complete_transitive_group_authority() {
    flow(&World::scoped(2));
}

#[test]
fn liveness_for_empty_capabilities_does_not_grant_an_application_scope() {
    let mut world = World::scoped(0);
    world.vc.capabilities = ScopeSet::new();
    world.publish(NOW);
    flow(&world);
    assert!(matches!(
        world.verifier.verify(VerifierInput::new(
            world.evidence.envelope.clone(),
            Scope::admission("mesh.peer").unwrap(),
            prudent_core::clock::FixedClock::new(NOW + 2).decision()
        )),
        Err(VerifierError::CapabilityNotGranted(_))
    ));
}
#[test]
fn revocation_between_messages_preserves_challenge_and_denies_rac() {
    for hops in 0..=2 {
        let world = World::scoped(hops);
        let store = Arc::new(InMemoryChallengeStore::new());
        let server = world.server(store.clone());
        let challenge = world.challenge(&server, NOW);
        let proof = world.proof(&challenge, NOW);
        world.publish_status(&world.vc.status_list_ref, hops, Some(9), NOW + 1);
        assert!(matches!(
            server.handle_proof(
                &proof.encode(),
                &world.evidence,
                prudent_core::clock::FixedClock::new(NOW + 1).decision(),
                [0; 16]
            ),
            Err(RacError::Membership(VerifierError::Revoked { .. }))
        ));
        assert!(store.get(&ID).unwrap().is_some());
    }
}
#[test]
fn every_federation_link_is_rechecked_at_proof_time() {
    for hop in 0..2 {
        let world = World::scoped(2);
        let store = Arc::new(InMemoryChallengeStore::new());
        let server = world.server(store.clone());
        let proof = world.proof(&world.challenge(&server, NOW), NOW);
        world.publish_status(&world.tcs[hop].status_list_ref, hop, Some(5), NOW + 1);
        assert!(
            matches!(server.handle_proof(&proof.encode(),&world.evidence,prudent_core::clock::FixedClock::new(NOW+1).decision(),[0;16]),Err(RacError::Membership(VerifierError::ChainRevoked{hop:actual,..})) if actual==hop)
        );
        assert!(store.get(&ID).unwrap().is_some());
    }
}
#[test]
fn group_revocation_and_source_failure_are_not_optional_at_proof_time() {
    let world = World::scoped(2);
    let store = Arc::new(InMemoryChallengeStore::new());
    let server = world.server(store.clone());
    let proof = world.proof(&world.challenge(&server, NOW), NOW);
    world.source.fail.store(true, Ordering::SeqCst);
    assert!(matches!(
        server.handle_proof(
            &proof.encode(),
            &world.evidence,
            prudent_core::clock::FixedClock::new(NOW + 1).decision(),
            [0; 16]
        ),
        Err(RacError::Membership(VerifierError::StatusFetch(_)))
    ));
    assert!(store.get(&ID).unwrap().is_some());
    world.source.fail.store(false, Ordering::SeqCst);
    world.publish_status(&world.groups[0].status_list_ref, 0, Some(7), NOW + 2);
    assert!(matches!(
        server.handle_proof(
            &proof.encode(),
            &world.evidence,
            prudent_core::clock::FixedClock::new(NOW + 2).decision(),
            [0; 16]
        ),
        Err(RacError::Membership(
            VerifierError::FederationGroupRevoked { .. }
        ))
    ));
    assert!(store.get(&ID).unwrap().is_some());
}
#[test]
fn omitting_group_or_corrupting_receipt_cannot_reaffirm_foreign_member() {
    let world = World::scoped(2);
    let store = Arc::new(InMemoryChallengeStore::new());
    let server = world.server(store.clone());
    let proof = world.proof(&world.challenge(&server, NOW), NOW);
    let mut bad = world.evidence.clone();
    bad.federation_groups.clear();
    assert!(matches!(
        server.handle_proof(
            &proof.encode(),
            &bad,
            prudent_core::clock::FixedClock::new(NOW + 1).decision(),
            [0; 16]
        ),
        Err(RacError::Membership(
            VerifierError::TransitivityNotAuthorized { .. }
        ))
    ));
    bad = world.evidence.clone();
    bad.chain[1].envelope.receipt.anchor.signature[0] ^= 1;
    assert!(server
        .handle_proof(
            &proof.encode(),
            &bad,
            prudent_core::clock::FixedClock::new(NOW + 1).decision(),
            [0; 16]
        )
        .is_err());
    assert!(store.get(&ID).unwrap().is_some());
    server
        .handle_proof(
            &proof.encode(),
            &world.evidence,
            prudent_core::clock::FixedClock::new(NOW + 2).decision(),
            [0; 16],
        )
        .unwrap();
}
#[test]
fn each_signed_authority_expiry_caps_challenge_and_issued_rac() {
    for kind in 0..4 {
        let mut world = World::scoped(2);
        let deadline = NOW + 120_000;
        match kind {
            0 => world.vc.valid_until = deadline,
            1 => world.tcs[1].valid_until = deadline,
            2 => world.groups[0].valid_until = deadline,
            _ => world.deltas.push(CapabilityDelta {
                delta_id: [0x77; 16],
                vc_id_ref: world.vc.vc_id,
                issuer: world.vc.issuer.clone(),
                status_list_ref: prudent_core::credentials::StatusListRef::new(
                    world.vc.status_list_ref.bucket_url.clone(),
                    0,
                    11,
                )
                .unwrap(),
                added_capabilities: ScopeSet::new(),
                removed_capabilities: ScopeSet::new(),
                valid_from: NOW - 1,
                valid_until: deadline,
            }),
        }
        world.publish(NOW);
        let server = world.server(Arc::new(InMemoryChallengeStore::new()));
        let envelope = world.challenge(&server, NOW);
        let c = World::decode_challenge(&envelope);
        assert_eq!(c.authority_valid_until, deadline);
        assert_eq!(c.valid_until, deadline);
        let proof = world.proof(&envelope, NOW);
        let issued = server
            .handle_proof(
                &proof.encode(),
                &world.evidence,
                prudent_core::clock::FixedClock::new(NOW + 1).decision(),
                [0; 16],
            )
            .unwrap();
        assert_eq!(issued.rac.valid_until, deadline, "authority kind {kind}");
    }
}
#[test]
fn proof_time_new_authority_cannot_extend_original_challenge_ceiling() {
    let mut world = World::scoped(1);
    world.tcs[0].valid_until = NOW + 120_000;
    world.publish(NOW);
    let server = world.server(Arc::new(InMemoryChallengeStore::new()));
    let envelope = world.challenge(&server, NOW);
    let proof = world.proof(&envelope, NOW);
    world.tcs[0].valid_until = NOW + 86_400_000;
    world.publish(NOW + 1);
    let issued = server
        .handle_proof(
            &proof.encode(),
            &world.evidence,
            prudent_core::clock::FixedClock::new(NOW + 1).decision(),
            [0; 16],
        )
        .unwrap();
    assert_eq!(issued.rac.valid_until, NOW + 120_000);
}
#[test]
fn same_uuid_different_signed_content_cannot_reuse_challenge_or_rac() {
    let mut world = World::scoped(0);
    let store = Arc::new(InMemoryChallengeStore::new());
    let server = world.server(store.clone());
    let envelope = world.challenge(&server, NOW);
    let proof = world.proof(&envelope, NOW);
    let old = world.evidence.clone();
    let old_member = world
        .verifier
        .authenticate_member(&old, prudent_core::clock::FixedClock::new(NOW).decision())
        .unwrap();
    world.vc.capabilities = ScopeSet::new();
    world.publish(NOW + 1);
    assert!(matches!(
        server.handle_proof(
            &proof.encode(),
            &world.evidence,
            prudent_core::clock::FixedClock::new(NOW + 1).decision(),
            [0; 16]
        ),
        Err(RacError::CredentialMismatch)
    ));
    assert!(store.get(&ID).unwrap().is_some());
    // Refresh only the detachable old proof against the new append-only head.
    let mut refreshed = old;
    refreshed.envelope.receipt = world
        .log
        .proof_at_latest(refreshed.envelope.receipt.inclusion.log_index)
        .unwrap();
    let issued = server
        .handle_proof(
            &proof.encode(),
            &refreshed,
            prudent_core::clock::FixedClock::new(NOW + 2).decision(),
            [0; 16],
        )
        .unwrap();
    let new_member = world
        .verifier
        .authenticate_member(
            &world.evidence,
            prudent_core::clock::FixedClock::new(NOW + 2).decision(),
        )
        .unwrap();
    assert!(matches!(
        world.verifier.verify_rac(
            &issued.envelope,
            &new_member,
            &world.sites[0].did,
            prudent_core::clock::FixedClock::new(NOW + 3).decision()
        ),
        Err(VerifierError::RacWrongCredential)
    ));
    world
        .verifier
        .verify_rac(
            &issued.envelope,
            &old_member,
            &world.sites[0].did,
            prudent_core::clock::FixedClock::new(NOW + 3).decision(),
        )
        .unwrap();
}
#[test]
fn wrong_request_digest_key_thumbprint_timestamp_and_site_reject_without_insertion() {
    let world = World::scoped(0);
    let store = Arc::new(InMemoryChallengeStore::new());
    let server = world.server(store.clone());
    for case in 0..5 {
        let mut req = world.request(NOW);
        match case {
            0 => req.credential_digest.0[0] ^= 1,
            1 => req.vc_id[0] ^= 1,
            2 => req.subject_pubkey_thumbprint.0[0] ^= 1,
            3 => req.member_timestamp -= 60_001,
            _ => {
                req.target_site_did =
                    prudent_core::credentials::DidUri::new("did:web:wrong.example").unwrap()
            }
        }
        assert!(server
            .handle_request(
                &req.encode(),
                &world.evidence,
                NonceMaterial {
                    nonce: NONCE,
                    challenge_id: ID
                },
                prudent_core::clock::FixedClock::new(NOW).decision()
            )
            .is_err());
        assert!(store.is_empty().unwrap());
    }
}
#[test]
fn issuer_requires_its_own_matching_single_anchor() {
    let world = World::scoped(1);
    assert!(matches!(
        RacServer::new(
            world.verifier.clone(),
            world.sites[1].secret.ed25519.clone(),
            Arc::new(InMemoryChallengeStore::new())
        ),
        Err(RacError::IssuerPolicy)
    ));
    let mixed = Verifier::new(
        world.sites.iter().map(|s| s.root()).collect(),
        world.source.clone(),
        world.cache.clone(),
        LOG,
    )
    .with_admission_audience(support::rac_audience());
    assert!(matches!(
        RacServer::new(
            mixed,
            world.sites[0].secret.ed25519.clone(),
            Arc::new(InMemoryChallengeStore::new())
        ),
        Err(RacError::IssuerPolicy)
    ));
}
#[test]
fn receiver_policy_context_time_and_authority_ceiling_are_enforced() {
    let mut world = World::scoped(1);
    let server = world.server(Arc::new(InMemoryChallengeStore::new()));
    let proof = world.proof(&world.challenge(&server, NOW), NOW);
    let issued = server
        .handle_proof(
            &proof.encode(),
            &world.evidence,
            prudent_core::clock::FixedClock::new(NOW + 1).decision(),
            [0; 16],
        )
        .unwrap();
    let member = world
        .verifier
        .authenticate_member(
            &world.evidence,
            prudent_core::clock::FixedClock::new(NOW + 2).decision(),
        )
        .unwrap();
    let other = Verifier::new(
        vec![world.sites[0].root()],
        world.source.clone(),
        world.cache.clone(),
        LOG,
    )
    .with_admission_audience(support::rac_audience());
    assert!(matches!(
        other.verify_rac(
            &issued.envelope,
            &member,
            &world.sites[0].did,
            prudent_core::clock::FixedClock::new(NOW + 2).decision()
        ),
        Err(VerifierError::MembershipContextMismatch)
    ));
    let clone = world.verifier.clone();
    clone
        .verify_rac(
            &issued.envelope,
            &member,
            &world.sites[0].did,
            prudent_core::clock::FixedClock::new(NOW + 2).decision(),
        )
        .unwrap();
    assert!(world
        .verifier
        .verify_rac(
            &issued.envelope,
            &member,
            &world.sites[0].did,
            prudent_core::clock::FixedClock::new(NOW - 1).decision()
        )
        .is_err());
    world.tcs[0].valid_until = NOW + 100;
    world.publish(NOW + 2);
    let shorter = world
        .verifier
        .authenticate_member(
            &world.evidence,
            prudent_core::clock::FixedClock::new(NOW + 2).decision(),
        )
        .unwrap();
    assert_eq!(
        world
            .verifier
            .verify_rac(
                &issued.envelope,
                &shorter,
                &world.sites[0].did,
                prudent_core::clock::FixedClock::new(NOW + 3).decision()
            )
            .unwrap()
            .valid_until(),
        NOW + 100
    );
    assert!(world
        .verifier
        .verify_rac(
            &issued.envelope,
            &shorter,
            &world.sites[0].did,
            prudent_core::clock::FixedClock::new(NOW + 100).decision()
        )
        .is_err());
}
#[test]
fn member_builder_verifies_pinned_purpose_site_key_content_and_window() {
    let world = World::scoped(0);
    let server = world.server(Arc::new(InMemoryChallengeStore::new()));
    let envelope = world.challenge(&server, NOW);
    for case in 0..6 {
        let mut ch = World::decode_challenge(&envelope);
        match case {
            0 => ch.credential_digest.0[0] ^= 1,
            1 => {
                ch.site_did =
                    prudent_core::credentials::DidUri::new("did:web:wrong.example").unwrap()
            }
            2 => ch.authority_valid_until = world.vc.valid_until + 1,
            3 => ch.valid_until = ch.site_timestamp,
            4 => ch.valid_until += 1,
            _ => ch.site_timestamp += 60_001,
        }
        let purpose = if case == 4 {
            CosePurpose::Reaffirmation
        } else {
            CosePurpose::ReaffirmationChallenge
        };
        let bad = Ed25519Envelope::sign(
            ch.encode_payload(),
            support::rac_audience().context(purpose),
            &world.sites[0].secret.ed25519,
        )
        .unwrap();
        assert!(
            ReAffirmProof::from_challenge_for_audience(
                &bad,
                &world.sites[0].did,
                &world.sites[0].secret.ed25519.verifying_key(),
                &world.evidence.envelope.envelope,
                &world.member.secret.ed25519,
                NOW,
                &support::rac_audience(),
            )
            .is_err(),
            "case {case}"
        );
    }
    let wrong = ed25519_dalek::SigningKey::from_bytes(&[0x99; 32]);
    assert!(ReAffirmProof::from_challenge_for_audience(
        &envelope,
        &world.sites[0].did,
        &wrong.verifying_key(),
        &world.evidence.envelope.envelope,
        &world.member.secret.ed25519,
        NOW,
        &support::rac_audience(),
    )
    .is_err());
    assert!(ReAffirmProof::from_challenge_for_audience(
        &envelope,
        &world.sites[0].did,
        &world.sites[0].secret.ed25519.verifying_key(),
        &world.evidence.envelope.envelope,
        &wrong,
        NOW,
        &support::rac_audience(),
    )
    .is_err());
}
#[test]
fn raw_member_proof_authenticates_challenge_id_nonce_and_both_deadlines() {
    let world = World::scoped(0);
    let store = Arc::new(InMemoryChallengeStore::new());
    let server = world.server(store.clone());
    let envelope = world.challenge(&server, NOW);
    for field in 0..5 {
        let mut ch = World::decode_challenge(&envelope);
        match field {
            0 => ch.challenge_id[0] ^= 1,
            1 => ch.nonce[0] ^= 1,
            2 => ch.site_timestamp += 1,
            3 => ch.valid_until -= 1,
            _ => ch.authority_valid_until -= 1,
        }
        let changed = Ed25519Envelope::sign(
            ch.encode_payload(),
            support::rac_audience().context(CosePurpose::ReaffirmationChallenge),
            &world.sites[0].secret.ed25519,
        )
        .unwrap();
        let mut proof = world.proof(&changed, NOW);
        proof.challenge_id = ID;
        assert!(
            matches!(
                server.handle_proof(
                    &proof.encode(),
                    &world.evidence,
                    prudent_core::clock::FixedClock::new(NOW + 2).decision(),
                    [0; 16]
                ),
                Err(RacError::MemberSignatureFailed)
            ),
            "field {field}"
        );
        assert!(store.get(&ID).unwrap().is_some());
    }
    server
        .handle_proof(
            &world.proof(&envelope, NOW).encode(),
            &world.evidence,
            prudent_core::clock::FixedClock::new(NOW + 2).decision(),
            [0; 16],
        )
        .unwrap();
}
#[test]
fn membership_evidence_resource_limits_precede_decode_and_signature_work() {
    let world = World::scoped(0);
    let mut evidence = world.evidence.clone();
    evidence.active_deltas = vec![world.evidence.envelope.clone(); 33];
    assert!(matches!(
        world.verifier.authenticate_member(
            &evidence,
            prudent_core::clock::FixedClock::new(NOW).decision()
        ),
        Err(VerifierError::TooManyPresented { .. })
    ));
    evidence = world.evidence.clone();
    evidence.envelope.envelope.payload = vec![0; 64 * 1024 + 1];
    assert!(matches!(
        world.verifier.authenticate_member(
            &evidence,
            prudent_core::clock::FixedClock::new(NOW).decision()
        ),
        Err(VerifierError::EvidenceTooLarge(_))
    ));
    evidence = world.evidence.clone();
    let mut large = world.evidence.envelope.clone();
    large.envelope.payload = vec![0; 48 * 1024];
    evidence.active_deltas = vec![large; 12];
    assert!(matches!(
        world.verifier.authenticate_member(
            &evidence,
            prudent_core::clock::FixedClock::new(NOW).decision()
        ),
        Err(VerifierError::EvidenceTooLarge("aggregate evidence"))
    ));
}

#[test]
fn recovered_status_source_retries_the_same_valid_challenge() {
    let world = World::scoped(0);
    let store = Arc::new(InMemoryChallengeStore::new());
    let server = world.server(store.clone());
    let proof = world.proof(&world.challenge(&server, NOW), NOW);
    world.source.fail.store(true, Ordering::SeqCst);
    assert!(server
        .handle_proof(
            &proof.encode(),
            &world.evidence,
            prudent_core::clock::FixedClock::new(NOW + 1).decision(),
            [0; 16]
        )
        .is_err());
    assert!(store.get(&ID).unwrap().is_some());
    world.source.fail.store(false, Ordering::SeqCst);
    server
        .handle_proof(
            &proof.encode(),
            &world.evidence,
            prudent_core::clock::FixedClock::new(NOW + 2).decision(),
            [0; 16],
        )
        .unwrap();
}
#[test]
fn proof_time_shorter_authority_caps_the_new_rac() {
    let mut world = World::scoped(1);
    let server = world.server(Arc::new(InMemoryChallengeStore::new()));
    let proof = world.proof(&world.challenge(&server, NOW), NOW);
    world.tcs[0].valid_until = NOW + 120_000;
    world.publish(NOW + 1);
    let issued = server
        .handle_proof(
            &proof.encode(),
            &world.evidence,
            prudent_core::clock::FixedClock::new(NOW + 1).decision(),
            [0; 16],
        )
        .unwrap();
    assert_eq!(issued.rac.valid_until, NOW + 120_000);
}
#[test]
fn expired_or_not_yet_valid_base_cannot_create_a_challenge() {
    for future in [false, true] {
        let mut world = World::scoped(0);
        if future {
            world.vc.valid_from = NOW + 1;
        } else {
            world.vc.valid_until = NOW - 1;
        }
        world.publish(NOW);
        let store = Arc::new(InMemoryChallengeStore::new());
        let server = world.server(store.clone());
        assert!(matches!(
            server.handle_request(
                &world.request(NOW).encode(),
                &world.evidence,
                NonceMaterial {
                    nonce: NONCE,
                    challenge_id: ID
                },
                prudent_core::clock::FixedClock::new(NOW).decision()
            ),
            Err(RacError::Membership(_))
        ));
        assert!(store.is_empty().unwrap());
    }
}

#[test]
fn source_failure_or_revocation_at_request_cannot_insert_a_challenge() {
    let world = World::scoped(0);
    let store = Arc::new(InMemoryChallengeStore::new());
    let server = world.server(store.clone());
    world.source.fail.store(true, Ordering::SeqCst);
    assert!(matches!(
        server.handle_request(
            &world.request(NOW).encode(),
            &world.evidence,
            NonceMaterial {
                nonce: NONCE,
                challenge_id: ID
            },
            prudent_core::clock::FixedClock::new(NOW).decision()
        ),
        Err(RacError::Membership(VerifierError::StatusFetch(_)))
    ));
    assert!(store.is_empty().unwrap());
    world.source.fail.store(false, Ordering::SeqCst);
    world.publish_status(&world.vc.status_list_ref, 0, Some(9), NOW);
    assert!(matches!(
        server.handle_request(
            &world.request(NOW).encode(),
            &world.evidence,
            NonceMaterial {
                nonce: NONCE,
                challenge_id: ID
            },
            prudent_core::clock::FixedClock::new(NOW).decision()
        ),
        Err(RacError::Membership(VerifierError::Revoked { .. }))
    ));
    assert!(store.is_empty().unwrap());
}
#[test]
fn missing_foreign_path_and_unused_direct_path_are_rejected() {
    let world = World::scoped(1);
    let mut evidence = world.evidence.clone();
    evidence.chain.clear();
    assert!(matches!(
        world.verifier.authenticate_member(
            &evidence,
            prudent_core::clock::FixedClock::new(NOW).decision()
        ),
        Err(VerifierError::ChainBreak(_))
    ));
    let world = World::scoped(0);
    let mut evidence = world.evidence.clone();
    evidence
        .chain
        .push(prudent_admission::verifier::ChainLink::new(
            evidence.envelope.clone(),
        ));
    assert!(matches!(
        world.verifier.authenticate_member(
            &evidence,
            prudent_core::clock::FixedClock::new(NOW).decision()
        ),
        Err(VerifierError::UnusedDirectTrustChain)
    ));
}
#[test]
fn checkpoint_recovery_requires_a_new_challenge_after_original_authority_expiry() {
    let mut world = World::scoped(0);
    world.seed_checkpoint_observation(
        NOW / 1000 - prudent_admission::transparency::cache::NOMINAL_TTL_SECS + 1,
    );
    let store = Arc::new(InMemoryChallengeStore::new());
    let server = world.server(store.clone());
    let proof = world.proof(&world.challenge(&server, NOW), NOW);
    assert!(matches!(
        server.handle_proof(
            &proof.encode(),
            &world.evidence,
            prudent_core::clock::FixedClock::new(NOW + 2001).decision(),
            [0; 16]
        ),
        Err(RacError::ChallengeExpired { .. })
    ));
    assert!(store.get(&ID).unwrap().is_some());
    world.grow_log_and_refresh_receipts(NOW + 2002);
    assert!(matches!(
        server.handle_proof(
            &proof.encode(),
            &world.evidence,
            prudent_core::clock::FixedClock::new(NOW + 2002).decision(),
            [0; 16]
        ),
        Err(RacError::ChallengeExpired { .. })
    ));
    assert_eq!(server.tick_evict(NOW + 2002).unwrap(), 1);
    let challenge = world.challenge(&server, NOW + 2002);
    let proof = world.proof(&challenge, NOW + 2002);
    server
        .handle_proof(
            &proof.encode(),
            &world.evidence,
            prudent_core::clock::FixedClock::new(NOW + 2002).decision(),
            [0; 16],
        )
        .unwrap();
}
#[test]
fn receiver_rejects_wrong_binding_issuer_signature_and_invalid_lifetimes() {
    let world = World::scoped(0);
    let server = world.server(Arc::new(InMemoryChallengeStore::new()));
    let proof = world.proof(&world.challenge(&server, NOW), NOW);
    let issued = server
        .handle_proof(
            &proof.encode(),
            &world.evidence,
            prudent_core::clock::FixedClock::new(NOW + 1).decision(),
            [0; 16],
        )
        .unwrap();
    let member = world
        .verifier
        .authenticate_member(
            &world.evidence,
            prudent_core::clock::FixedClock::new(NOW + 2).decision(),
        )
        .unwrap();
    for case in 0..7 {
        let mut rac = issued.rac.clone();
        match case {
            0 => rac.vc_id_ref[0] ^= 1,
            1 => rac.credential_digest.0[0] ^= 1,
            2 => {
                rac.issuer_did =
                    prudent_core::credentials::DidUri::new("did:web:wrong.example").unwrap()
            }
            3 => rac.issued_at = NOW + 100,
            4 => {
                rac.issued_at = NOW - 1000;
                rac.valid_until = NOW + 2;
            }
            5 => rac.valid_until = rac.issued_at + 86_400_001,
            _ => rac.valid_until = rac.issued_at,
        }
        let env = Ed25519Envelope::sign(
            rac.encode_payload(),
            support::rac_audience().context(CosePurpose::Reaffirmation),
            &world.sites[0].secret.ed25519,
        )
        .unwrap();
        let result = world.verifier.verify_rac(
            &env,
            &member,
            &world.sites[0].did,
            prudent_core::clock::FixedClock::new(NOW + 2).decision(),
        );
        assert!(result.is_err(), "case {case}");
    }
    let mut env = issued.envelope;
    env.signature[0] ^= 1;
    assert!(world
        .verifier
        .verify_rac(
            &env,
            &member,
            &world.sites[0].did,
            prudent_core::clock::FixedClock::new(NOW + 2).decision()
        )
        .is_err());
    env.payload = vec![0; 4097];
    assert!(matches!(
        world.verifier.verify_rac(
            &env,
            &member,
            &world.sites[0].did,
            prudent_core::clock::FixedClock::new(NOW + 2).decision()
        ),
        Err(VerifierError::EvidenceTooLarge(_))
    ));
}

#[test]
fn in_flight_proof_cannot_transfer_to_another_site_signing_key() {
    // Independent fixture log roots are explicit test anchors, as in World.
    // Both policies fully authenticate the same foreign member; the Site key
    // is the only intended difference in the proof's signing context.
    let old = World::scoped(1);
    let next = World::with_scoped_root(1, NOW, 0x99);
    assert_eq!(old.sites[0].did, next.sites[0].did);
    assert_ne!(old.sites[0].keys.ed25519, next.sites[0].keys.ed25519);
    assert_eq!(
        old.evidence.envelope.envelope,
        next.evidence.envelope.envelope
    );
    let store = Arc::new(InMemoryChallengeStore::new());
    let old_server = old.server(store.clone());
    let next_server = next.server(store.clone());
    let proof = old.proof(&old.challenge(&old_server, NOW), NOW);
    next.verifier
        .authenticate_member(
            &next.evidence,
            prudent_core::clock::FixedClock::new(NOW + 1).decision(),
        )
        .unwrap();
    assert!(matches!(
        next_server.handle_proof(
            &proof.encode(),
            &next.evidence,
            prudent_core::clock::FixedClock::new(NOW + 1).decision(),
            [0; 16]
        ),
        Err(RacError::ChallengeScopeMismatch)
    ));
    assert!(store.get(&ID).unwrap().is_some());
    old_server
        .handle_proof(
            &proof.encode(),
            &old.evidence,
            prudent_core::clock::FixedClock::new(NOW + 2).decision(),
            [0; 16],
        )
        .unwrap();
}

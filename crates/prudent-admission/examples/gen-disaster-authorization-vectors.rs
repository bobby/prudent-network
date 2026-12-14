//! Generate and verify synthetic reciprocal disaster authorization witnesses.
use prudent_admission::{
    transparency::{LogId, MemorySTHCache},
    verifier::{InMemoryStatusProvider, TrustedRoot, Verifier, VerifierError},
};
use prudent_core::{
    address::NetworkGid,
    capability::ScopeSet,
    clock::{DecisionTime, FixedClock},
    codec::{cose_sign1::Ed25519Envelope, CosePurpose},
    credentials::{AdmissionAudience, DidUri},
    crypto::{hybrid::sign_hybrid_44, primitives::sign_ed25519},
    disaster::{
        officer_signing_input, officer_signing_input_scoped, DisasterAuthorization,
        DisasterBinding, DisasterDeployment, DisasterError, DisasterLogEntry, DisasterOfficerSet,
        EntryType, IssuanceTarget, Officer, OfficerSig,
    },
    identity::{derive_keyset_from_seed, KeySetBytes},
};
use std::{fs, path::Path, sync::Arc};

const NOW: u64 = 1_700_500_000_000;

fn emit(path: &Path, name: &str, bytes: &[u8]) {
    fs::write(path.join(format!("{name}.cbor")), bytes).expect("write fixture");
}

fn main() {
    let output = Path::new("spec/vectors/disaster-authorization");
    fs::create_dir_all(output).expect("fixture directory");
    let (site_keys, root) = derive_keyset_from_seed([0x77; 32]);
    let (device, _) = derive_keyset_from_seed([0xff; 32]);
    let site = DidUri::new("did:web:site.example").expect("fixture DID");
    let officers: Vec<_> = ["alice", "bob", "carol"]
        .into_iter()
        .zip(1u8..)
        .map(|(id, seed)| (id, derive_keyset_from_seed([seed; 32]).1.ed25519.clone()))
        .collect();
    let roster = DisasterOfficerSet {
        site_did: site.clone(),
        officers: officers
            .iter()
            .map(|(id, key)| Officer {
                officer_id: id.to_string(),
                ed25519_pub: key.verifying_key().to_bytes(),
                valid_from: NOW - 1000,
                valid_until: NOW + 500,
            })
            .collect(),
        quorum_m: 3,
        quorum_n: 2,
        issued_at: NOW - 1000,
    };
    let sign_roster = |roster: &DisasterOfficerSet, purpose| {
        Ed25519Envelope::sign(roster.encode_payload(), purpose, &root.ed25519).expect("sign roster")
    };
    let signed_roster = sign_roster(&roster, CosePurpose::DisasterOfficerSet);
    emit(output, "roster", &signed_roster.encode().unwrap());
    let mut alias = roster.clone();
    alias.officers[1].ed25519_pub = alias.officers[0].ed25519_pub;
    let signed_alias = sign_roster(&alias, CosePurpose::DisasterOfficerSet);
    emit(output, "roster-alias", &signed_alias.encode().unwrap());
    let wrong_purpose = sign_roster(&roster, CosePurpose::DisasterLogEntry);
    emit(output, "roster-purpose", &wrong_purpose.encode().unwrap());

    let mut opening = DisasterLogEntry {
        seq: 0,
        prev_hash: DisasterLogEntry::genesis_prev_hash(),
        round_id: [0xAA; 8],
        timestamp: NOW - 100,
        roughtime_proof: vec![0xCC; 64],
        entry_type: EntryType::RoundOpen,
        payload: vec![],
    };
    let sign_open = |entry: &DisasterLogEntry| {
        Ed25519Envelope::sign(
            entry.encode_payload(),
            CosePurpose::DisasterLogEntry,
            &root.ed25519,
        )
        .expect("sign opening")
    };
    let signed_open = sign_open(&opening);
    emit(output, "round-open", &signed_open.encode().unwrap());
    let deployment = DisasterDeployment {
        audience: AdmissionAudience::new([0xA1; 32]).unwrap(),
        network: NetworkGid::new([0xB1; 5]),
        officer_generation: roster.generation().unwrap(),
        round: [0xAA; 8],
    };
    let binding = deployment.bind(&site, site_keys.thumbprint());
    let scoped_open = Ed25519Envelope::sign(
        opening.encode_payload(),
        binding.context(CosePurpose::DisasterLogEntry),
        &root.ed25519,
    )
    .unwrap();
    emit(output, "scoped-round-open", &scoped_open.encode().unwrap());
    opening.timestamp = NOW + 1;
    let future = sign_open(&opening);
    emit(output, "round-future", &future.encode().unwrap());
    opening.timestamp = NOW - 100;
    opening.prev_hash[0] ^= 1;
    let bad_genesis = sign_open(&opening);
    emit(output, "round-genesis", &bad_genesis.encode().unwrap());

    let unsigned = DisasterAuthorization {
        issuance_id: [0x55; 16],
        target: IssuanceTarget {
            subject_pubkey_thumbprint: *device.thumbprint().as_bytes(),
            subject_keys: KeySetBytes::from(&device),
            capabilities: ScopeSet::from_strings(["mesh.peer", "audit.read"]).unwrap(),
            valid_from: NOW,
            valid_until: NOW + 1000,
        },
        site_did: site.clone(),
        round_id: [0xAA; 8],
        officer_signatures: vec![],
        site_root_sig: None,
    };
    let sign = |mut auth: DisasterAuthorization,
                signers: [usize; 2],
                binding: Option<&DisasterBinding>| {
        let message = binding.map_or_else(
            || officer_signing_input(&auth),
            |scope| officer_signing_input_scoped(&auth, scope),
        );
        auth.officer_signatures = signers
            .into_iter()
            .map(|i| OfficerSig {
                officer_id: officers[i].0.to_string(),
                ed25519_sig: sign_ed25519(&officers[i].1, &message),
            })
            .collect();
        auth.site_root_sig = Some(sign_hybrid_44(
            &root.ed25519,
            &root.mldsa,
            &auth.site_root_signing_input_with_binding(binding),
        ));
        auth
    };
    let auth = sign(unsigned.clone(), [0, 1], None);
    emit(output, "authorization", &auth.encode_payload());
    let duplicate = sign(unsigned.clone(), [0, 0], None);
    emit(
        output,
        "authorization-duplicate",
        &duplicate.encode_payload(),
    );
    let mut scoped = unsigned.clone();
    scoped.target.capabilities = ScopeSet::from_strings(["mesh.peer"]).unwrap();
    let scoped = sign(scoped, [0, 1], Some(&binding));
    emit(output, "scoped-authorization", &scoped.encode_payload());
    let mut wrong_subject = unsigned;
    wrong_subject.target.subject_pubkey_thumbprint[0] ^= 1;
    let wrong_subject = sign(wrong_subject, [0, 1], None);
    emit(
        output,
        "authorization-subject",
        &wrong_subject.encode_payload(),
    );
    let mut bad_ml = auth.clone();
    bad_ml.site_root_sig.as_mut().unwrap().mldsa[0] ^= 1;
    emit(output, "authorization-ml-dsa", &bad_ml.encode_payload());

    let verifier = Verifier::new(
        vec![TrustedRoot {
            site,
            root_pubkeys: KeySetBytes::from(&site_keys),
        }],
        Arc::new(InMemoryStatusProvider::new()),
        Arc::new(MemorySTHCache::new()),
        LogId::new([0xAA; 32]),
    );
    let verify = |auth: &DisasterAuthorization, roster, opening, millis| {
        let auth = DisasterAuthorization::decode_payload(&auth.encode_payload()).unwrap();
        verifier.verify_disaster_issued(
            &auth,
            roster,
            opening,
            DecisionTime::new(Arc::new(FixedClock::new(millis))),
        )
    };
    verifier
        .with_admission_audience(deployment.audience)
        .verify_disaster_issued_scoped(
            &scoped,
            &signed_roster,
            &scoped_open,
            DecisionTime::new(Arc::new(FixedClock::new(NOW))),
            deployment,
        )
        .unwrap();
    verify(&auth, &signed_roster, &signed_open, NOW).unwrap();
    verify(&auth, &signed_roster, &signed_open, NOW + 500).unwrap();
    assert!(matches!(
        verify(&auth, &signed_roster, &signed_open, NOW + 501),
        Err(VerifierError::DisasterQuorumFailed(
            DisasterError::OfficerNotActive { .. }
        ))
    ));
    assert!(matches!(
        verify(&duplicate, &signed_roster, &signed_open, NOW),
        Err(VerifierError::DisasterQuorumFailed(
            DisasterError::DuplicateOfficerSignature(_)
        ))
    ));
    assert!(matches!(
        verify(&wrong_subject, &signed_roster, &signed_open, NOW),
        Err(VerifierError::DisasterQuorumFailed(
            DisasterError::SubjectThumbprintMismatch
        ))
    ));
    assert!(matches!(
        verify(&bad_ml, &signed_roster, &signed_open, NOW),
        Err(VerifierError::DisasterSiteRootSigFailed(_))
    ));
    assert!(matches!(
        verify(&auth, &signed_alias, &signed_open, NOW),
        Err(VerifierError::DisasterQuorumFailed(
            DisasterError::DuplicateOfficerKey
        ))
    ));
    assert!(matches!(
        verify(&auth, &wrong_purpose, &signed_open, NOW),
        Err(VerifierError::DisasterOfficerSetSigFailed(_))
    ));
    for invalid in [&future, &bad_genesis] {
        assert!(matches!(
            verify(&auth, &signed_roster, invalid, NOW),
            Err(VerifierError::DisasterRoundOpenInvalid { .. })
        ));
    }
}

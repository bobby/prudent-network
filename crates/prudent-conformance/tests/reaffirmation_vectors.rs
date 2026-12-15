//! ADR-0100 locked wire, content-binding and raw member proof witnesses.
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use prudent_core::{
    codec::{cose::HybridEnvelope44, cose_sign1::Ed25519Envelope, CosePurpose},
    credentials::{AdmissionAudience, MemberCredentialDigest, Rac},
    reaffirmation::{ReAffirmChallenge, ReAffirmProof, ReAffirmRequest},
};
use std::{collections::HashMap, fs, path::PathBuf};
fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/reaffirmation")
}

#[test]
fn deployment_scoped_reaffirmation_matches_locked_bytes() {
    let k = keys();
    let audience = AdmissionAudience::new([0x31; 32]).unwrap();
    let mut foreign = *audience.as_bytes();
    foreign[31] ^= 1;
    let foreign = AdmissionAudience::new(foreign).unwrap();
    let site = VerifyingKey::from_bytes(k["site_ed25519"].as_slice().try_into().unwrap()).unwrap();
    let member_key =
        SigningKey::from_bytes(k["synthetic_member_ed_seed"].as_slice().try_into().unwrap());
    let member = HybridEnvelope44::decode(&read("positive/deployment-member.cbor")).unwrap();
    member
        .verify_bytes(
            audience.context(CosePurpose::MemberVc),
            site.as_bytes(),
            &k["site_mldsa44"],
        )
        .unwrap();
    let envelope = Ed25519Envelope::decode(&read("positive/deployment-challenge.cbor")).unwrap();
    let challenge = ReAffirmChallenge::decode_from_envelope(&envelope).unwrap();
    let proof = |scope| {
        ReAffirmProof::from_challenge_for_audience(
            &envelope,
            &challenge.site_did,
            &site,
            &member,
            &member_key,
            challenge.site_timestamp + 1000,
            scope,
        )
    };
    assert_eq!(
        proof(&audience).unwrap().encode(),
        read("positive/deployment-proof.cbor")
    );
    assert!(proof(&foreign).is_err());
    let rac = Ed25519Envelope::decode(&read("positive/deployment-rac.cbor")).unwrap();
    rac.verify(audience.context(CosePurpose::Reaffirmation), &site)
        .unwrap();
    assert!(rac
        .verify(foreign.context(CosePurpose::Reaffirmation), &site)
        .is_err());
    assert_eq!(
        Rac::decode_from_envelope(&rac).unwrap().credential_digest,
        MemberCredentialDigest::from_envelope(&member).unwrap()
    );
}
fn read(name: &str) -> Vec<u8> {
    fs::read(root().join(name)).unwrap()
}
fn keys() -> HashMap<String, Vec<u8>> {
    fs::read_to_string(root().join("synthetic-witness.tsv"))
        .unwrap()
        .lines()
        .map(|line| {
            let (name, hex) = line.split_once('\t').unwrap();
            let bytes = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect();
            (name.to_string(), bytes)
        })
        .collect()
}
#[test]
fn signed_flow_content_and_reciprocal_proof_bytes_match() {
    let k = keys();
    let site = VerifyingKey::from_bytes(k["site_ed25519"].as_slice().try_into().unwrap()).unwrap();
    let member = HybridEnvelope44::decode(&read("positive/member.cbor")).unwrap();
    member
        .verify_bytes(CosePurpose::MemberVc, site.as_bytes(), &k["site_mldsa44"])
        .unwrap();
    let digest = MemberCredentialDigest::from_envelope(&member).unwrap();
    assert_eq!(digest.0.as_slice(), k["credential_digest"]);
    let request = ReAffirmRequest::decode(&read("positive/request.cbor")).unwrap();
    assert_eq!(request.encode(), read("positive/request.cbor"));
    assert_eq!(request.credential_digest, digest);
    let envelope = Ed25519Envelope::decode(&read("positive/challenge.cbor")).unwrap();
    envelope
        .verify(CosePurpose::ReaffirmationChallenge, &site)
        .unwrap();
    let challenge = ReAffirmChallenge::decode_from_envelope(&envelope).unwrap();
    assert_eq!(challenge.credential_digest, digest);
    assert_eq!(challenge.vc_id, request.vc_id);
    let proof = ReAffirmProof::decode(&read("positive/proof.cbor")).unwrap();
    assert_eq!(proof.encode(), read("positive/proof.cbor"));
    let synthetic =
        SigningKey::from_bytes(k["synthetic_member_ed_seed"].as_slice().try_into().unwrap());
    synthetic
        .verifying_key()
        .verify_strict(&k["proof_input"], &Signature::from_bytes(&proof.member_sig))
        .unwrap();
    assert!(ReAffirmProof::from_challenge_for_audience(
        &envelope,
        &request.target_site_did,
        &site,
        &member,
        &synthetic,
        challenge.site_timestamp + 1000,
        &AdmissionAudience::new([0x31; 32]).unwrap(),
    )
    .is_err());
    let rac_env = Ed25519Envelope::decode(&read("positive/rac.cbor")).unwrap();
    rac_env.verify(CosePurpose::Reaffirmation, &site).unwrap();
    let rac = Rac::decode_from_envelope(&rac_env).unwrap();
    assert_eq!(rac.credential_digest, digest);
    assert_eq!(rac.vc_id_ref, request.vc_id);
}
#[test]
fn legacy_and_unknown_field_maps_are_not_accepted() {
    for name in ["request-legacy", "request-extra-field"] {
        assert!(ReAffirmRequest::decode(&read(&format!("negative/{name}.cbor"))).is_err());
    }
    for name in ["proof-legacy", "proof-extra-field"] {
        assert!(ReAffirmProof::decode(&read(&format!("negative/{name}.cbor"))).is_err());
    }
    let k = keys();
    let site = VerifyingKey::from_bytes(k["site_ed25519"].as_slice().try_into().unwrap()).unwrap();
    for name in ["challenge-legacy", "challenge-extra-field"] {
        let env = Ed25519Envelope::decode(&read(&format!("negative/{name}.cbor"))).unwrap();
        env.verify(CosePurpose::ReaffirmationChallenge, &site)
            .unwrap();
        assert!(ReAffirmChallenge::decode_from_envelope(&env).is_err());
    }
    for name in [
        "rac-legacy",
        "rac-extra-field",
        "rac-overlong",
        "rac-empty-interval",
    ] {
        let env = Ed25519Envelope::decode(&read(&format!("negative/{name}.cbor"))).unwrap();
        env.verify(CosePurpose::Reaffirmation, &site).unwrap();
        assert!(Rac::decode_from_envelope(&env).is_err());
    }
}

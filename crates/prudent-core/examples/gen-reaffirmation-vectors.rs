//! Public synthetic ADR-0100 wire/proof witnesses. Never deploy these keys.
use dcbor::{CBORCase, Map, CBOR};
use prudent_core::{
    codec::{
        cbor::decode_with_limit, cose::HybridEnvelope44, cose_sign1::Ed25519Envelope, CosePurpose,
    },
    credentials::{DidUri, MemberCredentialDigest, MemberVC, Rac},
    identity::{derive_keyset_from_seed, KeySetBytes},
    reaffirmation::{proof_signing_input, ReAffirmChallenge, ReAffirmProof, ReAffirmRequest},
};
use std::{fs, path::Path};

fn changed(payload: &[u8], removed: &[&str], extras: &[(&str, CBOR)]) -> Vec<u8> {
    let cbor = decode_with_limit(payload, 4096).unwrap();
    let CBORCase::Map(map) = cbor.as_case() else {
        unreachable!()
    };
    let mut out = Map::new();
    for (k, v) in map.iter() {
        if matches!(k.as_case(),CBORCase::Text(s) if removed.contains(&s.as_str())) {
            continue;
        }
        out.insert(k.clone(), v.clone());
    }
    for (k, v) in extras {
        out.insert(*k, v.clone());
    }
    CBOR::from(out).to_cbor_data()
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn main() {
    let root = Path::new("spec/vectors/reaffirmation");
    for dir in ["positive", "negative"] {
        fs::create_dir_all(root.join(dir)).unwrap();
    }
    let member = HybridEnvelope44::decode(
        &fs::read("spec/vectors/credentials/positive/member-vc-001.cbor").unwrap(),
    )
    .unwrap();
    let claim = MemberVC::decode_from_envelope(&member).unwrap();
    let digest = MemberCredentialDigest::from_envelope(&member).unwrap();
    let (site_keys, site) = derive_keyset_from_seed([0x50; 32]);
    let (_, subject) = derive_keyset_from_seed([0x40; 32]);
    assert_eq!(
        claim.subject_keys.ed25519,
        subject.ed25519.verifying_key().to_bytes()
    );
    let now = 1_700_000_001_000;
    let request = ReAffirmRequest {
        vc_id: claim.vc_id,
        credential_digest: digest,
        subject_pubkey_thumbprint: claim.subject_pubkey_thumbprint,
        member_timestamp: now,
        target_site_did: DidUri::new("did:web:site-a.example").unwrap(),
    };
    let challenge = ReAffirmChallenge {
        challenge_id: [0x31; 16],
        nonce: [0x32; 16],
        site_timestamp: now,
        valid_until: now + 300_000,
        authority_valid_until: claim.valid_until,
        vc_id: claim.vc_id,
        credential_digest: digest,
        site_did: request.target_site_did.clone(),
    };
    let signed = Ed25519Envelope::sign(
        challenge.encode_payload(),
        CosePurpose::ReaffirmationChallenge,
        &site.ed25519,
    )
    .unwrap();
    let proof = ReAffirmProof::from_challenge(
        &signed,
        &challenge.site_did,
        &site.ed25519.verifying_key(),
        &member,
        &subject.ed25519,
        now + 1000,
    )
    .unwrap();
    let rac = Rac {
        rac_id: [0x33; 16],
        vc_id_ref: claim.vc_id,
        credential_digest: digest,
        issued_at: now + 1000,
        valid_until: now + 1000 + 3_600_000,
        issuer_did: challenge.site_did.clone(),
    };
    let signed_rac = Ed25519Envelope::sign(
        rac.encode_payload(),
        CosePurpose::Reaffirmation,
        &site.ed25519,
    )
    .unwrap();
    for (name, wire) in [
        ("request", request.encode()),
        ("challenge", signed.encode().unwrap()),
        ("proof", proof.encode()),
        ("rac", signed_rac.encode().unwrap()),
        ("member", member.encode().unwrap()),
    ] {
        fs::write(root.join(format!("positive/{name}.cbor")), wire).unwrap();
    }
    for (name, payload, purpose) in [
        (
            "challenge-legacy",
            changed(
                &challenge.encode_payload(),
                &["vc_id", "credential_digest", "authority_valid_until"],
                &[],
            ),
            CosePurpose::ReaffirmationChallenge,
        ),
        (
            "challenge-extra-field",
            changed(
                &challenge.encode_payload(),
                &[],
                &[("ignored", 1u64.into())],
            ),
            CosePurpose::ReaffirmationChallenge,
        ),
        (
            "rac-legacy",
            changed(&rac.encode_payload(), &["credential_digest"], &[]),
            CosePurpose::Reaffirmation,
        ),
        (
            "rac-extra-field",
            changed(&rac.encode_payload(), &[], &[("ignored", 1u64.into())]),
            CosePurpose::Reaffirmation,
        ),
        (
            "rac-overlong",
            changed(
                &rac.encode_payload(),
                &[],
                &[("valid_until", (rac.issued_at + 86_400_001).into())],
            ),
            CosePurpose::Reaffirmation,
        ),
        (
            "rac-empty-interval",
            changed(
                &rac.encode_payload(),
                &[],
                &[("valid_until", rac.issued_at.into())],
            ),
            CosePurpose::Reaffirmation,
        ),
    ] {
        let wire = Ed25519Envelope::sign(payload, purpose, &site.ed25519)
            .unwrap()
            .encode()
            .unwrap();
        fs::write(root.join(format!("negative/{name}.cbor")), wire).unwrap();
    }
    fs::write(
        root.join("negative/request-legacy.cbor"),
        changed(&request.encode(), &["credential_digest"], &[]),
    )
    .unwrap();
    fs::write(
        root.join("negative/request-extra-field.cbor"),
        changed(&request.encode(), &[], &[("ignored", true.into())]),
    )
    .unwrap();
    fs::write(
        root.join("negative/proof-legacy.cbor"),
        changed(
            &proof.encode(),
            &[],
            &[
                (
                    "nonce_echo",
                    dcbor::ByteString::from(challenge.nonce.as_slice()).into(),
                ),
                ("site_timestamp_echo", challenge.site_timestamp.into()),
                (
                    "vc_id",
                    dcbor::ByteString::from(challenge.vc_id.as_slice()).into(),
                ),
            ],
        ),
    )
    .unwrap();
    fs::write(
        root.join("negative/proof-extra-field.cbor"),
        changed(&proof.encode(), &[], &[("ignored", true.into())]),
    )
    .unwrap();
    // These are public test seeds, not a private-key export mechanism.
    let metadata=format!("site_ed25519\t{}\nsite_mldsa44\t{}\nmember_ed25519\t{}\nsynthetic_member_ed_seed\t{}\ncredential_digest\t{}\nproof_digest\t{}\n",
        hex(&site_keys.ed25519.to_bytes()),hex(&KeySetBytes::from(&site_keys).mldsa),
        hex(&subject.ed25519.verifying_key().to_bytes()),hex(&subject.ed25519.to_bytes()),
        hex(&digest.0),hex(&proof_signing_input(&challenge, &site_keys.ed25519.to_bytes())));
    fs::write(root.join("synthetic-witness.tsv"), metadata).unwrap();
}

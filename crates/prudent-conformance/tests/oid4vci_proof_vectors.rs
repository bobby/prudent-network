//! Independent OpenSSL challenge fixtures for the device-side production signer.
use ed25519_dalek::SigningKey;
use prudent_core::{
    codec::{cose_sign1::Ed25519Envelope, CosePurpose},
    credentials::{AdmissionAudience, DidUri},
    identity::PubkeyThumbprint,
    oid4vci::{proof_payload, sign_proof_with_context, DeploymentProofBinding},
};

#[test]
fn open_ssl_enrollment_proofs_preserve_the_scoped_profile() {
    let root = prudent_conformance::vector_root().join("oid4vci-proof");
    let signing_key = SigningKey::from_bytes(&[0x51; 32]);
    let issuer = DidUri::new("did:web:site.example").unwrap();
    let nonce = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
    let wide = "é".repeat(2048);
    for (file, challenge) in [
        ("challenge.cbor", nonce),
        ("utf8-byte-boundary.cbor", wide.as_str()),
    ] {
        let locked = std::fs::read(root.join(file)).unwrap();
        assert_eq!(
            sign_proof_with_context(
                challenge,
                &issuer,
                CosePurpose::Oid4vciProof.into(),
                &signing_key
            )
            .unwrap(),
            locked,
            "{file}"
        );
        let envelope = Ed25519Envelope::decode(&locked).unwrap();
        envelope
            .verify(CosePurpose::Oid4vciProof, &signing_key.verifying_key())
            .unwrap();
        assert_eq!(envelope.payload, proof_payload(challenge, &issuer).unwrap());
    }
    let read = |file| std::fs::read(root.join(file)).unwrap();
    // SHA-256 of the canonical Site URL https://site.example/enroll/.
    let digest = [
        0x34, 0x3c, 0x51, 0x3b, 0xa6, 0x96, 0x3f, 0xf0, 0x6f, 0xd5, 0xbe, 0x11, 0x87, 0x38, 0xb0,
        0x1c, 0xff, 0x61, 0x2b, 0x37, 0xb2, 0x8a, 0xd8, 0x79, 0x2e, 0xa4, 0xab, 0x62, 0x8e, 0xc3,
        0x23, 0x64,
    ];
    let binding = DeploymentProofBinding::new(
        &AdmissionAudience::new([0x21; 32]).unwrap(),
        &PubkeyThumbprint([0x47; 32]),
        digest,
    );
    for file in ["challenge.cbor", "utf8-byte-boundary.cbor"] {
        let historical = Ed25519Envelope::decode(&read(file)).unwrap();
        assert!(
            historical
                .verify(binding.context(), &signing_key.verifying_key())
                .is_err(),
            "{file}"
        );
    }
    let scoped = read("deployment-challenge.cbor");
    assert_eq!(
        sign_proof_with_context(nonce, &issuer, binding.context(), &signing_key).unwrap(),
        scoped,
    );
    let proof = Ed25519Envelope::decode(&scoped).unwrap();
    proof
        .verify(binding.context(), &signing_key.verifying_key())
        .unwrap();
    assert!(proof
        .verify(CosePurpose::Oid4vciProof, &signing_key.verifying_key())
        .is_err());
    assert!(Ed25519Envelope::decode(&read("noncanonical-array.cbor")).is_err());
    let wrong_purpose = Ed25519Envelope::decode(&read("wrong-purpose.cbor")).unwrap();
    assert!(wrong_purpose
        .verify(CosePurpose::Oid4vciProof, &signing_key.verifying_key())
        .is_err());
    let expected = proof_payload(nonce, &issuer).unwrap();
    for file in ["wrong-tag.cbor", "trailing-field.cbor"] {
        let envelope = Ed25519Envelope::decode(&read(file)).unwrap();
        envelope
            .verify(CosePurpose::Oid4vciProof, &signing_key.verifying_key())
            .unwrap();
        assert_ne!(envelope.payload, expected);
    }
    assert!(sign_proof_with_context(
        &(wide + "a"),
        &issuer,
        CosePurpose::Oid4vciProof.into(),
        &signing_key
    )
    .is_err());
}

//! Independent OpenSSL challenge fixtures for the device-side production signer.
use ed25519_dalek::SigningKey;
use prudent_core::{
    codec::{cose_sign1::Ed25519Envelope, CosePurpose},
    credentials::DidUri,
    oid4vci::{proof_payload, sign_proof},
};

#[test]
fn open_ssl_enrollment_proofs_match_the_wallet() {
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
            sign_proof(challenge, &issuer, &signing_key).unwrap(),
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
    assert!(sign_proof(&(wide + "a"), &issuer, &signing_key).is_err());
}

use ed25519_dalek::{SigningKey, VerifyingKey};
use prudent_admission::did_resolver::{verify_did_sig, DidDocument, DidSigError};
use prudent_core::codec::{cose_sign1::Ed25519Envelope, CosePurpose};

const BODY: &[u8] = include_bytes!("../../../spec/vectors/did-document-signature/did.json");
const COMPANION: &[u8] =
    include_bytes!("../../../spec/vectors/did-document-signature/did.json.sig");
const ROOT: &[u8; 32] =
    include_bytes!("../../../spec/vectors/did-document-signature/root-ed25519.bin");

#[test]
fn reproduces_and_verifies_the_independent_companion() {
    let signer = SigningKey::from_bytes(&[0x57; 32]);
    let pinned = VerifyingKey::from_bytes(ROOT).expect("test root pin");
    assert_eq!(signer.verifying_key(), pinned);
    let wire = Ed25519Envelope::sign(BODY.to_vec(), CosePurpose::DidDocument, &signer)
        .expect("sign synthetic document")
        .encode()
        .expect("encode companion");
    assert_eq!(wire, COMPANION);
    verify_did_sig(COMPANION, BODY, &pinned).expect("verify exact signed body");
    let document = DidDocument::parse(BODY).expect("parse signed document");
    assert_eq!(document.id, "did:web:site-a.example");
    assert_eq!(
        document.x_site_bundle(),
        Some("https://site-a.example/trust.cbor")
    );
}

#[test]
fn rejects_substituted_document_key_scope_and_framing() {
    let pinned = VerifyingKey::from_bytes(ROOT).expect("test root pin");
    for malformed in [
        include_bytes!("../../../spec/vectors/did-document-signature/negative/wrong-purpose.cbor")
            .as_slice(),
        include_bytes!(
            "../../../spec/vectors/did-document-signature/negative/bound-elsewhere.cbor"
        )
        .as_slice(),
        include_bytes!("../../../spec/vectors/did-document-signature/negative/truncated.cbor")
            .as_slice(),
    ] {
        assert!(matches!(
            verify_did_sig(malformed, BODY, &pinned),
            Err(DidSigError::Envelope(_))
        ));
    }
    let mut different_body = BODY.to_vec();
    different_body.push(b' ');
    assert!(matches!(
        verify_did_sig(COMPANION, &different_body, &pinned),
        Err(DidSigError::PayloadMismatch)
    ));
    let other = SigningKey::from_bytes(&[0x58; 32]).verifying_key();
    assert!(matches!(
        verify_did_sig(COMPANION, BODY, &other),
        Err(DidSigError::Envelope(_))
    ));
}

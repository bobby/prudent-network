use std::sync::Arc;

use prudent_admission::{
    did_resolver::{sign_did_document, DidSigError},
    transparency::{LogId, MemorySTHCache},
    verifier::{InMemoryStatusProvider, TrustedRoot, Verifier, VerifierError},
};
use prudent_core::{
    clock::{DecisionTime, FixedClock},
    codec::{cose_sign1::Ed25519Envelope, CoseContext},
    credentials::DidUri,
    identity::{derive_keyset_from_seed, SecretKeyBundle},
};
use sha2::{Digest, Sha256};

const BODY: &[u8] = include_bytes!("../../../spec/vectors/did-document-signature/did.json");
const COMPANION: &[u8] =
    include_bytes!("../../../spec/vectors/did-document-signature/did.json.sig");

fn authority() -> (TrustedRoot, SecretKeyBundle) {
    let (keys, secrets) = derive_keyset_from_seed([0x57; 32]);
    (
        TrustedRoot {
            site: DidUri::new("did:web:site-a.example").unwrap(),
            root_pubkeys: (&keys).into(),
        },
        secrets,
    )
}

fn verifier(root: TrustedRoot) -> Verifier {
    Verifier::new(
        vec![root],
        Arc::new(InMemoryStatusProvider::new()),
        Arc::new(MemorySTHCache::new()),
        LogId([0x34; 32]),
    )
}

fn time() -> DecisionTime {
    DecisionTime::new(Arc::new(FixedClock::new(1_700_000_000_000)))
}

#[test]
fn reproduces_and_verifies_the_independent_companion() {
    let (root, signer) = authority();
    assert_eq!(
        &root.root_pubkeys.ed25519,
        include_bytes!("../../../spec/vectors/did-document-signature/root-ed25519.bin")
    );
    let wire = sign_did_document(BODY, &root.site, &signer).expect("sign synthetic document");
    assert_eq!(wire, COMPANION);
    let site = root.site.clone();
    let document = verifier(root)
        .verify_cached_did_document(&site, Sha256::digest(BODY).into(), BODY, COMPANION, time())
        .expect("verify the approved JSON and current Site pin");
    assert_eq!(document.id, site.as_str());
    assert_eq!(
        document.x_site_bundle(),
        Some("https://site-a.example/trust.cbor")
    );
}

#[test]
fn rejects_substituted_site_revision_key_set_and_framing() {
    let (root, signer) = authority();
    let check = |root: &TrustedRoot, wire: &[u8], body: &[u8], revision| {
        verifier(root.clone()).verify_cached_did_document(&root.site, revision, body, wire, time())
    };
    let pinned_revision = Sha256::digest(BODY).into();
    for malformed in [
        include_bytes!("../../../spec/vectors/did-document-signature/negative/wrong-purpose.cbor")
            .as_slice(),
        include_bytes!(
            "../../../spec/vectors/did-document-signature/negative/bound-elsewhere.cbor"
        )
        .as_slice(),
        include_bytes!("../../../spec/vectors/did-document-signature/negative/truncated.cbor")
            .as_slice(),
        include_bytes!("../../../spec/vectors/did-document-signature/negative/empty-binding.cbor")
            .as_slice(),
    ] {
        assert!(matches!(
            check(&root, malformed, BODY, pinned_revision),
            Err(VerifierError::DidSigInvalid(DidSigError::Envelope(_)))
        ));
    }

    let mut alternate_body = BODY.to_vec();
    alternate_body.push(b' ');
    assert!(matches!(
        check(&root, COMPANION, &alternate_body, pinned_revision),
        Err(VerifierError::DidSigInvalid(DidSigError::PayloadMismatch))
    ));
    let signed_alternate = sign_did_document(&alternate_body, &root.site, &signer).unwrap();
    assert!(matches!(
        check(&root, &signed_alternate, &alternate_body, pinned_revision),
        Err(VerifierError::DidSigInvalid(DidSigError::RevisionMismatch))
    ));

    let mut other = root.clone();
    other.site = DidUri::new("did:web:site-b.example").unwrap();
    assert!(matches!(
        check(&other, COMPANION, BODY, pinned_revision),
        Err(VerifierError::DidSigInvalid(DidSigError::Envelope(_)))
    ));
    assert!(matches!(
        sign_did_document(BODY, &other.site, &signer),
        Err(DidSigError::SiteMismatch)
    ));

    // The signing key is unchanged across the simulated root replacement.
    let mut successor = root.clone();
    successor.root_pubkeys.x25519[31] ^= 1;
    assert!(matches!(
        check(&successor, COMPANION, BODY, pinned_revision),
        Err(VerifierError::DidSigInvalid(DidSigError::Envelope(_)))
    ));

    let huge = vec![0; 96 * 1024 + 1];
    assert!(matches!(
        check(&root, &huge, BODY, pinned_revision),
        Err(VerifierError::DidSigInvalid(DidSigError::TooLarge(_)))
    ));
    let oversized_document = vec![0; 64 * 1024 + 1];
    assert!(matches!(
        check(&root, COMPANION, &oversized_document, pinned_revision),
        Err(VerifierError::DidSigInvalid(DidSigError::Document(_)))
    ));
}

#[test]
fn maximum_document_body_still_fits_in_the_companion() {
    let (root, signer) = authority();
    let mut body = BODY.to_vec();
    body.resize(64 * 1024, b' ');
    let wire = sign_did_document(&body, &root.site, &signer).unwrap();
    let parsed = verifier(root.clone())
        .verify_cached_did_document(
            &root.site,
            Sha256::digest(&body).into(),
            &body,
            &wire,
            time(),
        )
        .unwrap();
    assert_eq!(parsed.id, root.site.as_str());
}

#[test]
fn refuses_a_fresh_signature_over_a_body_naming_another_site() {
    let (root, signer) = authority();
    let wrong = br#"{"id":"did:web:site-b.example"}"#;
    let mut binding = [0; 64];
    binding[..32].copy_from_slice(&Sha256::digest(root.site.as_str().as_bytes()));
    binding[32..].copy_from_slice(root.root_pubkeys.thumbprint().unwrap().as_bytes());
    let wire = Ed25519Envelope::sign(
        wrong.to_vec(),
        CoseContext::for_did_document(&binding),
        &signer.ed25519,
    )
    .unwrap()
    .encode()
    .unwrap();
    assert!(matches!(
        verifier(root.clone()).verify_cached_did_document(
            &root.site,
            Sha256::digest(wrong).into(),
            wrong,
            &wire,
            time()
        ),
        Err(VerifierError::DidSigInvalid(DidSigError::SiteMismatch))
    ));
}

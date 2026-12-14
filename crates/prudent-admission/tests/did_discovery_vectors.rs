use std::path::Path;

use prudent_admission::did_resolver::{document::MAX_DID_DOCUMENT_BYTES, DidDocument};

const CORPUS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../spec/vectors/did-discovery"
);
const DOCUMENT: &[u8] = include_bytes!("../../../spec/vectors/did-discovery/site-a.json");

#[test]
fn rust_selects_the_same_site_and_service_endpoints_as_go() {
    let document = DidDocument::parse(DOCUMENT).unwrap();
    assert_eq!(document.id, "did:web:site-a.example");
    assert_eq!(document.verification_method.len(), 2);
    assert_eq!(document.key_agreement, ["did:web:site-a.example#agreement"]);
    assert_eq!(
        document.rekor_endpoint(),
        Some("https://log.site-a.example")
    );
    assert_eq!(
        document.status_list_base(),
        Some("https://site-a.example/status/")
    );
    assert_eq!(
        document.status_mutation_feed(),
        Some("wss://site-a.example/status/feed")
    );
    assert_eq!(
        document.x_site_bundle(),
        Some("https://site-a.example/trust.cbor")
    );
    assert_eq!(
        document.disaster_officers(),
        Some("https://site-a.example/officers.cbor")
    );
    assert_eq!(
        document.vc_issuance(),
        Some("https://site-a.example/enroll")
    );
    assert!(document.service_by_type("KeyRotationLog2025").is_none());
}

#[test]
fn rust_rejects_shared_negative_discovery_documents() {
    let negatives = std::fs::read_dir(Path::new(CORPUS).join("negative"))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert!(!negatives.is_empty());
    for negative in negatives {
        let wire = std::fs::read(negative.path()).unwrap();
        assert!(
            DidDocument::parse(&wire).is_err(),
            "accepted {}",
            negative.file_name().to_string_lossy()
        );
    }
    let mut padded = DOCUMENT.to_vec();
    padded.resize(MAX_DID_DOCUMENT_BYTES, b' ');
    DidDocument::parse(&padded).unwrap();
    padded.push(b' ');
    assert!(DidDocument::parse(&padded).is_err());
}

#[test]
fn extensions_obey_the_same_container_depth_limit_as_go() {
    for (arrays, accepted) in [(126, true), (127, false)] {
        let body = format!(
            r#"{{"id":"did:web:site-a.example","extension":{}null{}}}"#,
            "[".repeat(arrays),
            "]".repeat(arrays),
        );
        assert_eq!(DidDocument::parse(body.as_bytes()).is_ok(), accepted);
    }
}

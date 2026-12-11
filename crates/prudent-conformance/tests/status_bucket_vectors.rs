//! Signed URL binding is a claim constraint, separate from signature validity.
use prudent_conformance::load_vector;
use prudent_core::{
    codec::{cose_sign1::Ed25519Envelope, CosePurpose},
    identity::derive_keyset_from_seed,
    status_list::StatusListBucket,
};
#[test]
fn status_bucket_claims_require_bounded_signed_canonical_urls() {
    let (issuer, _) = derive_keyset_from_seed([0x50; 32]);
    for (path, valid) in [
        ("status-list/positive/bucket-valid.cbor", true),
        ("status-list/negative/bucket-missing-url.cbor", false),
        ("status-list/negative/bucket-unknown-field.cbor", false),
        ("status-list/negative/bucket-url-too-long.cbor", false),
    ] {
        let bytes = load_vector(path).unwrap();
        let envelope = Ed25519Envelope::decode(&bytes).unwrap();
        assert_eq!(envelope.encode().unwrap(), bytes);
        envelope
            .verify(CosePurpose::StatusBucket, &issuer.ed25519)
            .expect("each fixture remains correctly signed");
        let claim = StatusListBucket::decode_payload(&envelope.payload);
        if valid {
            let claim = claim.unwrap();
            assert_eq!(claim.bucket, 7);
            assert_eq!(claim.bucket_url, "https://site-a.example/opaque-status");
            assert_eq!(claim.encode_payload(), envelope.payload);
            assert!(!claim.is_revoked(0).unwrap());
        } else {
            assert!(claim.is_err(), "invalid claim accepted: {path}");
        }
    }
}

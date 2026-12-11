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
        ("status-list/positive/bucket-revoked.cbor", true),
        ("status-list/positive/bucket-refreshed.cbor", true),
        // Individually valid; rejection requires a previously observed revocation.
        ("status-list/negative/bucket-cleared-revocation.cbor", true),
        ("status-list/negative/bucket-legacy.cbor", false),
        ("status-list/negative/bucket-missing-expiry.cbor", false),
        ("status-list/negative/bucket-missing-generation.cbor", false),
        ("status-list/negative/bucket-empty-interval.cbor", false),
        ("status-list/negative/bucket-reversed-interval.cbor", false),
        ("status-list/negative/bucket-overlong-interval.cbor", false),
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
            assert_eq!(
                claim.is_revoked(0).unwrap(),
                path.ends_with("bucket-revoked.cbor") || path.ends_with("bucket-refreshed.cbor")
            );
            claim.validate_at(claim.issued_at).unwrap();
            assert!(claim.validate_at(claim.issued_at - 1).is_err());
            assert!(claim.validate_at(claim.valid_until).is_err());
        } else {
            assert!(claim.is_err(), "invalid claim accepted: {path}");
        }
    }
}

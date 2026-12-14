use std::{collections::HashMap, path::Path};

use ed25519_dalek::VerifyingKey;
use prudent_admission::verifier::{
    admission_snapshot::build_file_status_provider, AdmissionSnapshot, AdmissionSnapshotError,
    RawStatusBucketProvider, SnapshotBucket, SnapshotFileStatusSource, StatusError, StatusHistory,
    ADMISSION_SNAPSHOT_VERSION,
};
use prudent_core::{
    credentials::{DidUri, StatusListRef},
    identity::{derive_keyset_from_seed, KeySetBytes},
};

const CORPUS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../spec/vectors/admission-snapshot"
);
const NOW: u64 = 1_700_000_000_000;
const URL: &str = "https://site-a.example/opaque-status";
const BUCKET: &[u8] =
    include_bytes!("../../../spec/vectors/status-list/positive/bucket-revoked.cbor");

#[test]
fn rust_reproduces_go_snapshots_and_reads_the_signed_revocation() {
    let mut expected = AdmissionSnapshot {
        version: ADMISSION_SNAPSHOT_VERSION,
        log_id: [0x45; 32],
        captured_at_ms: NOW,
        buckets: Vec::new(),
    };
    let empty = Path::new(CORPUS).join("empty.cbor");
    assert_eq!(expected.encode(), std::fs::read(&empty).unwrap());
    assert_eq!(AdmissionSnapshot::load_from_file(empty).unwrap(), expected);

    expected.buckets.push(SnapshotBucket {
        url: URL.to_owned(),
        envelope_bytes: BUCKET.to_vec(),
    });
    let path = Path::new(CORPUS).join("revoked.cbor");
    assert_eq!(expected.encode(), std::fs::read(&path).unwrap());
    let snapshot = AdmissionSnapshot::load_from_file(&path).unwrap();
    assert_eq!(snapshot, expected);

    let issuer = DidUri::new("did:web:site-a.example").unwrap();
    let (keys, _) = derive_keyset_from_seed([0x50; 32]);
    let pin = VerifyingKey::from_bytes(&KeySetBytes::from(&keys).ed25519).unwrap();
    let history = StatusHistory::in_memory(HashMap::from([(issuer.clone(), pin)]));
    let provider = build_file_status_provider(&path, history).unwrap();
    snapshot
        .validate_status_seeds(provider.as_ref(), NOW)
        .unwrap();
    let reference = StatusListRef::new(URL, 7, 0).unwrap();
    let bucket = provider.fetch(&issuer, &reference, NOW).unwrap();
    assert!(bucket.is_revoked(0).unwrap());
}

#[test]
fn rust_rejects_the_shared_negative_snapshot_corpus() {
    let corpus = Path::new(CORPUS).join("negative");
    for name in ["extra-entry-field", "noncanonical-version", "truncated"] {
        let path = corpus.join(format!("{name}.cbor"));
        assert!(
            AdmissionSnapshot::load_from_file(path).is_err(),
            "accepted {name}"
        );
    }
}

#[test]
fn an_ambiguous_bucket_does_not_disable_a_unique_bucket() {
    let path = Path::new(CORPUS).join("ambiguous-url.cbor");
    let snapshot = AdmissionSnapshot::load_from_file(&path).unwrap();
    assert!(matches!(
        snapshot.in_memory_status_provider(HashMap::new()),
        Err(AdmissionSnapshotError::DuplicateBucketUrl)
    ));

    let provider = SnapshotFileStatusSource::new(path);
    assert!(matches!(
        provider.fetch_envelope("https://site-a.example/ambiguous"),
        Err(StatusError::Transport(reason)) if reason == "duplicate bucket URL in admission snapshot"
    ));
    assert_eq!(
        provider.fetch_envelope(URL).unwrap().encode().unwrap(),
        BUCKET
    );
}

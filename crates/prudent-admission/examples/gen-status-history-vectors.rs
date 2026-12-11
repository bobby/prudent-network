//! Export real production SQLite values, not a parallel local-format encoder.
use dcbor::{ByteString, CBORCase, Map, CBOR};
use prudent_admission::verifier::{
    InMemoryRawStatusProvider, SignedStatusProvider, StatusBucketProvider, StatusHistory,
    StatusHistoryId,
};
use prudent_core::{
    codec::{cbor::decode_with_limit, cose_sign1::Ed25519Envelope},
    credentials::{DidUri, StatusListRef},
    identity::derive_keyset_from_seed,
};
use std::{collections::HashMap, fs, path::Path};

fn main() {
    let root = Path::new("spec/vectors/status-history");
    fs::create_dir_all(root.join("positive")).unwrap();
    fs::create_dir_all(root.join("negative")).unwrap();
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("history.sqlite");
    let id = StatusHistoryId::new([0xC2; 32]).unwrap();
    StatusHistory::initialize(&path, id).unwrap();
    let (keys, _) = derive_keyset_from_seed([0x50; 32]);
    let did = DidUri::new("did:web:site-a.example").unwrap();
    let history =
        StatusHistory::open_existing(&path, id, HashMap::from([(did.clone(), keys.ed25519)]))
            .unwrap();
    let raw = InMemoryRawStatusProvider::new();
    let url = "https://site-a.example/opaque-status";
    raw.insert(
        url,
        Ed25519Envelope::decode(
            &fs::read("spec/vectors/status-list/positive/bucket-valid.cbor").unwrap(),
        )
        .unwrap(),
    );
    let provider = SignedStatusProvider::new(raw, history);
    provider
        .fetch(
            &did,
            &StatusListRef::new(url, 7, 0).unwrap(),
            1_700_000_000_000,
        )
        .unwrap();
    let db = rusqlite::Connection::open(&path).unwrap();
    let meta: Vec<u8> = db
        .query_row("SELECT body FROM prudent_status_meta WHERE id=1", [], |r| {
            r.get(0)
        })
        .unwrap();
    let (key, observation): (Vec<u8>, Vec<u8>) = db
        .query_row(
            "SELECT identity, observation FROM prudent_status_buckets",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    for (name, bytes) in [
        ("metadata", &meta),
        ("identity", &key),
        ("observation", &observation),
    ] {
        fs::write(root.join(format!("positive/{name}.cbor")), bytes).unwrap();
    }
    let CBORCase::Map(map) = decode_with_limit(&meta, 4096).unwrap().into_case() else {
        panic!("production metadata is a map")
    };
    for (name, field, replacement) in [
        ("metadata-version", "v", CBOR::from(2u64)),
        ("metadata-count-width", "count", CBOR::from(1u64 << 32)),
        (
            "metadata-id-length",
            "store_id",
            CBOR::from(ByteString::from(vec![0xC2; 31])),
        ),
        ("metadata-unknown", "unknown", CBOR::from(true)),
    ] {
        let mut changed = Map::new();
        for (k, v) in map.iter() {
            changed.insert(k.clone(), v.clone());
        }
        changed.insert(field, replacement);
        fs::write(
            root.join(format!("negative/{name}.cbor")),
            CBOR::from(changed).to_cbor_data(),
        )
        .unwrap();
    }
    let CBORCase::Map(map) = decode_with_limit(&observation, 100 * 1024)
        .unwrap()
        .into_case()
    else {
        panic!("production observation is a map")
    };
    let mut changed = Map::new();
    for (k, v) in map.iter() {
        changed.insert(k.clone(), v.clone());
    }
    changed.insert("root_ed25519", ByteString::from(vec![0; 31]));
    fs::write(
        root.join("negative/observation-root-length.cbor"),
        CBOR::from(changed).to_cbor_data(),
    )
    .unwrap();
    fs::write(
        root.join("negative/identity-bucket-width.cbor"),
        CBOR::from(vec![
            CBOR::from(did.as_str()),
            CBOR::from(url),
            CBOR::from(1u64 << 32),
        ])
        .to_cbor_data(),
    )
    .unwrap();
}

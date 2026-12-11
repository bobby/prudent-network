//! Signed synthetic status-bucket identity witnesses (ADR-0098).
use dcbor::{CBORCase, Map, CBOR};
use prudent_core::{
    codec::{cbor::decode_with_limit, cose_sign1::Ed25519Envelope, CosePurpose},
    credentials::DidUri,
    identity::derive_keyset_from_seed,
    status_list::StatusListBucket,
};
use std::{fs, io::Write as _, path::Path};
fn main() {
    let root = Path::new("spec/vectors/status-list");
    for dir in ["positive", "negative"] {
        fs::create_dir_all(root.join(dir)).unwrap();
    }
    let (_, secret) = derive_keyset_from_seed([0x50; 32]);
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(&[0u8]).unwrap();
    let bucket = StatusListBucket {
        bucket: 7,
        bucket_url: "https://site-a.example/opaque-status".into(),
        issuer_did: DidUri::new("did:web:site-a.example").unwrap(),
        size: 8,
        frozen: false,
        issued_at: 1_700_000_000_000,
        bitstring: gz.finish().unwrap(),
    };
    let payload = bucket.encode_payload();
    let cbor = decode_with_limit(&payload, 64 * 1024).unwrap();
    let CBORCase::Map(map) = cbor.as_case() else {
        unreachable!()
    };
    for name in [
        "bucket-valid",
        "bucket-missing-url",
        "bucket-unknown-field",
        "bucket-url-too-long",
    ] {
        let mut modified = Map::new();
        for (k, v) in map.iter() {
            if name == "bucket-missing-url"
                && matches!(k.as_case(),CBORCase::Text(s) if s=="bucket_url")
            {
                continue;
            }
            modified.insert(k.clone(), v.clone());
        }
        if name == "bucket-unknown-field" {
            modified.insert("unknown", true);
        }
        if name == "bucket-url-too-long" {
            modified.insert("bucket_url", "x".repeat(513));
        }
        let cbor: CBOR = modified.into();
        let env = Ed25519Envelope::sign(
            cbor.to_cbor_data(),
            CosePurpose::StatusBucket,
            &secret.ed25519,
        )
        .unwrap();
        fs::write(
            root.join(if name == "bucket-valid" {
                "positive"
            } else {
                "negative"
            })
            .join(format!("{name}.cbor")),
            env.encode().unwrap(),
        )
        .unwrap();
    }
}

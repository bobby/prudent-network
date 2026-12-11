//! ADR-0097 synthetic carrier witnesses. Real credential authentication is
//! exercised by federation_carriers; malformed fixtures test carrier shape.
#[path = "../tests/support/federation_carriers.rs"]
mod fixture;
use dcbor::{ByteString, CBORCase, Map, CBOR};
use prudent_mesh::{
    bootstrap::{sign::sign_bootstrap_list, test_fixtures::fixture_inner_list},
    trust::{VcPresentation, VcResult},
};
use std::{fs, path::Path};
fn replace(bytes: &[u8], key: CBOR, replacement: Option<(CBOR, CBOR)>) -> Vec<u8> {
    let value = prudent_core::codec::cbor::decode_with_limit(bytes, 512 * 1024).unwrap();
    let CBORCase::Map(original) = value.as_case() else {
        panic!("map")
    };
    let mut map = Map::new();
    for (k, v) in original.iter() {
        if *k != key {
            map.insert(k.clone(), v.clone());
        }
    }
    if let Some((k, v)) = replacement {
        map.insert(k, v);
    }
    CBOR::from(map).to_cbor_data()
}
fn write(kind: &str, name: &str, bytes: Vec<u8>) {
    let dir = Path::new("spec/vectors/admission-carriers").join(kind);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(format!("{name}.cbor")), bytes).unwrap();
}
fn main() {
    let w = fixture::World::new();
    let member = VcPresentation {
        vc_cbor: w.member.encode().unwrap(),
        chain_cbor: w.chain.iter().map(|e| e.encode().unwrap()).collect(),
        federation_groups_cbor: w.groups.iter().map(|e| e.encode().unwrap()).collect(),
    }
    .encode()
    .unwrap();
    let result = VcResult {
        accepted: true,
        error: None,
    }
    .encode();
    let rejected = VcResult {
        accepted: false,
        error: Some("Not authorized".into()),
    }
    .encode();
    let bootstrap = sign_bootstrap_list(
        &fixture_inner_list(),
        &w.remote.secrets,
        w.member.clone(),
        w.chain.clone(),
        w.groups.clone(),
    )
    .unwrap()
    .encode()
    .unwrap();
    write("positive", "vc-presentation-multihop", member.clone());
    write("positive", "vc-result-accepted", result.clone());
    write("positive", "vc-result-rejected", rejected);
    write("positive", "signed-bootstrap-multihop", bootstrap.clone());
    for (name, bytes, key) in [
        ("vc-presentation", &member, CBOR::from(0u64)),
        ("vc-result", &result, CBOR::from(0u64)),
        ("signed-bootstrap", &bootstrap, CBOR::from("v")),
    ] {
        write(
            "negative",
            &format!("{name}-version"),
            replace(bytes, key.clone(), Some((key, CBOR::from(2u64)))),
        );
        write(
            "negative",
            &format!("{name}-unknown"),
            replace(
                bytes,
                CBOR::from("absent"),
                Some((CBOR::from("unknown"), CBOR::from(false))),
            ),
        );
    }
    for key in [1u64, 2, 3] {
        write(
            "negative",
            &format!("vc-presentation-missing-{key}"),
            replace(&member, CBOR::from(key), None),
        );
    }
    let empty = CBOR::from(ByteString::from(Vec::<u8>::new()));
    for key in [2u64, 3] {
        write(
            "negative",
            &format!("vc-presentation-count-{key}"),
            replace(
                &member,
                CBOR::from(key),
                Some((CBOR::from(key), CBOR::from(vec![empty.clone(); 33]))),
            ),
        );
    }
    write(
        "negative",
        "vc-presentation-entry-size",
        replace(
            &member,
            1u64.into(),
            Some((1u64.into(), ByteString::from(vec![0u8; 65537]).into())),
        ),
    );
    write(
        "negative",
        "vc-presentation-array-for-bytes",
        replace(
            &member,
            1u64.into(),
            Some((1u64.into(), CBOR::from(vec![CBOR::from(1u64)]))),
        ),
    );
    let mut legacy = Map::new();
    legacy.insert(0u64, ByteString::from(w.member.encode().unwrap()));
    legacy.insert(1u64, Vec::<CBOR>::new());
    legacy.insert(2u64, false);
    write(
        "negative",
        "vc-presentation-legacy-rac",
        CBOR::from(legacy).to_cbor_data(),
    );
    for key in [1u64, 2] {
        write(
            "negative",
            &format!("vc-result-missing-{key}"),
            replace(&result, key.into(), None),
        );
    }
    write(
        "negative",
        "vc-result-empty-text",
        replace(&result, 2u64.into(), Some((2u64.into(), CBOR::from("")))),
    );
    write(
        "negative",
        "vc-result-large-text",
        replace(
            &result,
            2u64.into(),
            Some((2u64.into(), CBOR::from("x".repeat(513)))),
        ),
    );
    write(
        "negative",
        "vc-result-error-bool",
        replace(&result, 2u64.into(), Some((2u64.into(), CBOR::from(true)))),
    );
    write(
        "negative",
        "vc-result-nonbool-accepted",
        replace(&result, 1u64.into(), Some((1u64.into(), CBOR::from(1u64)))),
    );
    write(
        "negative",
        "signed-bootstrap-missing-groups",
        replace(&bootstrap, "federation_groups".into(), None),
    );
    for (key, n) in [("chain", 9), ("federation_groups", 33)] {
        write(
            "negative",
            &format!("signed-bootstrap-count-{key}"),
            replace(
                &bootstrap,
                key.into(),
                Some((key.into(), CBOR::from(vec![empty.clone(); n]))),
            ),
        );
    }
    write(
        "negative",
        "signed-bootstrap-entry-size",
        replace(
            &bootstrap,
            "signer_credential".into(),
            Some((
                "signer_credential".into(),
                ByteString::from(vec![0u8; 65537]).into(),
            )),
        ),
    );
    let mut old_result = Map::new();
    old_result.insert(0u64, true);
    old_result.insert(1u64, false);
    write(
        "negative",
        "vc-result-legacy",
        CBOR::from(old_result).to_cbor_data(),
    );
    write(
        "negative",
        "signed-bootstrap-array-for-bytes",
        replace(
            &bootstrap,
            "envelope".into(),
            Some(("envelope".into(), CBOR::from(vec![CBOR::from(1u64)]))),
        ),
    );
}

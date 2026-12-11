//! Actual signed ADR-0108 artifacts through the bounded production API.
use prudent_core::{
    address::NetworkGid,
    cert::{TlsKeyDelegation, MAX_TLS_UNIX_SECONDS},
    codec::{cose::HybridEnvelope44, CosePurpose},
    identity::KeySetBytes,
};
use std::{collections::HashMap, fs};

fn hex(value: &str) -> Vec<u8> {
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap())
        .collect()
}
#[test]
fn independent_tls_delegation_corpus_checks_shape_signatures_and_expected_bindings() {
    use ml_dsa::Keypair as _;
    let root = prudent_conformance::vector_root().join("tls-delegation");
    let text = fs::read_to_string(root.join("synthetic-public-keys.tsv")).unwrap();
    let metadata: HashMap<_, _> = text
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| {
            let (key, value) = line.split_once('\t').unwrap();
            (key, hex(value))
        })
        .collect();
    let identity = KeySetBytes {
        ed25519: metadata["ed25519"].as_slice().try_into().unwrap(),
        mldsa: metadata["mldsa"].clone(),
        x25519: metadata["x25519"].as_slice().try_into().unwrap(),
        mlkem: metadata["mlkem"].clone(),
    };
    let gid = NetworkGid(metadata["network_gid"].as_slice().try_into().unwrap());
    let key = metadata["tls_mldsa"].as_slice().try_into().unwrap();
    let start = 1_700_000_000;
    let end = start + 86_400;
    let expected = TlsKeyDelegation::for_identity(&identity, gid, key, start, end).unwrap();
    assert_eq!(
        identity.thumbprint().unwrap().as_bytes().as_slice(),
        metadata["subject"]
    );
    assert_eq!(expected.address().0.as_slice(), metadata["address"]);
    let rotated = ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(&[0x56; 32].into());
    let rotated_key = rotated
        .verifying_key()
        .encode()
        .as_slice()
        .try_into()
        .unwrap();
    for (name, key, before, after) in [
        ("current", key, start, end),
        ("rotated", rotated_key, start + 10, end + 10),
        (
            "calendar-end",
            key,
            MAX_TLS_UNIX_SECONDS - 1,
            MAX_TLS_UNIX_SECONDS,
        ),
        ("unix-start", key, 0, 1),
    ] {
        let bytes = fs::read(root.join(format!("positive/{name}.cbor"))).unwrap();
        let env = TlsKeyDelegation::decode_envelope(&bytes).unwrap();
        assert_eq!(env.encode().unwrap(), bytes);
        let bound = TlsKeyDelegation::for_identity(&identity, gid, key, before, after).unwrap();
        assert_eq!(bound.verify_bound(&env, &identity, before).unwrap(), bound);
        assert!(bound.verify_bound(&env, &identity, after).is_err());
    }
    let mut cases: Vec<_> = fs::read_dir(root.join("negative"))
        .unwrap()
        .map(|file| file.unwrap().path())
        .collect();
    cases.sort();
    assert_eq!(cases.len(), 28);
    for path in cases {
        let name = path.file_stem().unwrap().to_str().unwrap();
        let bytes = fs::read(&path).unwrap();
        let result = TlsKeyDelegation::decode_envelope(&bytes)
            .and_then(|env| expected.verify_bound(&env, &identity, start));
        assert!(result.is_err(), "negative accepted: {name}");
        // All other negatives are genuinely signed claim/expectation failures,
        // not damaged signatures that would mask a missing semantic check.
        if !["ed-corrupt", "ml-corrupt", "single-signature", "raw-legacy"].contains(&name) {
            let env = HybridEnvelope44::decode(&bytes).unwrap();
            env.verify_bytes(
                if name == "wrong-purpose" {
                    CosePurpose::MemberVc
                } else {
                    CosePurpose::TlsKeyDelegation
                },
                &identity.ed25519,
                &identity.mldsa,
            )
            .unwrap();
        }
        if name.starts_with("other-") {
            let env = TlsKeyDelegation::decode_envelope(&bytes)
                .expect("binding negatives remain shape-valid");
            env.verify_bytes(
                CosePurpose::TlsKeyDelegation,
                &identity.ed25519,
                &identity.mldsa,
            )
            .unwrap();
        }
    }
}

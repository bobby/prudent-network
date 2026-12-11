//! ADR-0108 synthetic, publicly reproducible delegation keys. Never deploy.
use dcbor::{ByteString, CBORCase, Map, CBOR};
use prudent_core::{
    address::NetworkGid,
    cert::{TlsKeyDelegation, MAX_TLS_UNIX_SECONDS},
    codec::{cose::HybridEnvelope44, cose_sign1::Ed25519Envelope, CosePurpose},
    identity::{derive_keyset_from_seed, KeySetBytes},
};
use std::{fs, path::Path};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn changed(payload: &[u8], omit: Option<u64>, changes: &[(u64, CBOR)]) -> Vec<u8> {
    let value = CBOR::try_from_data(payload).unwrap();
    let CBORCase::Map(map) = value.as_case() else {
        unreachable!()
    };
    let mut out = Map::new();
    for (key, value) in map.iter() {
        if omit.is_some_and(|omit| *key == CBOR::from(omit)) {
            continue;
        }
        out.insert(key.clone(), value.clone());
    }
    for (key, value) in changes {
        out.insert(*key, value.clone());
    }
    CBOR::from(out).to_cbor_data()
}
fn main() {
    use ml_dsa::Keypair as _;
    let root = Path::new("spec/vectors/tls-delegation");
    for dir in ["positive", "negative"] {
        fs::create_dir_all(root.join(dir)).unwrap();
    }
    let (_, mut secret) = derive_keyset_from_seed([0xD8; 32]);
    secret.ed25519 = ed25519_dalek::SigningKey::from_bytes(&[0x61; 32]);
    secret.mldsa = ml_dsa::SigningKey::from_seed(&[0x62; 32].into());
    let identity = KeySetBytes::from(&secret.public_keys());
    let tls_key = ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(&[0x55; 32].into());
    let tls_public: [u8; 1312] = tls_key
        .verifying_key()
        .encode()
        .as_slice()
        .try_into()
        .unwrap();
    let rotated = ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(&[0x56; 32].into());
    let rotated_public: [u8; 1312] = rotated
        .verifying_key()
        .encode()
        .as_slice()
        .try_into()
        .unwrap();
    let gid = NetworkGid([0xA1, 2, 3, 4, 5]);
    let start: u64 = 1_700_000_000;
    let end = start + 86_400;
    let expected = TlsKeyDelegation::for_identity(&identity, gid, tls_public, start, end).unwrap();
    let sign = |payload, purpose| {
        HybridEnvelope44::sign(payload, purpose, &secret.ed25519, &secret.mldsa).unwrap()
    };
    for (name, key, before, after) in [
        ("current", tls_public, start, end),
        ("rotated", rotated_public, start + 10, end + 10),
        (
            "calendar-end",
            tls_public,
            MAX_TLS_UNIX_SECONDS - 1,
            MAX_TLS_UNIX_SECONDS,
        ),
        ("unix-start", tls_public, 0, 1),
    ] {
        let claim = TlsKeyDelegation::for_identity(&identity, gid, key, before, after).unwrap();
        fs::write(
            root.join(format!("positive/{name}.cbor")),
            sign(claim.encode_payload(), CosePurpose::TlsKeyDelegation)
                .encode()
                .unwrap(),
        )
        .unwrap();
    }
    let payload = expected.encode_payload();
    let variants: Vec<(&str, Vec<u8>)> = vec![
        ("missing-key", changed(&payload, Some(3), &[])),
        (
            "unknown-field",
            changed(&payload, None, &[(9, true.into())]),
        ),
        (
            "wrong-version",
            changed(&payload, None, &[(0, 2u64.into())]),
        ),
        (
            "wrong-type",
            changed(&payload, None, &[(1, "other".into())]),
        ),
        (
            "classical-scheme",
            changed(&payload, None, &[(2, 0x0807u64.into())]),
        ),
        (
            "short-tls-key",
            changed(
                &payload,
                None,
                &[(3, ByteString::from(tls_public[..1311].to_vec()).into())],
            ),
        ),
        (
            "short-subject",
            changed(&payload, None, &[(4, ByteString::from(vec![0; 31]).into())]),
        ),
        (
            "long-gid",
            changed(&payload, None, &[(5, ByteString::from(vec![0; 6]).into())]),
        ),
        (
            "short-address",
            changed(&payload, None, &[(6, ByteString::from(vec![0; 15]).into())]),
        ),
        (
            "empty-interval",
            changed(&payload, None, &[(8, start.into())]),
        ),
        (
            "reversed-interval",
            changed(&payload, None, &[(8, (start - 1).into())]),
        ),
        (
            "beyond-calendar",
            changed(&payload, None, &[(8, (MAX_TLS_UNIX_SECONDS + 1).into())]),
        ),
        (
            "key-as-array",
            changed(
                &payload,
                None,
                &[(3, CBOR::from(vec![CBOR::from(0u64); 1312]))],
            ),
        ),
        (
            "timestamp-as-bytes",
            changed(&payload, None, &[(7, ByteString::from(vec![0; 8]).into())]),
        ),
        // Correctly signed and shaped, but not the receiver's expected binding.
        (
            "other-tls-key",
            changed(
                &payload,
                None,
                &[(3, ByteString::from(rotated_public.as_slice()).into())],
            ),
        ),
        (
            "other-subject",
            changed(
                &payload,
                None,
                &[(4, ByteString::from(vec![0xAA; 32]).into())],
            ),
        ),
        (
            "other-network",
            changed(
                &payload,
                None,
                &[(5, ByteString::from(vec![0xAA; 5]).into())],
            ),
        ),
        (
            "other-address",
            changed(
                &payload,
                None,
                &[(6, ByteString::from(vec![0xAA; 16]).into())],
            ),
        ),
        (
            "other-start",
            changed(&payload, None, &[(7, (start - 1).into())]),
        ),
        (
            "other-end",
            changed(&payload, None, &[(8, (end + 1).into())]),
        ),
    ];
    for (name, bytes) in variants {
        fs::write(
            root.join(format!("negative/{name}.cbor")),
            sign(bytes, CosePurpose::TlsKeyDelegation).encode().unwrap(),
        )
        .unwrap();
    }
    for name in [
        "noncanonical-uint",
        "duplicate-key",
        "payload-budget",
        "wrong-purpose",
        "ed-corrupt",
        "ml-corrupt",
        "single-signature",
        "raw-legacy",
    ] {
        let mut env = sign(
            payload.clone(),
            if name == "wrong-purpose" {
                CosePurpose::MemberVc
            } else {
                CosePurpose::TlsKeyDelegation
            },
        );
        match name {
            "noncanonical-uint" => {
                let mut bytes = vec![0xA9, 0, 0x18, 1];
                bytes.extend_from_slice(&payload[3..]);
                env = sign(bytes, CosePurpose::TlsKeyDelegation);
            }
            "duplicate-key" => {
                let mut bytes = vec![0xAA];
                bytes.extend_from_slice(&payload[1..]);
                bytes.extend_from_slice(&[0, 1]);
                env = sign(bytes, CosePurpose::TlsKeyDelegation);
            }
            "payload-budget" => {
                env = sign(
                    changed(
                        &payload,
                        None,
                        &[(3, ByteString::from(vec![0; 2048]).into())],
                    ),
                    CosePurpose::TlsKeyDelegation,
                );
            }
            "ed-corrupt" => env.signature.ed25519[0] ^= 1,
            "ml-corrupt" => env.signature.mldsa[0] ^= 1,
            "single-signature" => {
                let single = Ed25519Envelope::sign(
                    payload.clone(),
                    CosePurpose::TlsKeyDelegation,
                    &secret.ed25519,
                )
                .unwrap();
                fs::write(
                    root.join(format!("negative/{name}.cbor")),
                    single.encode().unwrap(),
                )
                .unwrap();
                continue;
            }
            "raw-legacy" => {
                // Legacy-shaped raw bytes, not a new untagged signing flow.
                fs::write(
                    root.join(format!("negative/{name}.cbor")),
                    vec![0; 64 + 2420],
                )
                .unwrap();
                continue;
            }
            _ => {}
        }
        fs::write(
            root.join(format!("negative/{name}.cbor")),
            env.encode().unwrap(),
        )
        .unwrap();
    }
    let mut metadata = String::from("# Public synthetic keys; signing seeds are 0x61/0x62 repeated, TLS seed 0x55. Never deploy.\n");
    for (label, bytes) in [
        ("ed25519", identity.ed25519.as_slice()),
        ("mldsa", identity.mldsa.as_slice()),
        ("x25519", identity.x25519.as_slice()),
        ("mlkem", identity.mlkem.as_slice()),
        ("tls_mldsa", tls_public.as_slice()),
        ("network_gid", gid.0.as_slice()),
        ("subject", expected.subject().as_bytes().as_slice()),
        ("address", expected.address().0.as_slice()),
    ] {
        metadata.push_str(&format!("{label}\t{}\n", hex(bytes)));
    }
    fs::write(root.join("synthetic-public-keys.tsv"), metadata).unwrap();
}

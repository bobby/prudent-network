//! Deterministic strict RFC 9052 profile vectors (ADR-0090).
//! Run from the repository root: cargo run -p prudent-core --example gen-cose-vectors
//! All keys and payloads are synthetic, public conformance fixtures.
use coset::{CborSerializable, CoseSign};
use prudent_core::codec::{
    cose::{HybridEnvelope44, HybridEnvelope65},
    CosePurpose,
};
use prudent_core::identity::derive_keyset_from_seed;
use std::{fs, path::Path};

fn main() {
    let positive = Path::new("spec/vectors/cose/positive");
    let negative = Path::new("spec/vectors/cose/negative");
    fs::create_dir_all(positive).expect("mkdir");
    fs::create_dir_all(negative).expect("mkdir");
    for (name, seed, payload) in [
        ("hybrid44-empty-payload.cbor", 0x10, vec![]),
        ("hybrid44-32byte-payload.cbor", 0x11, vec![0xaa; 32]),
        ("hybrid44-1kb-payload.cbor", 0x12, vec![0x5a; 1024]),
    ] {
        let (_, sk) = derive_keyset_from_seed([seed; 32]);
        let env = HybridEnvelope44::sign(payload, CosePurpose::MemberVc, &sk.ed25519, &sk.mldsa)
            .expect("sign");
        write(positive, name, &env.encode().expect("encode"));
    }
    for (name, seed, payload) in [
        ("hybrid65-empty-payload.cbor", 0x20, vec![]),
        ("hybrid65-32byte-payload.cbor", 0x21, vec![0xbb; 32]),
    ] {
        let (_, sk) = derive_keyset_from_seed([seed; 32]);
        let ml = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&[seed; 32].into());
        let env =
            HybridEnvelope65::sign(payload, CosePurpose::MemberVc, &sk.ed25519, &ml).expect("sign");
        write(positive, name, &env.encode().expect("encode"));
    }
    let (_, sk) = derive_keyset_from_seed([0x30; 32]);
    let env = HybridEnvelope44::sign(
        b"prudent codec::cose negative-vector payload".to_vec(),
        CosePurpose::MemberVc,
        &sk.ed25519,
        &sk.mldsa,
    )
    .expect("sign");
    let baseline = env.encode().expect("encode");
    for (name, mutation) in [
        ("stripping-mldsa-removed.cbor", 0),
        ("stripping-ed25519-removed.cbor", 1),
        ("wrong-outer-alg.cbor", 2),
        ("inner-alg-mismatch.cbor", 3),
        ("wrong-inner-sig-length.cbor", 4),
        ("detached-payload.cbor", 5),
    ] {
        let mut cose = CoseSign::from_slice(&baseline).expect("parse mutation baseline");
        match mutation {
            0 => {
                cose.signatures.pop();
            }
            1 => {
                cose.signatures.remove(0);
            }
            // The current profile forbids body-level alg, including a legacy hybrid marker.
            2 => {
                cose.protected.original_data = None;
                cose.protected.header.alg =
                    Some(coset::RegisteredLabelWithPrivate::PrivateUse(-65538));
            }
            3 => {
                cose.signatures[1].protected.original_data = None;
                cose.signatures[1].protected.header.alg =
                    Some(coset::iana::Algorithm::ML_DSA_65.into());
            }
            4 => {
                cose.signatures[1].signature.pop();
            }
            5 => {
                cose.payload = None;
            }
            _ => unreachable!(),
        }
        write(negative, name, &cose.to_vec().expect("encode mutation"));
    }
}
fn write(dir: &Path, name: &str, bytes: &[u8]) {
    fs::write(dir.join(name), bytes).expect("write vector");
}

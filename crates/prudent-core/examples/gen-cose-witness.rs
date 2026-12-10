//! Public synthetic cross-implementation fixtures for ADR-0090.
use ml_dsa::Keypair as _;
use prudent_core::{
    codec::{
        cose::{HybridEnvelope44, HybridEnvelope65},
        cose_sign1::Ed25519Envelope,
        CoseContext, CosePurpose,
    },
    identity::derive_keyset_from_seed,
};
use std::{fs, path::Path};
fn hex(b: &[u8]) -> String {
    b.iter().map(|v| format!("{v:02x}")).collect()
}
fn main() {
    let dir = Path::new("spec/vectors/cose/interop");
    fs::create_dir_all(dir).expect("mkdir");
    let (pk, sk) = derive_keyset_from_seed([0x69; 32]);
    let ml65 = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&[0x65; 32].into());
    let mut manifest =
        String::from("# file\tscheme\tpurpose\tbinding_hex\ted_public_hex\tml_public_hex\n");
    for bound in [false, true] {
        let binding: &[u8] = if bound {
            b"expected community/network context"
        } else {
            b""
        };
        let suffix = if bound { "bound" } else { "empty" };
        for scheme in ["hybrid44", "hybrid65", "sign1"] {
            let purpose = if scheme == "sign1" {
                CosePurpose::DidDocument
            } else {
                CosePurpose::MemberVc
            };
            let ctx = CoseContext::with_binding(purpose, binding).expect("context");
            let payload = b"public independent COSE witness\0\xff".to_vec();
            let (wire, mlpk) = match scheme {
                "hybrid44" => (
                    HybridEnvelope44::sign(payload, ctx, &sk.ed25519, &sk.mldsa)
                        .expect("sign")
                        .encode()
                        .expect("encode"),
                    pk.mldsa.encode().to_vec(),
                ),
                "hybrid65" => (
                    HybridEnvelope65::sign(payload, ctx, &sk.ed25519, &ml65)
                        .expect("sign")
                        .encode()
                        .expect("encode"),
                    ml65.verifying_key().encode().to_vec(),
                ),
                _ => (
                    Ed25519Envelope::sign(payload, ctx, &sk.ed25519)
                        .expect("sign")
                        .encode()
                        .expect("encode"),
                    Vec::new(),
                ),
            };
            let name = format!("rust-{scheme}-{suffix}.cbor");
            fs::write(dir.join(&name), wire).expect("write");
            manifest += &format!(
                "{name}\t{scheme}\t{}\t{}\t{}\t{}\n",
                std::str::from_utf8(purpose.label()).expect("label"),
                hex(binding),
                hex(&pk.ed25519.to_bytes()),
                if mlpk.is_empty() {
                    "-".to_string()
                } else {
                    hex(&mlpk)
                }
            );
        }
    }
    fs::write(dir.join("rust-public-keys.tsv"), manifest).expect("manifest");
}

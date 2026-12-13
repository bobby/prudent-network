//! Reciprocal ADR-0159 witnesses for the production host-key verifier.
#![cfg(feature = "crypto")]

use std::{fs, path::Path};

use prudent_core::{
    codec::{cose::HybridEnvelope44, CoseContext, CosePurpose},
    identity::{derive_keyset_from_seed, KeySetBytes},
    nebula_host_key,
};

#[test]
fn rust_rejects_the_independently_signed_nebula_host_key_negatives() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/nebula-host-key");
    let (keys, _) = derive_keyset_from_seed([0x30; 32]);
    let member = KeySetBytes::from(&keys);
    let deployment = [0x31; 32];

    let good = fs::read(fixtures.join("authorization.cbor")).expect("positive fixture");
    assert_eq!(
        nebula_host_key::verify(&good, &deployment, &member).expect("valid host-key authorization"),
        [0x32; 32],
    );

    let binding = |deployment: [u8; 32], member: &KeySetBytes| {
        let mut bytes = [0; 64];
        bytes[..32].copy_from_slice(&deployment);
        bytes[32..].copy_from_slice(member.thumbprint().expect("fixture thumbprint").as_bytes());
        bytes
    };
    let expected = binding(deployment, &member);
    let mut foreign_member = member.clone();
    foreign_member.x25519 = [0x34; 32];

    use CosePurpose::{MemberVc, NebulaHostKey};
    for (name, purpose, signed_binding) in [
        (
            "foreign-deployment",
            NebulaHostKey,
            binding([0x33; 32], &member),
        ),
        (
            "foreign-member",
            NebulaHostKey,
            binding(deployment, &foreign_member),
        ),
        ("foreign-purpose", MemberVc, expected),
        ("membership-key", NebulaHostKey, expected),
        ("short-key", NebulaHostKey, expected),
        ("zero-key", NebulaHostKey, expected),
    ] {
        let fixture = fixtures.join("negative").join(format!("{name}.cbor"));
        let wire =
            fs::read(&fixture).unwrap_or_else(|error| panic!("{}: {error}", fixture.display()));
        let envelope = HybridEnvelope44::decode(&wire).expect("valid hybrid COSE frame");
        let signed_context =
            CoseContext::with_binding(purpose, &signed_binding).expect("fixture context");
        envelope
            .verify_bytes(signed_context, &member.ed25519, &member.mldsa)
            .unwrap_or_else(|error| panic!("invalid signatures in {name}: {error}"));
        assert!(
            nebula_host_key::verify(&wire, &deployment, &member).is_err(),
            "accepted {name}",
        );
    }
}

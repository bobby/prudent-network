use prudent_core::{
    credentials::DidUri,
    identity::{derive_keyset_from_seed, KeySetBytes},
};
use prudent_mesh::trust::SiteRootPubkey;

const POSITIVE: &[u8] = include_bytes!("../../../spec/vectors/site-root-pin/site-a.cbor");

#[test]
fn rust_reproduces_and_loads_the_independently_encoded_site_root_pin() {
    let (keys, _) = derive_keyset_from_seed([0xA7; 32]);
    let expected = SiteRootPubkey::new(
        DidUri::new("did:web:site-a.example.com").unwrap(),
        KeySetBytes::from(&keys),
    );

    assert_eq!(expected.encode(), POSITIVE);
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../spec/vectors/site-root-pin/site-a.cbor"
    );
    assert_eq!(SiteRootPubkey::load_from_file(path).unwrap(), expected);
}

#[test]
fn rust_rejects_shared_negative_site_root_pins() {
    macro_rules! negative {
        ($name:literal) => {
            (
                $name,
                include_bytes!(concat!(
                    "../../../spec/vectors/site-root-pin/negative/",
                    $name,
                    ".cbor"
                ))
                .as_slice(),
            )
        };
    }

    for (name, wire) in [
        negative!("unsupported-version"),
        negative!("noncanonical-version"),
        negative!("extra-field"),
        negative!("invalid-did"),
        negative!("short-ed25519"),
        negative!("truncated"),
    ] {
        assert!(SiteRootPubkey::decode(wire).is_err(), "accepted {name}");
    }
}

#![cfg(feature = "crypto")]

use prudent_core::credentials::XSiteTrustBundle;

const EMPTY: &[u8] = include_bytes!("../../../spec/vectors/x-site-trust-bundle/empty.cbor");
const ISSUED: &[u8] = include_bytes!("../../../spec/vectors/x-site-trust-bundle/issued-link.cbor");
const TC: &[u8] = include_bytes!("../../../spec/vectors/credentials/positive/x-site-tc-001.cbor");

#[test]
fn reconstructs_the_independent_bundle_bytes() {
    for (wire, expected_links) in [(EMPTY, &[][..]), (ISSUED, &[TC][..])] {
        let bundle = XSiteTrustBundle::decode_payload(wire).expect("canonical discovery bundle");
        assert_eq!(bundle.published_at, 1_700_000_000_000);
        assert_eq!(
            bundle.tcs.iter().map(Vec::as_slice).collect::<Vec<_>>(),
            expected_links
        );
        assert_eq!(bundle.encode_payload(), wire);
    }
}

#[test]
fn rejects_closed_schema_and_encoding_violations() {
    for wire in [
        include_bytes!("../../../spec/vectors/x-site-trust-bundle/negative/extra-field.cbor")
            .as_slice(),
        include_bytes!(
            "../../../spec/vectors/x-site-trust-bundle/negative/noncanonical-version.cbor"
        )
        .as_slice(),
        include_bytes!("../../../spec/vectors/x-site-trust-bundle/negative/truncated.cbor")
            .as_slice(),
    ] {
        assert!(XSiteTrustBundle::decode_payload(wire).is_err());
    }
}

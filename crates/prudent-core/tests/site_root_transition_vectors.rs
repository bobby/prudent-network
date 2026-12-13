#![cfg(feature = "crypto")]

use dcbor::{ByteString, CBORCase, CBOR};
use prudent_core::credentials::{SiteRootTransition, SiteRootTransitionKind};

const SCHEDULED: &[u8] =
    include_bytes!("../../../spec/vectors/site-root-transition/scheduled.cbor");
const RECOVERY: &[u8] = include_bytes!("../../../spec/vectors/site-root-transition/recovery.cbor");

#[test]
fn locked_claims_preserve_bytes_and_event_ids() {
    let cases = [
        (
            SCHEDULED,
            SiteRootTransitionKind::Scheduled,
            include_str!("../../../spec/vectors/site-root-transition/scheduled.sha256"),
        ),
        (
            RECOVERY,
            SiteRootTransitionKind::Recovery,
            include_str!("../../../spec/vectors/site-root-transition/recovery.sha256"),
        ),
    ];
    for (wire, kind, expected_id) in cases {
        let claim = SiteRootTransition::decode_payload(wire).unwrap();
        assert_eq!(claim.kind, kind);
        assert_eq!(claim.issuer.as_str(), "did:web:site-a.example");
        assert_eq!(claim.scope, [0x21; 32]);
        assert_eq!(claim.prior_epoch, 4);
        assert_eq!(claim.prior_event, [0x22; 32]);
        assert_eq!(claim.successor_epoch, 5);
        assert_eq!(claim.successor_keys.ed25519, [0x31; 32]);
        assert_eq!(claim.successor_keys.mldsa, [0x32; 1312]);
        assert_eq!(claim.successor_keys.x25519, [0x33; 32]);
        assert_eq!(claim.successor_keys.mlkem, [0x34; 1184]);
        assert_eq!(claim.recovery_policy, [0x23; 32]);
        assert_eq!(claim.cutover_ms, 1_700_000_000_000);
        assert_eq!(claim.valid_until_ms, 1_700_000_060_000);
        assert_eq!(claim.encode_payload().unwrap(), wire);
        assert_eq!(hex::encode(claim.event_id().unwrap()), expected_id.trim());
    }
}

#[test]
fn invalid_shapes_and_lifecycle_values_are_rejected_at_decode() {
    let CBORCase::Map(original) = CBOR::try_from_data(SCHEDULED).unwrap().into_case() else {
        panic!("fixture must be a map");
    };
    let invalid_fields = [
        (0, CBOR::from(2u64)),
        (1, CBOR::from("x".repeat(257))),
        (2, CBOR::from(ByteString::from([1u8; 31].as_slice()))),
        (3, CBOR::from(0u64)),
        (3, CBOR::from(u64::MAX)),
        (5, CBOR::from(4u64)),
        (5, CBOR::from(6u64)),
        (6, CBOR::from(ByteString::from([0u8; 2559].as_slice()))),
        (7, CBOR::from(ByteString::from([0u8; 31].as_slice()))),
        (8, CBOR::from(3u64)),
        (10, CBOR::from(1_700_000_000_000u64)),
        (11, CBOR::from(1u64)),
    ];
    for (field, value) in invalid_fields {
        let mut map = original.clone();
        map.insert(field as u64, value);
        assert!(
            SiteRootTransition::decode_payload(&CBOR::from(map).to_cbor_data()).is_err(),
            "field {field} unexpectedly accepted"
        );
    }
    assert!(SiteRootTransition::decode_payload(&vec![0; 4097]).is_err());
    assert!(SiteRootTransition::decode_payload(&SCHEDULED[..SCHEDULED.len() - 1]).is_err());
}

//! Phase 2B.0 routing wire-type conformance vectors (per ADR-0041).
//!
//! Three test surfaces:
//!
//! 1. **Positive round-trip** for each wire type. Decode through the
//!    production API; re-encode; assert byte-equality with the locked
//!    fixture (L5).
//! 2. **Hybrid signature verification** for `RootAnnouncement` +
//!    `PeerAdvertisement` envelopes — recompute the signing input via
//!    the L25 `*_signing_input` helpers and assert
//!    `verify_hybrid_44` accepts. Pins the day-one L25 discipline
//!    (ADR-0041 → ADR-0040 → ADR-0033).
//! 3. **Negative variants** asserting the discriminated `RoutingWireError`
//!    variants — wrong type discriminator, depth cap exceeded, port
//!    number above u16.

use prudent_conformance::{harness::assert_bytes_eq, load_vector};
use prudent_core::codec::cose::HybridEnvelope44;
use prudent_core::crypto::hybrid::verify_hybrid_44;
use prudent_core::identity::derive_keyset_from_seed;
use prudent_core::routing::group::GroupFrame;
use prudent_core::routing::{
    peer_advertisement_signing_input, root_announcement_signing_input, PeerAdvertisement,
    RootAnnouncement, RoutingWireError, TreeCoordinate,
};

const TREE_COORD_VECTORS: &[(&str, [u8; 32])] = &[
    ("routing/positive/tree-coordinate-001.cbor", [0xA0; 32]),
    ("routing/positive/tree-coordinate-002.cbor", [0xA1; 32]),
    ("routing/positive/tree-coordinate-003.cbor", [0xA2; 32]),
    ("routing/positive/tree-coordinate-004.cbor", [0xA3; 32]),
    ("routing/positive/tree-coordinate-005.cbor", [0xA4; 32]),
];

const ROOT_ANNOUNCEMENT_VECTORS: &[(&str, [u8; 32])] = &[
    ("routing/positive/root-announcement-001.cbor", [0xB0; 32]),
    ("routing/positive/root-announcement-002.cbor", [0xB1; 32]),
    ("routing/positive/root-announcement-003.cbor", [0xB2; 32]),
    ("routing/positive/root-announcement-004.cbor", [0xB3; 32]),
    ("routing/positive/root-announcement-005.cbor", [0xB4; 32]),
];

const PEER_ADVERTISEMENT_VECTORS: &[(&str, [u8; 32])] = &[
    ("routing/positive/peer-advertisement-001.cbor", [0xC0; 32]),
    ("routing/positive/peer-advertisement-002.cbor", [0xC1; 32]),
    ("routing/positive/peer-advertisement-003.cbor", [0xC2; 32]),
    ("routing/positive/peer-advertisement-004.cbor", [0xC3; 32]),
    ("routing/positive/peer-advertisement-005.cbor", [0xC4; 32]),
    // ADR-0077: positive gateway advert (is_gateway = true), reuses
    // the seed-0xC0 keyset.
    (
        "routing/positive/peer-advertisement-gateway-001.cbor",
        [0xC0; 32],
    ),
    // M5: positive federation advert (scoped federated_prefixes, is_gateway =
    // false), reuses the seed-0xC1 keyset.
    (
        "routing/positive/peer-advertisement-federated-001.cbor",
        [0xC1; 32],
    ),
];

const GROUP_FRAME_VECTORS: &[&str] = &[
    "routing/positive/group-frame-001.cbor",
    "routing/positive/group-frame-002.cbor",
    "routing/positive/group-frame-003.cbor",
];

/// ADR-0078 — each frozen `GroupFrame` fixture decodes through the production
/// API and re-encodes byte-for-byte (L5). These are the Rust side of the
/// two-implementation byte-equality gate for the group-channel envelope (the
/// Go side is inherited debt until `reference-impl-go` exists).
#[test]
fn positive_group_frame_round_trips() {
    for vector in GROUP_FRAME_VECTORS {
        let bytes = load_vector(vector).expect("vector load");
        let gf = GroupFrame::decode(&bytes).expect("decode GroupFrame");
        let re = gf.encode();
        assert_bytes_eq(&re, &bytes, vector);
    }
}

/// ADR-0078 — a mislabelled `type` discriminator is rejected with the
/// discriminated `WrongTypeDiscriminator` (the canonical-CBOR type field is
/// defense-in-depth, never silently coerced).
#[test]
fn negative_group_frame_wrong_type_rejects() {
    let bytes =
        load_vector("routing/negative/group-frame-wrong-type-001.cbor").expect("vector load");
    let err = GroupFrame::decode(&bytes).expect_err("must reject");
    assert!(
        matches!(
            err,
            RoutingWireError::WrongTypeDiscriminator {
                expected: "group_frame",
                ..
            }
        ),
        "wrong discriminator: {err:?}",
    );
}

#[test]
fn positive_tree_coordinate_round_trips() {
    for (vector, _) in TREE_COORD_VECTORS {
        let bytes = load_vector(vector).expect("vector load");
        let tc = TreeCoordinate::decode_payload(&bytes).expect("decode");
        let re = tc.encode_payload();
        assert_bytes_eq(&re, &bytes, vector);
    }
}

#[test]
fn positive_root_announcement_round_trips_and_verifies() {
    for (vector, seed) in ROOT_ANNOUNCEMENT_VECTORS {
        let bytes = load_vector(vector).expect("vector load");
        let env = HybridEnvelope44::decode(&bytes).expect("decode envelope");
        let re = env.encode().expect("re-encode envelope");
        assert_bytes_eq(&re, &bytes, vector);
        let ra = RootAnnouncement::decode_from_envelope(&env).expect("decode RA");
        let re_payload = ra.encode_payload();
        assert_bytes_eq(&re_payload, &env.payload, vector);
        // L25 signature verify.
        let (root_ks, _) = derive_keyset_from_seed(*seed);
        let signing_input = root_announcement_signing_input(&env.payload);
        verify_hybrid_44(
            &root_ks.ed25519,
            &root_ks.mldsa,
            &signing_input,
            &env.signature,
        )
        .unwrap_or_else(|e| panic!("hybrid verify failed [{vector}]: {e:?}"));
    }
}

#[test]
fn positive_peer_advertisement_round_trips_and_verifies() {
    for (vector, seed) in PEER_ADVERTISEMENT_VECTORS {
        let bytes = load_vector(vector).expect("vector load");
        let env = HybridEnvelope44::decode(&bytes).expect("decode envelope");
        let re = env.encode().expect("re-encode envelope");
        assert_bytes_eq(&re, &bytes, vector);
        let pa = PeerAdvertisement::decode_from_envelope(&env).expect("decode PA");
        let re_payload = pa.encode_payload();
        assert_bytes_eq(&re_payload, &env.payload, vector);
        // L25 signature verify.
        let (node_ks, _) = derive_keyset_from_seed(*seed);
        let signing_input = peer_advertisement_signing_input(&env.payload);
        verify_hybrid_44(
            &node_ks.ed25519,
            &node_ks.mldsa,
            &signing_input,
            &env.signature,
        )
        .unwrap_or_else(|e| panic!("hybrid verify failed [{vector}]: {e:?}"));
    }
}

/// ADR-0077: the gateway positive vector decodes with `is_gateway =
/// true`, and the five baseline vectors decode as non-gateway.
#[test]
fn peer_advertisement_gateway_flag_decodes() {
    let bytes =
        load_vector("routing/positive/peer-advertisement-gateway-001.cbor").expect("vector load");
    let env = HybridEnvelope44::decode(&bytes).expect("decode envelope");
    let pa = PeerAdvertisement::decode_from_envelope(&env).expect("decode PA");
    assert!(
        pa.is_gateway,
        "gateway vector must decode is_gateway = true"
    );

    let bytes = load_vector("routing/positive/peer-advertisement-001.cbor").expect("vector load");
    let env = HybridEnvelope44::decode(&bytes).expect("decode envelope");
    let pa = PeerAdvertisement::decode_from_envelope(&env).expect("decode PA");
    assert!(
        !pa.is_gateway,
        "baseline vector must decode is_gateway = false"
    );
}

/// ADR-0077: a peer_advertisement payload missing the required
/// `is_gateway` field is rejected with the discriminated
/// `MissingField("is_gateway")` — never silently defaulted (L11).
#[test]
fn negative_peer_advertisement_missing_is_gateway_rejects() {
    use prudent_core::credentials::CredentialError;
    let bytes = load_vector("routing/negative/peer-advertisement-missing-is_gateway-001.cbor")
        .expect("vector load");
    let err = PeerAdvertisement::decode_payload(&bytes).expect_err("must reject");
    assert!(
        matches!(
            err,
            RoutingWireError::Credential(CredentialError::MissingField("is_gateway"))
        ),
        "wrong discriminator: {err:?}",
    );
}

/// M5 — a `peer_advertisement` carrying `is_gateway` but missing the required
/// `federated_prefixes` array is rejected with `MissingField("federated_prefixes")`
/// — the field is required, never defaulted to "no federation" (L11).
#[test]
fn negative_peer_advertisement_missing_federated_prefixes_rejects() {
    use prudent_core::credentials::CredentialError;
    let bytes =
        load_vector("routing/negative/peer-advertisement-missing-federated_prefixes-001.cbor")
            .expect("vector load");
    let err = PeerAdvertisement::decode_payload(&bytes).expect_err("must reject");
    assert!(
        matches!(
            err,
            RoutingWireError::Credential(CredentialError::MissingField("federated_prefixes"))
        ),
        "wrong discriminator: {err:?}",
    );
}

#[test]
fn negative_wrong_type_discriminator_rejects() {
    let bytes =
        load_vector("routing/negative/wrong-type-discriminator-001.cbor").expect("vector load");
    // The fixture is a RootAnnouncement-shaped payload labelled
    // "peer_advertisement". RootAnnouncement decoder rejects with
    // WrongTypeDiscriminator { expected: "root_announcement", .. };
    // PeerAdvertisement decoder would reject too because the rest of
    // the payload shape doesn't match its expected fields.
    let err = RootAnnouncement::decode_payload(&bytes).expect_err("RA must reject");
    assert!(matches!(
        err,
        RoutingWireError::WrongTypeDiscriminator {
            expected: "root_announcement",
            ..
        }
    ));
}

#[test]
fn negative_depth_cap_exceeded_rejects() {
    let bytes = load_vector("routing/negative/depth-cap-exceeded-001.cbor").expect("vector load");
    let err = TreeCoordinate::decode_payload(&bytes).expect_err("must reject");
    assert!(matches!(
        err,
        RoutingWireError::TreePathTooDeep {
            actual: 33,
            max: 32
        }
    ));
}

#[test]
fn negative_wrong_port_rejects() {
    let bytes = load_vector("routing/negative/wrong-port-001.cbor").expect("vector load");
    let err = TreeCoordinate::decode_payload(&bytes).expect_err("must reject");
    assert!(matches!(
        err,
        RoutingWireError::PortNumberOutOfRange {
            index: 0,
            value: 70_000
        }
    ));
}

/// Regression for commit 003b8a2 follow-up: the keyset decoder
/// surfaces wrong-length pubkey fields via the top-level
/// `RoutingWireError::KeysetFieldWrongLen` discriminator (was
/// previously buried under `RoutingWireError::Credential(...)` via
/// `WrongByteLen`). Negative vector: RootAnnouncement with
/// `root_keyset.mldsa` truncated by 1 byte.
#[test]
fn negative_keyset_mldsa_wrong_len_rejects() {
    let bytes =
        load_vector("routing/negative/keyset-mldsa-wrong-len-001.cbor").expect("vector load");
    let err = RootAnnouncement::decode_payload(&bytes).expect_err("must reject");
    assert!(
        matches!(
            err,
            RoutingWireError::KeysetFieldWrongLen {
                field: "mldsa",
                expected: 1312,
                actual: 1311
            }
        ),
        "wrong discriminator: {err:?}",
    );
}

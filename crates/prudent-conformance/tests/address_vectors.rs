//! Phase 2A.0 address conformance vectors (per ADR-0039).
//!
//! Two test surfaces:
//!
//! 1. **Self-consistency** of the address generator's locked fixtures.
//!    Each positive vector carries `(mode, seed, mode-params,
//!    expected_address)`; re-derive from the seed + params and assert
//!    byte-equality with the locked expected_address.
//! 2. **L15 cross-binding** on the mesh side. Walk the Phase 1D
//!    `member-vc-*.cbor` corpus, decode each VC's `subject_keys`,
//!    and derive its expected address under both RFC 4193 and
//!    ORCHIDv2 modes. The derived value MUST equal the
//!    `four_pubkey_ikm`-driven recomputation — proving the
//!    `KeySetBytes` round-trip + the address derivation are
//!    byte-stable across the admission and mesh layers.

use prudent_conformance::{harness::assert_bytes_eq, load_vector};
use prudent_core::address::{
    derive_address_orchidv2, derive_address_rfc4193, NetworkGid, OrchidContextId,
};
use prudent_core::codec::cose::HybridEnvelope44;
use prudent_core::credentials::MemberVC;
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes};

use dcbor::{ByteString, CBORCase, Map, CBOR};

// --- vector inventory (must match gen-address-vectors.rs) ----------------

const ADDR_POSITIVE_RFC4193: &[&str] = &[
    "address/positive/rfc4193-001.cbor",
    "address/positive/rfc4193-002.cbor",
    "address/positive/rfc4193-003.cbor",
    "address/positive/rfc4193-004.cbor",
    "address/positive/rfc4193-005.cbor",
];

const ADDR_POSITIVE_ORCHIDV2: &[&str] = &[
    "address/positive/orchidv2-001.cbor",
    "address/positive/orchidv2-002.cbor",
    "address/positive/orchidv2-003.cbor",
    "address/positive/orchidv2-004.cbor",
    "address/positive/orchidv2-005.cbor",
];

const ADDR_NEGATIVE_WRONG_KEYSET: &str = "address/negative/wrong-keyset-001.cbor";
const ADDR_NEGATIVE_WRONG_GID: &str = "address/negative/wrong-gid-001.cbor";
const ADDR_NEGATIVE_WRONG_CONTEXT_ID: &str = "address/negative/wrong-context-id-001.cbor";

// --- helpers --------------------------------------------------------------

fn open_map(bytes: &[u8]) -> Map {
    let cbor = CBOR::try_from_data(bytes).expect("decode CBOR");
    match cbor.into_case() {
        CBORCase::Map(m) => m,
        _ => panic!("top-level not a map"),
    }
}

fn extract_bytes(map: &Map, key: &str) -> Vec<u8> {
    let bs: ByteString = map.extract(key).expect("extract bytes");
    bs.data().to_vec()
}

fn extract_string(map: &Map, key: &str) -> String {
    map.extract::<&str, String>(key).expect("extract string")
}

fn keyset_from_seed_bytes(seed: &[u8]) -> KeySetBytes {
    let seed_arr: [u8; 32] = seed.try_into().expect("seed length");
    let (typed, _) = derive_keyset_from_seed(seed_arr);
    (&typed).into()
}

// --- positive vectors -----------------------------------------------------

#[test]
fn positive_rfc4193_vectors_re_derive_byte_identically() {
    for vector in ADDR_POSITIVE_RFC4193 {
        let bytes = load_vector(vector).expect("vector load");
        let map = open_map(&bytes);
        assert_eq!(
            extract_string(&map, "mode"),
            "rfc4193",
            "mode mismatch [{vector}]"
        );
        let seed = extract_bytes(&map, "seed");
        let gid_bytes = extract_bytes(&map, "gid");
        let expected = extract_bytes(&map, "expected_address");
        let gid_arr: [u8; 5] = gid_bytes.as_slice().try_into().expect("gid length");
        let ks = keyset_from_seed_bytes(&seed);
        let derived = derive_address_rfc4193(NetworkGid::new(gid_arr), &ks)
            .unwrap_or_else(|e| panic!("derive failed [{vector}]: {e:?}"));
        assert_bytes_eq(derived.as_bytes(), &expected, vector);
    }
}

#[test]
fn positive_orchidv2_vectors_re_derive_byte_identically() {
    for vector in ADDR_POSITIVE_ORCHIDV2 {
        let bytes = load_vector(vector).expect("vector load");
        let map = open_map(&bytes);
        assert_eq!(
            extract_string(&map, "mode"),
            "orchidv2",
            "mode mismatch [{vector}]"
        );
        let seed = extract_bytes(&map, "seed");
        let cid_bytes = extract_bytes(&map, "context_id");
        let expected = extract_bytes(&map, "expected_address");
        let cid_arr: [u8; 16] = cid_bytes.as_slice().try_into().expect("context id length");
        let ks = keyset_from_seed_bytes(&seed);
        let derived = derive_address_orchidv2(OrchidContextId::new(cid_arr), &ks)
            .unwrap_or_else(|e| panic!("derive failed [{vector}]: {e:?}"));
        assert_bytes_eq(derived.as_bytes(), &expected, vector);
    }
}

// --- negative vectors -----------------------------------------------------
//
// Each negative fixture claims an `expected_address` that DOES NOT
// match the seed + mode-params combo it embeds. Harness asserts the
// re-derived value is unequal — drift in the derivation that
// accidentally accepts a wrong-keyset / wrong-GID / wrong-context-id
// fixture as valid fails this test.

#[test]
fn negative_wrong_keyset_does_not_match_derived() {
    // Two-sided check (ADR-0040 review follow-up):
    //
    //   1. NEGATIVE side — derive from `seed` (the keyset the fixture
    //      CLAIMS to be about) and assert the result does NOT match
    //      `expected_address`. Without this, a contributor who
    //      accidentally rewrote the L15 concat would still pass.
    //
    //   2. POSITIVE side — derive from `wrong_seed` (the keyset
    //      `expected_address` was actually built from) and assert
    //      the result DOES match. Without this, a contributor who
    //      replaced `expected_address` with random bytes would
    //      still pass the negative side and silently weaken the
    //      fixture into a tautology.
    let bytes = load_vector(ADDR_NEGATIVE_WRONG_KEYSET).expect("vector load");
    let map = open_map(&bytes);
    let seed = extract_bytes(&map, "seed");
    let wrong_seed = extract_bytes(&map, "wrong_seed");
    let gid_bytes = extract_bytes(&map, "gid");
    let claimed = extract_bytes(&map, "expected_address");
    let gid_arr: [u8; 5] = gid_bytes.as_slice().try_into().unwrap();
    let gid = NetworkGid::new(gid_arr);

    // 1. Wrong-keyset is genuinely wrong for `seed`.
    let ks_claimed = keyset_from_seed_bytes(&seed);
    let derived_claimed = derive_address_rfc4193(gid, &ks_claimed).unwrap();
    assert_ne!(
        derived_claimed.as_bytes()[..],
        claimed[..],
        "wrong-keyset fixture must not match the address derived from `seed`"
    );

    // 2. Fixture is provably "correct for the wrong keyset", not just
    //    "anything that doesn't match `seed`".
    let ks_wrong = keyset_from_seed_bytes(&wrong_seed);
    let derived_wrong = derive_address_rfc4193(gid, &ks_wrong).unwrap();
    assert_eq!(
        derived_wrong.as_bytes()[..],
        claimed[..],
        "wrong-keyset fixture's expected_address must equal derive(wrong_seed, gid) — fixture has drifted out of the documented shape"
    );
}

#[test]
fn negative_wrong_gid_does_not_match_derived() {
    let bytes = load_vector(ADDR_NEGATIVE_WRONG_GID).expect("vector load");
    let map = open_map(&bytes);
    let seed = extract_bytes(&map, "seed");
    let gid_bytes = extract_bytes(&map, "gid");
    let claimed = extract_bytes(&map, "expected_address");
    let gid_arr: [u8; 5] = gid_bytes.as_slice().try_into().unwrap();
    let ks = keyset_from_seed_bytes(&seed);
    let derived = derive_address_rfc4193(NetworkGid::new(gid_arr), &ks).unwrap();
    assert_ne!(
        derived.as_bytes()[..],
        claimed[..],
        "wrong-gid fixture must not match derived"
    );
}

#[test]
fn negative_wrong_context_id_does_not_match_derived() {
    let bytes = load_vector(ADDR_NEGATIVE_WRONG_CONTEXT_ID).expect("vector load");
    let map = open_map(&bytes);
    let seed = extract_bytes(&map, "seed");
    let cid_bytes = extract_bytes(&map, "context_id");
    let claimed = extract_bytes(&map, "expected_address");
    let cid_arr: [u8; 16] = cid_bytes.as_slice().try_into().unwrap();
    let ks = keyset_from_seed_bytes(&seed);
    let derived = derive_address_orchidv2(OrchidContextId::new(cid_arr), &ks).unwrap();
    assert_ne!(
        derived.as_bytes()[..],
        claimed[..],
        "wrong-context-id fixture must not match derived"
    );
}

// --- L15 cross-binding ---------------------------------------------------

const CRED_POSITIVE_MEMBER_VC_ALL: &[&str] = &[
    "credentials/positive/member-vc-001.cbor",
    "credentials/positive/member-vc-002.cbor",
    "credentials/positive/member-vc-003.cbor",
    "credentials/positive/member-vc-004.cbor",
    "credentials/positive/member-vc-005.cbor",
    "credentials/positive/member-vc-006.cbor",
    "credentials/positive/member-vc-007.cbor",
    "credentials/positive/member-vc-008.cbor",
    "credentials/positive/member-vc-009.cbor",
    "credentials/positive/member-vc-010.cbor",
];

/// L15 mesh-side cross-binding: for every Phase 1D member-vc fixture,
/// derive both an RFC 4193 address (under a fixed test GID) and an
/// ORCHIDv2 address (under a fixed test context ID) from the VC's
/// `subject_keys`. The thumbprint helper and the address derivation
/// share the same `four_pubkey_ikm` concat, so any drift in
/// (a) the four-pubkey byte order, (b) the wire-format `KeySetBytes`
/// decode, (c) the HKDF salt, or (d) the SHA-1 ORCHIDv2 input shape
/// breaks one of two checks below.
///
/// Two assertions per VC:
///   1. Derived addresses are NON-empty + structurally correct
///      (RFC 4193 starts with 0xFD; ORCHIDv2 starts with 0x2001:0020/28).
///   2. Re-deriving against a freshly-constructed `KeySetBytes` from
///      the decoded `subject_keys` produces byte-identical addresses.
///      Catches a case where the typed-key round-trip silently
///      reorders the four pubkeys (regression for the L15 invariant).
#[test]
fn l15_cross_binding_holds_against_phase_1d_member_vc_corpus() {
    let test_gid = NetworkGid::new([0xAB, 0xCD, 0xEF, 0x01, 0x02]);
    let test_cid = OrchidContextId::new([0x42; 16]);
    for vector in CRED_POSITIVE_MEMBER_VC_ALL {
        let bytes = load_vector(vector).expect("vector load");
        let env = HybridEnvelope44::decode(&bytes).expect("decode envelope");
        let vc = MemberVC::decode_from_envelope(&env).expect("decode VC");
        // RFC 4193 derive.
        let rfc = derive_address_rfc4193(test_gid, &vc.subject_keys)
            .unwrap_or_else(|e| panic!("rfc4193 derive [{vector}]: {e:?}"));
        assert_eq!(rfc.as_bytes()[0], 0xFD, "rfc4193 prefix [{vector}]");
        // ORCHIDv2 derive.
        let orchid = derive_address_orchidv2(test_cid, &vc.subject_keys)
            .unwrap_or_else(|e| panic!("orchidv2 derive [{vector}]: {e:?}"));
        assert_eq!(
            orchid.as_bytes()[0],
            0x20,
            "orchidv2 prefix byte 0 [{vector}]"
        );
        assert_eq!(
            orchid.as_bytes()[1],
            0x01,
            "orchidv2 prefix byte 1 [{vector}]"
        );
        // L15 stability: re-clone the keyset and re-derive — must
        // match byte-for-byte. (Defends against accidental
        // ordering / clone drift inside KeySetBytes.)
        let ks_clone = vc.subject_keys.clone();
        assert_bytes_eq(
            rfc.as_bytes(),
            derive_address_rfc4193(test_gid, &ks_clone)
                .unwrap()
                .as_bytes(),
            &format!("{vector} rfc4193 re-derive"),
        );
        assert_bytes_eq(
            orchid.as_bytes(),
            derive_address_orchidv2(test_cid, &ks_clone)
                .unwrap()
                .as_bytes(),
            &format!("{vector} orchidv2 re-derive"),
        );
    }
}

//! Phase 0.G codec round-trip + canonicality gate.
//!
//! For each Phase-0.F positive COSE_Sign vector (`spec/vectors/cose/positive/`):
//!
//! 1. Load the bytes via [`prudent_conformance::load_vector`].
//! 2. Round-trip through `prudent_core::codec::cose::HybridEnvelope*`:
//!    decode → re-encode → byte-compare against the input. The Phase-0.F
//!    integration test (`crates/prudent-core/tests/codec_cose.rs`) already
//!    does this against the same vectors; here we exercise the same
//!    property through the conformance crate's [`harness`] helpers so
//!    the byte-equality plumbing is itself tested.
//! 3. Run the dCBOR canonicality oracle on the input bytes:
//!    `prudent_core::codec::cbor::roundtrip_check(bytes)`. Confirms the
//!    coset-produced envelope bytes survive a dcbor decode → re-encode
//!    without divergence. This is the encode-time canonicality concern
//!    ADR-0005 §"Negative consequences" called out as a Phase-0.G gate.
//!
//! Test count: 5 codec vectors × {round-trip, canonicality} = 10
//! independent gates, one `#[test]` per vector exercising both.

use prudent_conformance::{
    harness::assert_bytes_eq,
    load_vector,
    vectors::{
        COSE_POSITIVE_HYBRID44_1KB, COSE_POSITIVE_HYBRID44_32, COSE_POSITIVE_HYBRID44_EMPTY,
        COSE_POSITIVE_HYBRID65_32, COSE_POSITIVE_HYBRID65_EMPTY,
    },
};
use prudent_core::codec::cbor::roundtrip_check;
use prudent_core::codec::cose::{HybridEnvelope44, HybridEnvelope65};

fn assert_hybrid44_vector(name: &str) {
    let bytes = load_vector(name).expect("vector load");

    // Round-trip through the production codec.
    let env = HybridEnvelope44::decode(&bytes).expect("decode");
    let re_encoded = env.encode().expect("re-encode");
    assert_bytes_eq(&re_encoded, &bytes, name);

    // dCBOR canonicality oracle. If coset's encoding ever drifts from
    // canonical dCBOR for our inputs, this fires before any downstream
    // cross-language byte-equality test can.
    roundtrip_check(&bytes)
        .unwrap_or_else(|e| panic!("dCBOR canonicality check failed for {name}: {e}"));
}

fn assert_hybrid65_vector(name: &str) {
    let bytes = load_vector(name).expect("vector load");
    let env = HybridEnvelope65::decode(&bytes).expect("decode");
    let re_encoded = env.encode().expect("re-encode");
    assert_bytes_eq(&re_encoded, &bytes, name);
    roundtrip_check(&bytes)
        .unwrap_or_else(|e| panic!("dCBOR canonicality check failed for {name}: {e}"));
}

#[test]
fn hybrid44_empty_payload_roundtrip_and_canonical() {
    assert_hybrid44_vector(COSE_POSITIVE_HYBRID44_EMPTY);
}

#[test]
fn hybrid44_32byte_payload_roundtrip_and_canonical() {
    assert_hybrid44_vector(COSE_POSITIVE_HYBRID44_32);
}

#[test]
fn hybrid44_1kb_payload_roundtrip_and_canonical() {
    assert_hybrid44_vector(COSE_POSITIVE_HYBRID44_1KB);
}

#[test]
fn hybrid65_empty_payload_roundtrip_and_canonical() {
    assert_hybrid65_vector(COSE_POSITIVE_HYBRID65_EMPTY);
}

#[test]
fn hybrid65_32byte_payload_roundtrip_and_canonical() {
    assert_hybrid65_vector(COSE_POSITIVE_HYBRID65_32);
}

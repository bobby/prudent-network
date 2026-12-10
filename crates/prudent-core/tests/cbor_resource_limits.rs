//! Production parser resource boundaries, independent of cryptographic validity.

use prudent_core::codec::cbor::{
    decode_with_limit, validate_resources, CodecError, MAX_CBOR_CONTAINER_ENTRIES, MAX_CBOR_DEPTH,
    MAX_CBOR_ITEMS, MAX_DECODE_BYTES,
};

fn argument(major: u8, value: u64) -> Vec<u8> {
    let prefix = major << 5;
    match value {
        0..=23 => vec![prefix | value as u8],
        24..=255 => vec![prefix | 24, value as u8],
        256..=65535 => [vec![prefix | 25], (value as u16).to_be_bytes().to_vec()].concat(),
        65536..=0xffff_ffff => [vec![prefix | 26], (value as u32).to_be_bytes().to_vec()].concat(),
        _ => [vec![prefix | 27], value.to_be_bytes().to_vec()].concat(),
    }
}

fn nested(depth: usize) -> Vec<u8> {
    let mut bytes = vec![0x81; depth]; // definite arrays containing one child
    bytes.push(0);
    bytes
}

#[test]
fn locked_resource_vectors_match_the_independent_witness() {
    let positive = include_bytes!("../../../spec/vectors/parser/positive/depth-32.cbor");
    decode_with_limit(positive, MAX_DECODE_BYTES).expect("locked depth boundary");
    let negative = include_bytes!("../../../spec/vectors/parser/negative/depth-33.cbor");
    assert!(matches!(
        decode_with_limit(negative, MAX_DECODE_BYTES),
        Err(CodecError::NestingTooDeep { .. })
    ));
    let oversized = include_bytes!("../../../spec/vectors/parser/negative/map-entries-16385.cbor");
    assert!(matches!(
        decode_with_limit(oversized, MAX_DECODE_BYTES),
        Err(CodecError::ContainerTooLarge { .. })
    ));
}

#[test]
fn depth_boundary_includes_empty_containers_and_tags() {
    decode_with_limit(&nested(MAX_CBOR_DEPTH), MAX_DECODE_BYTES).expect("boundary is valid");
    assert!(matches!(
        decode_with_limit(&nested(MAX_CBOR_DEPTH + 1), MAX_DECODE_BYTES),
        Err(CodecError::NestingTooDeep { .. })
    ));
    let mut empty_at_boundary = vec![0x81; MAX_CBOR_DEPTH - 1];
    empty_at_boundary.push(0x80);
    validate_resources(&empty_at_boundary, MAX_DECODE_BYTES).expect("empty boundary container");
    empty_at_boundary.insert(0, 0x81);
    assert!(matches!(
        validate_resources(&empty_at_boundary, MAX_DECODE_BYTES),
        Err(CodecError::NestingTooDeep { .. })
    ));
    let mut tags = vec![0xc0; MAX_CBOR_DEPTH + 1];
    tags.push(0);
    assert!(matches!(
        validate_resources(&tags, MAX_DECODE_BYTES),
        Err(CodecError::NestingTooDeep { .. })
    ));
}

#[test]
fn small_deep_input_is_rejected_before_materialization() {
    let bytes = nested(8192);
    assert!(bytes.len() < MAX_DECODE_BYTES);
    assert!(matches!(
        decode_with_limit(&bytes, MAX_DECODE_BYTES),
        Err(CodecError::NestingTooDeep { .. })
    ));
}

#[test]
fn map_keys_and_values_are_both_depth_checked() {
    for key_is_nested in [false, true] {
        let mut bytes = vec![0xa1];
        if !key_is_nested {
            bytes.push(0);
        }
        bytes.extend(nested(MAX_CBOR_DEPTH));
        if key_is_nested {
            bytes.push(0);
        }
        assert!(matches!(
            decode_with_limit(&bytes, MAX_DECODE_BYTES),
            Err(CodecError::NestingTooDeep { .. })
        ));
    }
}

#[test]
fn oversized_container_claims_are_rejected_without_allocating() {
    for major in [4, 5] {
        for entries in [MAX_CBOR_CONTAINER_ENTRIES as u64 + 1, u64::MAX] {
            assert!(matches!(
                decode_with_limit(&argument(major, entries), MAX_DECODE_BYTES),
                Err(CodecError::ContainerTooLarge { actual, .. }) if actual == entries
            ));
        }
    }
    let mut array = argument(4, MAX_CBOR_CONTAINER_ENTRIES as u64);
    array.resize(array.len() + MAX_CBOR_CONTAINER_ENTRIES, 0);
    decode_with_limit(&array, MAX_DECODE_BYTES).expect("container boundary is valid");
}

fn wide_tree(last_array_items: usize) -> Vec<u8> {
    let mut bytes = vec![0x84];
    for count in [16_384, 16_384, 16_384, last_array_items] {
        bytes.extend(argument(4, count as u64));
        bytes.resize(bytes.len() + count, 0);
    }
    bytes
}

#[test]
fn total_item_budget_bounds_many_small_allocations() {
    // One outer array, four child arrays, and 65,531 scalar children.
    let boundary = wide_tree(MAX_CBOR_ITEMS - 5 - 3 * MAX_CBOR_CONTAINER_ENTRIES);
    validate_resources(&boundary, MAX_DECODE_BYTES).expect("exact item budget");
    let too_many = wide_tree(MAX_CBOR_ITEMS - 4 - 3 * MAX_CBOR_CONTAINER_ENTRIES);
    assert!(matches!(
        decode_with_limit(&too_many, MAX_DECODE_BYTES),
        Err(CodecError::TooManyItems { .. })
    ));
}

#[test]
fn opaque_byte_strings_do_not_consume_inner_nesting_budget() {
    let content = nested(8192);
    let mut bytes = argument(2, content.len() as u64);
    bytes.extend(content);
    decode_with_limit(&bytes, MAX_DECODE_BYTES).expect("opaque bytes are not interpreted");
}

#[test]
fn truncated_overflowing_indefinite_and_trailing_values_fail() {
    for bytes in [
        vec![],
        vec![0x1b],
        argument(2, u64::MAX),
        argument(3, u64::MAX),
        vec![0x81],
        vec![0xa1, 0],
        vec![0xc0],
        vec![0x9f, 0xff],
        vec![0xff],
        vec![0x1c],
        vec![0, 0],
    ] {
        assert!(decode_with_limit(&bytes, MAX_DECODE_BYTES).is_err());
    }
}

#[test]
fn deterministic_arbitrary_bytes_do_not_panic() {
    use proptest::prelude::*;
    use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

    let config = Config {
        cases: 512,
        failure_persistence: None,
        ..Config::default()
    };
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &[0x68; 32]);
    TestRunner::new_with_rng(config, rng)
        .run(&proptest::collection::vec(any::<u8>(), 0..4096), |bytes| {
            let _ = decode_with_limit(&bytes, 4096);
            Ok(())
        })
        .expect("bounded arbitrary input must return without panicking");
}

#[cfg(feature = "crypto")]
mod cose {
    use super::*;
    use dcbor::{ByteString, Map, CBOR};
    use prudent_core::codec::cbor::MAX_COSE_PROTECTED_HEADER_BYTES;
    use prudent_core::codec::cose::{EnvelopeError, HybridEnvelope44, HybridEnvelope65};
    use prudent_core::codec::cose_sign1::{CoseSign1Error, Ed25519Envelope};

    fn envelope(header: &[u8], inner_header: Option<&[u8]>) -> Vec<u8> {
        let signature: CBOR = ByteString::from([0u8; 64]).into();
        let fourth: CBOR = if let Some(inner_header) = inner_header {
            let entry: CBOR = vec![
                ByteString::from(inner_header).into(),
                Map::new().into(),
                signature,
            ]
            .into();
            vec![entry.clone(), entry].into()
        } else {
            signature
        };
        let value: CBOR = vec![
            ByteString::from(header).into(),
            Map::new().into(),
            ByteString::from([]).into(),
            fourth,
        ]
        .into();
        value.to_cbor_data()
    }

    #[test]
    fn embedded_protected_headers_are_bounded_before_coset() {
        let deep = nested(MAX_CBOR_DEPTH + 1);
        for bytes in [envelope(&deep, Some(&[])), envelope(&[], Some(&deep))] {
            assert!(matches!(
                HybridEnvelope44::decode(&bytes),
                Err(EnvelopeError::Cbor(CodecError::NestingTooDeep { .. }))
            ));
            assert!(matches!(
                HybridEnvelope65::decode(&bytes),
                Err(EnvelopeError::Cbor(CodecError::NestingTooDeep { .. }))
            ));
        }
        assert!(matches!(
            Ed25519Envelope::decode(&envelope(&deep, None)),
            Err(CoseSign1Error::Cbor(CodecError::NestingTooDeep { .. }))
        ));
    }

    #[test]
    fn protected_header_byte_budget_is_separate_from_outer_budget() {
        let header = vec![0; MAX_COSE_PROTECTED_HEADER_BYTES + 1];
        let bytes = envelope(&header, Some(&[]));
        assert!(bytes.len() < MAX_DECODE_BYTES);
        assert!(matches!(
            HybridEnvelope44::decode(&bytes),
            Err(EnvelopeError::Cbor(CodecError::TooLarge { limit, .. }))
                if limit == MAX_COSE_PROTECTED_HEADER_BYTES
        ));
    }
}

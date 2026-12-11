//! ADR-0108: bounded claim parsing and receiver-selected COSE bindings.
use dcbor::{ByteString, CBORCase, Map, CBOR};
use prudent_core::{
    address::NetworkGid,
    cert::{
        TlsDelegationError, TlsKeyDelegation, MAX_TLS_DELEGATION_PAYLOAD_BYTES,
        MAX_TLS_UNIX_SECONDS,
    },
    identity::KeySetBytes,
};
const GID: NetworkGid = NetworkGid([0xA1, 2, 3, 4, 5]);
const START: u64 = 1_700_000_000;
const END: u64 = START + 86_400;

fn stand_in() -> KeySetBytes {
    KeySetBytes {
        ed25519: [0; 32],
        mldsa: vec![0; 1312],
        x25519: [0; 32],
        mlkem: vec![0; 1184],
    }
}
fn expected() -> TlsKeyDelegation {
    TlsKeyDelegation::for_identity(&stand_in(), GID, [0x55; 1312], START, END).unwrap()
}
fn remap(payload: &[u8], omit: Option<u64>, changes: &[(u64, CBOR)]) -> Vec<u8> {
    let value = CBOR::try_from_data(payload).unwrap();
    let CBORCase::Map(map) = value.as_case() else {
        panic!("fixture map")
    };
    let mut out = Map::new();
    for (key, value) in map.iter() {
        if omit.is_some_and(|omit| *key == CBOR::from(omit)) {
            continue;
        }
        out.insert(key.clone(), value.clone());
    }
    for (key, value) in changes {
        out.insert(*key, value.clone());
    }
    CBOR::from(out).to_cbor_data()
}

#[test]
fn profile_round_trip_preserves_full_identity_network_key_and_explicit_byte_strings() {
    let claim = expected();
    let bytes = claim.encode_payload();
    assert!(bytes.len() <= MAX_TLS_DELEGATION_PAYLOAD_BYTES);
    assert_eq!(TlsKeyDelegation::decode_payload(&bytes).unwrap(), claim);
    assert_eq!(claim.subject(), stand_in().thumbprint().unwrap());
    assert_eq!(claim.network_gid(), GID);
    assert_eq!(claim.tls_public_key(), &[0x55; 1312]);
    let value = CBOR::try_from_data(&bytes).unwrap();
    let CBORCase::Map(map) = value.as_case() else {
        panic!("map")
    };
    for (field, length) in [(3, 1312), (4, 32), (5, 5), (6, 16)] {
        assert_eq!(map.get::<u64, ByteString>(field).unwrap().len(), length);
    }
}

#[test]
fn nonempty_half_open_interval_and_x509_calendar_range_are_enforced() {
    let claim = expected();
    assert!(matches!(
        claim.validate_at(START - 1),
        Err(TlsDelegationError::NotYetValid { .. })
    ));
    claim.validate_at(START).unwrap();
    claim.validate_at(END - 1).unwrap();
    assert!(matches!(
        claim.validate_at(END),
        Err(TlsDelegationError::Expired { .. })
    ));
    assert!(claim.validate_at(u64::MAX).is_err());
    for (start, end) in [
        (START, START),
        (END, START),
        (START, MAX_TLS_UNIX_SECONDS + 1),
        (0, u64::MAX),
    ] {
        assert!(matches!(
            TlsKeyDelegation::for_identity(&stand_in(), GID, [0; 1312], start, end),
            Err(TlsDelegationError::InvalidInterval)
        ));
        let bytes = remap(
            &claim.encode_payload(),
            None,
            &[(7, start.into()), (8, end.into())],
        );
        assert!(matches!(
            TlsKeyDelegation::decode_payload(&bytes),
            Err(TlsDelegationError::InvalidInterval)
        ));
    }
    TlsKeyDelegation::for_identity(
        &stand_in(),
        GID,
        [0; 1312],
        MAX_TLS_UNIX_SECONDS - 1,
        MAX_TLS_UNIX_SECONDS,
    )
    .unwrap()
    .validate_at(MAX_TLS_UNIX_SECONDS - 1)
    .unwrap();
}

#[test]
fn registered_map_rejects_missing_extra_mistyped_oversized_and_noncanonical_fields() {
    let bytes = expected().encode_payload();
    for field in 0..9 {
        assert!(
            TlsKeyDelegation::decode_payload(&remap(&bytes, Some(field), &[])).is_err(),
            "missing {field}"
        );
    }
    for (field, replacement) in [
        (0, 2u64.into()),
        (1, "wrong-type".into()),
        (2, 0x0807u64.into()),
        (7, true.into()),
        (9, 1u64.into()),
    ] {
        assert!(
            TlsKeyDelegation::decode_payload(&remap(&bytes, None, &[(field, replacement)]))
                .is_err(),
            "field {field}"
        );
    }
    for (field, length) in [(3, 1312), (4, 32), (5, 5), (6, 16)] {
        for size in [length - 1, length + 1] {
            let wrong = ByteString::from(vec![0; size]);
            assert!(TlsKeyDelegation::decode_payload(&remap(
                &bytes,
                None,
                &[(field, wrong.into())]
            ))
            .is_err());
        }
        let array: Vec<CBOR> = vec![0u64.into(); length];
        assert!(
            TlsKeyDelegation::decode_payload(&remap(&bytes, None, &[(field, array.into())]))
                .is_err()
        );
    }
    let mut duplicate = vec![0xAA];
    duplicate.extend_from_slice(&bytes[1..]);
    duplicate.extend_from_slice(&[0, 1]);
    assert!(TlsKeyDelegation::decode_payload(&duplicate).is_err());
    assert_eq!(&bytes[..3], &[0xA9, 0, 1]);
    let mut overlong_uint = vec![0xA9, 0, 0x18, 1];
    overlong_uint.extend_from_slice(&bytes[3..]);
    assert!(TlsKeyDelegation::decode_payload(&overlong_uint).is_err());
    assert!(matches!(
        TlsKeyDelegation::decode_payload(&vec![0; MAX_TLS_DELEGATION_PAYLOAD_BYTES + 1]),
        Err(TlsDelegationError::TooLarge {
            field: "payload",
            ..
        })
    ));
}

#[test]
fn caller_built_identity_buffers_are_validated_before_derivation() {
    for field in ["mldsa", "mlkem"] {
        let mut identity = stand_in();
        match field {
            "mldsa" => identity.mldsa.push(0),
            _ => identity.mlkem.push(0),
        }
        assert!(TlsKeyDelegation::for_identity(&identity, GID, [0; 1312], START, END).is_err());
    }
}

#[cfg(feature = "crypto")]
mod crypto {
    use super::*;
    use prudent_core::{
        cert::MAX_TLS_DELEGATION_ENVELOPE_BYTES,
        codec::{cose::HybridEnvelope44, cose_sign1::Ed25519Envelope, CosePurpose},
        identity::derive_keyset_from_seed,
    };
    fn sign(payload: Vec<u8>, purpose: CosePurpose) -> HybridEnvelope44 {
        let (_, keys) = derive_keyset_from_seed([0xD8; 32]);
        HybridEnvelope44::sign(payload, purpose, &keys.ed25519, &keys.mldsa).unwrap()
    }
    fn world() -> (KeySetBytes, TlsKeyDelegation, HybridEnvelope44) {
        let (keys, _) = derive_keyset_from_seed([0xD8; 32]);
        let identity = KeySetBytes::from(&keys);
        let expected =
            TlsKeyDelegation::for_identity(&identity, GID, [0x55; 1312], START, END).unwrap();
        let signed = sign(expected.encode_payload(), CosePurpose::TlsKeyDelegation);
        (identity, expected, signed)
    }

    #[test]
    fn production_verification_checks_all_receiver_expected_bindings() {
        let (identity, expected, signed) = world();
        let bytes = signed.encode().unwrap();
        let decoded = TlsKeyDelegation::decode_envelope(&bytes).unwrap();
        assert_eq!(decoded.encode().unwrap(), bytes);
        assert_eq!(
            expected.verify_bound(&decoded, &identity, START).unwrap(),
            expected
        );
        for (gid, key, start, end) in [
            (NetworkGid([0; 5]), [0x55; 1312], START, END),
            (GID, [0x56; 1312], START, END),
            (GID, [0x55; 1312], START - 1, END),
            (GID, [0x55; 1312], START, END + 1),
        ] {
            let different =
                TlsKeyDelegation::for_identity(&identity, gid, key, start, end).unwrap();
            assert!(matches!(
                different.verify_bound(&signed, &identity, START),
                Err(TlsDelegationError::BindingMismatch)
            ));
        }
        // Only a KEM public key changes: both signing keys are unchanged, but
        // the full identity and address binding must still reject the replay.
        let mut other = identity.clone();
        other.x25519[0] ^= 1;
        let different =
            TlsKeyDelegation::for_identity(&other, GID, [0x55; 1312], START, END).unwrap();
        assert!(matches!(
            different.verify_bound(&signed, &other, START),
            Err(TlsDelegationError::BindingMismatch)
        ));
        assert!(matches!(
            expected.verify_bound(&signed, &other, START),
            Err(TlsDelegationError::BindingMismatch)
        ));
        // Even a correctly signed arbitrary address is not an L15 binding.
        let payload = remap(
            &signed.payload,
            None,
            &[(6, ByteString::from([0; 16].as_slice()).into())],
        );
        let forged_binding = sign(payload, CosePurpose::TlsKeyDelegation);
        let inconsistent = TlsKeyDelegation::decode_payload(&forged_binding.payload).unwrap();
        assert!(matches!(
            inconsistent.verify_bound(&forged_binding, &identity, START),
            Err(TlsDelegationError::BindingMismatch)
        ));
        assert!(expected
            .verify_bound(&signed, &identity, START - 1)
            .is_err());
        assert!(expected.verify_bound(&signed, &identity, END).is_err());
    }

    #[test]
    fn both_signature_legs_and_exact_operation_purpose_are_mandatory() {
        let (identity, expected, signed) = world();
        for ml in [false, true] {
            let mut changed = signed.clone();
            if ml {
                changed.signature.mldsa[0] ^= 1;
            } else {
                changed.signature.ed25519[0] ^= 1;
            }
            assert!(expected.verify_bound(&changed, &identity, START).is_err());
        }
        let wrong_purpose = sign(expected.encode_payload(), CosePurpose::MemberVc);
        assert!(expected
            .verify_bound(&wrong_purpose, &identity, START)
            .is_err());
        let (_, keys) = derive_keyset_from_seed([0xD8; 32]);
        let single = Ed25519Envelope::sign(
            expected.encode_payload(),
            CosePurpose::TlsKeyDelegation,
            &keys.ed25519,
        )
        .unwrap()
        .encode()
        .unwrap();
        assert!(TlsKeyDelegation::decode_envelope(&single).is_err());
    }

    #[test]
    fn in_memory_and_encoded_envelopes_have_receiver_selected_byte_caps() {
        let (identity, expected, mut signed) = world();
        signed.payload = vec![0; MAX_TLS_DELEGATION_PAYLOAD_BYTES + 1];
        assert!(matches!(
            expected.verify_bound(&signed, &identity, START),
            Err(TlsDelegationError::TooLarge {
                field: "payload",
                ..
            })
        ));
        assert!(matches!(
            TlsKeyDelegation::decode_envelope(&vec![0; MAX_TLS_DELEGATION_ENVELOPE_BYTES + 1]),
            Err(TlsDelegationError::TooLarge {
                field: "envelope",
                ..
            })
        ));
    }
}

//! Phase L2.0 prudent-l2 control-frame conformance vectors (ADR-0084,
//! `PROTOCOLS.md §9.5`; fixtures under `spec/vectors/l2/`).
//!
//! Three test surfaces, mirroring `routing_vectors.rs`:
//!
//! Use the strict RFC COSE signing/verification API with the operation-selected
//! expected purpose/context (PROTOCOLS §3.1 / ADR-0090).

use prudent_conformance::{harness::assert_bytes_eq, load_vector};
use prudent_core::codec::cose::{EnvelopeError, HybridEnvelope44};
use prudent_core::codec::CoseContext;
use prudent_core::credentials::CredentialError;
use prudent_core::identity::derive_keyset_from_seed;
use prudent_core::l2::{
    BootNonceAnnouncement, GroupEpochEnvelope, L2WireError, PairwiseInit, PairwiseResp,
};

const FIXTURE_GROUP: [u8; 16] = [0x4C; 16];

const PAIRWISE_INIT_VECTORS: &[(&str, [u8; 32])] = &[
    ("l2/positive/pairwise-init-001.cbor", [0xD0; 32]),
    ("l2/positive/pairwise-init-002.cbor", [0xD1; 32]),
    ("l2/positive/pairwise-init-003.cbor", [0xD2; 32]),
];

/// All three resp fixtures are signed by the responder seed.
const PAIRWISE_RESP_VECTORS: &[(&str, [u8; 32])] = &[
    ("l2/positive/pairwise-resp-001.cbor", [0xDA; 32]),
    ("l2/positive/pairwise-resp-002.cbor", [0xDA; 32]),
    ("l2/positive/pairwise-resp-003.cbor", [0xDA; 32]),
];

const BOOT_NONCE_VECTORS: &[(&str, [u8; 32])] = &[
    ("l2/positive/boot-nonce-001.cbor", [0xD8; 32]),
    ("l2/positive/boot-nonce-002.cbor", [0xD9; 32]),
];

/// All three epoch envelopes are signed by the single distributor
/// (`PROTOCOLS.md §9.6`).
const GROUP_EPOCH_VECTORS: &[(&str, [u8; 32])] = &[
    ("l2/positive/group-epoch-envelope-001.cbor", [0xDB; 32]),
    ("l2/positive/group-epoch-envelope-002.cbor", [0xDB; 32]),
    ("l2/positive/group-epoch-envelope-003.cbor", [0xDB; 32]),
];

/// Decode envelope + verify the hybrid signature against the signer
/// seed's keyset with the expected group and purpose. Return the
/// envelope for payload-level assertions.
fn decode_and_verify(
    vector: &str,
    signer_seed: [u8; 32],
    context: CoseContext<'_>,
) -> HybridEnvelope44 {
    let bytes = load_vector(vector).expect("vector load");
    let env = HybridEnvelope44::decode(&bytes).expect("decode envelope");

    // Byte-equality: the decoded envelope re-encodes to the fixture (L5).
    let re = env.encode().expect("re-encode envelope");
    assert_bytes_eq(&re, &bytes, vector);

    // L25: recompute the signing input from the payload and dual-verify.
    let (ks, _) = derive_keyset_from_seed(signer_seed);
    env.verify(context, &ks.ed25519, &ks.mldsa)
        .unwrap_or_else(|e| panic!("hybrid verify failed for {vector}: {e}"));
    env
}

#[test]
fn positive_pairwise_init_round_trips_and_verifies() {
    for (vector, seed) in PAIRWISE_INIT_VECTORS {
        let env = decode_and_verify(vector, *seed, PairwiseInit::signing_context(&FIXTURE_GROUP));
        let msg = PairwiseInit::decode_from_envelope(&env).expect("decode payload");
        // The payload re-encodes byte-identically (L5, payload layer).
        assert_bytes_eq(&msg.encode_payload(), &env.payload, vector);
        // The signer IS the claimed initiator.
        let (ks, _) = derive_keyset_from_seed(*seed);
        assert_eq!(msg.initiator_thumbprint, ks.thumbprint().0);
    }
}

#[test]
fn positive_pairwise_resp_round_trips_and_verifies() {
    for (vector, seed) in PAIRWISE_RESP_VECTORS {
        let env = decode_and_verify(vector, *seed, PairwiseResp::signing_context(&FIXTURE_GROUP));
        let msg = PairwiseResp::decode_from_envelope(&env).expect("decode payload");
        assert_bytes_eq(&msg.encode_payload(), &env.payload, vector);
    }
}

#[test]
fn positive_boot_nonce_round_trips_and_verifies() {
    for (vector, seed) in BOOT_NONCE_VECTORS {
        let env = decode_and_verify(
            vector,
            *seed,
            BootNonceAnnouncement::signing_context(&FIXTURE_GROUP),
        );
        let msg = BootNonceAnnouncement::decode_from_envelope(&env).expect("decode payload");
        assert_bytes_eq(&msg.encode_payload(), &env.payload, vector);
        let (ks, _) = derive_keyset_from_seed(*seed);
        assert_eq!(msg.sender_thumbprint, ks.thumbprint().0);
    }
}

#[test]
fn positive_group_epoch_round_trips_and_verifies() {
    for (i, (vector, seed)) in GROUP_EPOCH_VECTORS.iter().enumerate() {
        let env = decode_and_verify(
            vector,
            *seed,
            GroupEpochEnvelope::signing_context(&FIXTURE_GROUP),
        );
        let msg = GroupEpochEnvelope::decode_from_envelope(&env).expect("decode payload");
        assert_bytes_eq(&msg.encode_payload(), &env.payload, vector);
        let (ks, _) = derive_keyset_from_seed(*seed);
        assert_eq!(msg.distributor_thumbprint, ks.thumbprint().0);
        if i == 2 {
            // Fixture 003 freezes the u16 boundary accept path.
            assert_eq!(msg.epoch, u16::MAX, "{vector}");
        }
    }
}

/// L4: a single-entry COSE_Sign (one inner signature stripped) is
/// rejected structurally, before any crypto runs.
#[test]
fn negative_stripping_rejected_at_envelope_layer() {
    for vector in [
        "l2/negative/stripping-pairwise-init-001.cbor",
        "l2/negative/stripping-epoch-envelope-001.cbor",
    ] {
        let bytes = load_vector(vector).expect("vector load");
        let err = HybridEnvelope44::decode(&bytes).expect_err("stripped envelope must reject");
        assert!(
            matches!(err, EnvelopeError::WrongSignatureCount(1)),
            "{vector}: expected WrongSignatureCount(1), got {err:?}"
        );
    }
}

/// L25: a byte-valid `l2_pairwise_init` payload whose hybrid signature
/// was computed under the pairwise-RESP domain tag decodes fine but
/// MUST fail verification against the init signing input. The vector
/// is proven non-vacuous by verifying it DOES pass under the (wrong)
/// resp input.
#[test]
fn negative_cross_tag_replay_fails_verification() {
    let vector = "l2/negative/cross-tag-replay-001.cbor";
    let bytes = load_vector(vector).expect("vector load");
    let env = HybridEnvelope44::decode(&bytes).expect("decode envelope");
    PairwiseInit::decode_from_envelope(&env).expect("payload decodes fine");

    let (ks, _) = derive_keyset_from_seed([0xD0; 32]);
    assert!(
        env.verify(
            PairwiseInit::signing_context(&FIXTURE_GROUP),
            &ks.ed25519,
            &ks.mldsa
        )
        .is_err(),
        "signature made under the resp tag must NOT verify as an init"
    );

    (env)
        .verify(
            PairwiseResp::signing_context(&FIXTURE_GROUP),
            &ks.ed25519,
            &ks.mldsa,
        )
        .expect("vector must be a real resp-tagged signature (non-vacuous)");
}

/// L2: non-shortest-form integer encoding is rejected by the
/// strict-subset decoder.
#[test]
fn negative_noncanonical_rejected() {
    let bytes = load_vector("l2/negative/noncanonical-pairwise-init-001.cbor").expect("load");
    let err = PairwiseInit::decode_payload(&bytes).expect_err("non-canonical must reject");
    // Pin the reject *reason* to the strict-subset CBOR layer (L2), not
    // just any credential error: a wrong-length or missing-field
    // regression must not be able to keep this test green while the
    // non-canonical guard silently rots.
    assert!(
        matches!(err, L2WireError::Credential(CredentialError::Cbor(_))),
        "got {err:?}"
    );
}

#[test]
fn negative_wrong_kem_ct_len_rejected() {
    let bytes = load_vector("l2/negative/wrong-kem-ct-len-pairwise-resp-001.cbor").expect("load");
    let err = PairwiseResp::decode_payload(&bytes).expect_err("short kem ct must reject");
    assert!(
        matches!(
            err,
            L2WireError::Credential(CredentialError::WrongByteLen {
                field: "kem_ct_static",
                expected: 1120,
                actual: 1119,
            })
        ),
        "got {err:?}"
    );
}

#[test]
fn negative_wrong_mac_len_rejected() {
    let bytes = load_vector("l2/negative/wrong-mac-len-boot-nonce-001.cbor").expect("load");
    let err = BootNonceAnnouncement::decode_payload(&bytes).expect_err("7-byte mac must reject");
    assert!(
        matches!(
            err,
            L2WireError::Credential(CredentialError::WrongByteLen {
                field: "src_mac",
                expected: 6,
                actual: 7,
            })
        ),
        "got {err:?}"
    );
}

#[test]
fn negative_wrong_nonce_len_rejected() {
    let bytes = load_vector("l2/negative/wrong-nonce-len-epoch-envelope-001.cbor").expect("load");
    let err = GroupEpochEnvelope::decode_payload(&bytes).expect_err("13-byte nonce must reject");
    assert!(
        matches!(
            err,
            L2WireError::Credential(CredentialError::WrongByteLen {
                field: "aead_nonce",
                expected: 12,
                actual: 13,
            })
        ),
        "got {err:?}"
    );
}

/// `PROTOCOLS.md §9.6`: epoch is u16 by contract; a uint above the
/// range is a discriminated rejection, never a modular wrap.
#[test]
fn negative_epoch_out_of_range_rejected() {
    let bytes = load_vector("l2/negative/epoch-out-of-range-001.cbor").expect("load");
    let err = GroupEpochEnvelope::decode_payload(&bytes).expect_err("epoch 70000 must reject");
    assert!(
        matches!(err, L2WireError::EpochOutOfRange { actual: 70_000 }),
        "got {err:?}"
    );
}

#[test]
fn negative_wrong_version_rejected() {
    let bytes = load_vector("l2/negative/wrong-version-001.cbor").expect("load");
    let err = GroupEpochEnvelope::decode_payload(&bytes).expect_err("v=2 must reject");
    assert!(
        matches!(
            err,
            L2WireError::Credential(CredentialError::WrongProtocolVersion {
                expected: 1,
                actual: 2,
            })
        ),
        "got {err:?}"
    );
}

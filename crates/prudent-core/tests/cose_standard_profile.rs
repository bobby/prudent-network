#![cfg(feature = "crypto")]
use coset::{CborSerializable, CoseSign, CoseSign1};
use prudent_core::codec::cose::{EnvelopeError, HybridEnvelope44, HybridEnvelope65};
use prudent_core::codec::cose_context::MAX_COSE_BINDING_BYTES;
use prudent_core::codec::cose_sign1::Ed25519Envelope;
use prudent_core::codec::{CoseContext, CosePurpose};
use prudent_core::crypto::hybrid::HybridVerifyError;
use prudent_core::identity::derive_keyset_from_seed;
use sha2::{Digest, Sha256};

fn sample() -> HybridEnvelope44 {
    let (_, sk) = derive_keyset_from_seed([69; 32]);
    HybridEnvelope44::sign(
        b"opaque payload".to_vec(),
        CosePurpose::MemberVc,
        &sk.ed25519,
        &sk.mldsa,
    )
    .expect("sign")
}

#[test]
fn hybrid_roundtrip_and_context_binding() {
    let (pk, _) = derive_keyset_from_seed([69; 32]);
    let env = sample();
    let decoded = HybridEnvelope44::decode(&env.encode().expect("encode")).expect("decode");
    assert_eq!(env, decoded);
    decoded
        .verify(CosePurpose::MemberVc, &pk.ed25519, &pk.mldsa)
        .expect("verify");
    decoded
        .verify_bytes(
            CosePurpose::MemberVc,
            &pk.ed25519.to_bytes(),
            &pk.mldsa.encode(),
        )
        .expect("bytes verify");
    assert!(decoded
        .verify(CosePurpose::XSiteTrust, &pk.ed25519, &pk.mldsa)
        .is_err());
    let context = CoseContext::with_binding(CosePurpose::MemberVc, b"other expected network")
        .expect("context");
    assert!(decoded.verify(context, &pk.ed25519, &pk.mldsa).is_err());
}

#[test]
fn hybrid_requires_each_leg() {
    let (pk, _) = derive_keyset_from_seed([69; 32]);
    let mut ed_bad = sample();
    ed_bad.signature.ed25519[0] ^= 1;
    assert!(matches!(
        ed_bad.verify(CosePurpose::MemberVc, &pk.ed25519, &pk.mldsa),
        Err(EnvelopeError::Verify(HybridVerifyError::Ed25519Failed))
    ));
    let mut ml_bad = sample();
    ml_bad.signature.mldsa[0] ^= 1;
    assert!(matches!(
        ml_bad.verify(CosePurpose::MemberVc, &pk.ed25519, &pk.mldsa),
        Err(EnvelopeError::Verify(HybridVerifyError::MlDsaFailed))
    ));
}

#[test]
fn scheme65_and_sign1_roundtrip_nonempty_binding() {
    use ml_dsa::Keypair as _;
    let (pk, sk) = derive_keyset_from_seed([69; 32]);
    let ml_seed: ml_dsa::B32 = [65; 32].into();
    let ml = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&ml_seed);
    let ctx = CoseContext::with_binding(CosePurpose::MemberVc, b"expected binding").expect("ctx");
    let env = HybridEnvelope65::sign(Vec::new(), ctx, &sk.ed25519, &ml).expect("sign");
    let wire = env.encode().expect("encode");
    HybridEnvelope65::decode(&wire)
        .expect("decode")
        .verify(ctx, &pk.ed25519, &ml.verifying_key())
        .expect("verify");
    assert!(HybridEnvelope44::decode(&wire).is_err());
    let env = Ed25519Envelope::sign(
        b"JSON or CBOR".to_vec(),
        CosePurpose::DidDocument,
        &sk.ed25519,
    )
    .expect("sign1");
    let env = Ed25519Envelope::decode(&env.encode().expect("encode")).expect("decode");
    env.verify(CosePurpose::DidDocument, &pk.ed25519)
        .expect("verify");
    assert!(env.verify(CosePurpose::Reaffirmation, &pk.ed25519).is_err());
}

#[test]
fn stripping_reordering_detachment_and_extensions_rejected() {
    let wire = sample().encode().expect("encode");
    for mutate in 0..9 {
        let mut cose = CoseSign::from_slice(&wire).expect("parse for test mutation");
        match mutate {
            0 => {
                cose.signatures.pop();
            }
            1 => {
                cose.signatures.swap(0, 1);
            }
            2 => {
                cose.signatures.push(cose.signatures[0].clone());
            }
            3 => {
                cose.payload = None;
            }
            4 => {
                cose.unprotected.key_id = vec![1];
            }
            5 => {
                cose.signatures[0].unprotected.alg = Some(coset::iana::Algorithm::Ed25519.into());
            }
            6 => {
                cose.protected.original_data = None;
                cose.protected.header.key_id = vec![1];
            }
            7 => {
                cose.signatures[0].protected.original_data = Some(vec![0xa1, 0x18, 0x01, 0x32]);
            }
            8 => {
                cose.signatures[0].protected.original_data =
                    Some(vec![0xa2, 0x01, 0x32, 0x01, 0x32]);
            }
            _ => unreachable!(),
        }
        assert!(
            HybridEnvelope44::decode(&cose.to_vec().expect("encode mutation")).is_err(),
            "mutation {mutate} accepted"
        );
    }
    let mut nonminimal = vec![0x98, 0x04];
    nonminimal.extend_from_slice(&wire[1..]);
    assert!(HybridEnvelope44::decode(&nonminimal).is_err());
    let mut trailing = wire.clone();
    trailing.push(0);
    assert!(HybridEnvelope44::decode(&trailing).is_err());
    let mut tagged = vec![0xd8, 0x62];
    tagged.extend_from_slice(&wire);
    assert!(HybridEnvelope44::decode(&tagged).is_err());
}

#[test]
fn sign1_rejects_old_algorithm_unknown_headers_and_detachment() {
    let (_, sk) = derive_keyset_from_seed([69; 32]);
    let wire = Ed25519Envelope::sign(vec![], CosePurpose::Reaffirmation, &sk.ed25519)
        .expect("sign")
        .encode()
        .expect("encode");
    for mutate in 0..4 {
        let mut cose = CoseSign1::from_slice(&wire).expect("mutator");
        match mutate {
            0 => {
                cose.protected.original_data = None;
                cose.protected.header.alg = Some(coset::iana::Algorithm::EdDSA.into());
            }
            1 => {
                cose.unprotected.key_id = vec![1];
            }
            2 => {
                cose.payload = None;
            }
            3 => {
                cose.protected.original_data = None;
                cose.protected.header.crit = vec![coset::RegisteredLabelWithPrivate::Assigned(
                    coset::iana::HeaderParameter::Alg,
                )];
            }
            _ => unreachable!(),
        }
        assert!(Ed25519Envelope::decode(&cose.to_vec().expect("encode mutation")).is_err());
    }
}

#[test]
fn context_cap_and_length_prefixes() {
    assert!(
        CoseContext::with_binding(CosePurpose::MemberVc, &vec![0; MAX_COSE_BINDING_BYTES + 1])
            .is_err()
    );
    let aad = CoseContext::new(CosePurpose::MemberVc).external_aad();
    let mut expected = b"prudent-cose-v1\0".to_vec();
    expected.extend_from_slice(&9u64.to_be_bytes());
    expected.extend_from_slice(b"member-vc");
    expected.extend_from_slice(&0u64.to_be_bytes());
    assert_eq!(aad, expected);
}

#[test]
fn independent_go_and_rust_fixtures_verify_and_reencode() {
    let dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/cose/interop");
    for producer in ["go", "rust"] {
        let manifest = std::fs::read_to_string(dir.join(format!("{producer}-public-keys.tsv")))
            .expect("locked public fixture manifest");
        let mut count = 0;
        for line in manifest.lines().filter(|line| !line.starts_with('#')) {
            let fields: Vec<_> = line.split('\t').collect();
            assert_eq!(fields.len(), 6);
            let wire = std::fs::read(dir.join(fields[0])).expect("locked fixture");
            let binding = hex::decode(fields[3]).expect("binding");
            let ed_bytes: [u8; 32] = hex::decode(fields[4])
                .expect("Ed public")
                .try_into()
                .expect("Ed len");
            let ed = ed25519_dalek::VerifyingKey::from_bytes(&ed_bytes).expect("Ed key");
            let ml = if fields[5] == "-" {
                Vec::new()
            } else {
                hex::decode(fields[5]).expect("ML public")
            };
            let purpose = match fields[2] {
                "member-vc" => CosePurpose::MemberVc,
                "did-document" => CosePurpose::DidDocument,
                _ => panic!("unregistered fixture purpose"),
            };
            let ctx = CoseContext::with_binding(purpose, &binding).expect("context");
            let reencoded = match fields[1] {
                "hybrid44" => {
                    let env = HybridEnvelope44::decode(&wire).expect("decode 44");
                    env.verify_bytes(ctx, &ed_bytes, &ml)
                        .expect("independent 44 signature");
                    env.encode().expect("encode 44")
                }
                "hybrid65" => {
                    let env = HybridEnvelope65::decode(&wire).expect("decode 65");
                    env.verify_bytes(ctx, &ed_bytes, &ml)
                        .expect("independent 65 signature");
                    env.encode().expect("encode 65")
                }
                "sign1" => {
                    let env = Ed25519Envelope::decode(&wire).expect("decode sign1");
                    env.verify(ctx, &ed).expect("independent Sign1 signature");
                    env.encode().expect("encode sign1")
                }
                _ => panic!("unregistered fixture scheme"),
            };
            assert_eq!(reencoded, wire, "{}", fields[0]);
            count += 1;
        }
        assert_eq!(count, 6, "missing {producer} fixtures");
    }
}

#[test]
fn payload_tampering_and_legacy_payload_signatures_fail() {
    let (pk, sk) = derive_keyset_from_seed([69; 32]);
    let mut env = sample();
    env.payload[0] ^= 1;
    assert!(matches!(
        env.verify(CosePurpose::MemberVc, &pk.ed25519, &pk.mldsa),
        Err(EnvelopeError::Verify(HybridVerifyError::BothFailed))
    ));
    let mut env = sample();
    env.signature =
        prudent_core::crypto::hybrid::sign_hybrid_44(&sk.ed25519, &sk.mldsa, &env.payload);
    assert!(env
        .verify(CosePurpose::MemberVc, &pk.ed25519, &pk.mldsa)
        .is_err());
}

#[test]
fn trusted_decode_budget_and_global_payload_cap() {
    use prudent_core::codec::cose::{MAX_COSE_ENVELOPE_BYTES, MAX_COSE_PAYLOAD_BYTES};
    let (_, sk) = derive_keyset_from_seed([69; 32]);
    let env = Ed25519Envelope::sign(
        vec![0; 1024 * 1024],
        CosePurpose::DisasterBatch,
        &sk.ed25519,
    )
    .expect("large artifact");
    let wire = env.encode().expect("encode");
    assert!(Ed25519Envelope::decode(&wire).is_err());
    assert!(Ed25519Envelope::decode_with_limit(&wire, wire.len() - 1).is_err());
    Ed25519Envelope::decode_with_limit(&wire, wire.len()).expect("explicit receiver budget");
    assert!(Ed25519Envelope::sign(
        vec![0; MAX_COSE_PAYLOAD_BYTES + 1],
        CosePurpose::DisasterBatch,
        &sk.ed25519
    )
    .is_err());
    assert!(
        HybridEnvelope44::decode_with_limit(&vec![0; MAX_COSE_ENVELOPE_BYTES + 1], usize::MAX)
            .is_err()
    );
}

const PURPOSES: [CosePurpose; 31] = {
    use CosePurpose::*;
    [
        Oid4vciProof,
        DeviceAddition,
        DeviceRotation,
        ReaffirmationChallenge,
        MemberVc,
        XSiteTrust,
        FederationGroup,
        CapabilityDelta,
        Reaffirmation,
        OfflineOffer,
        MeshcorePsk,
        StatusBucket,
        StatusSnapshot,
        StatusMutation,
        DidDocument,
        DisasterOfficerSet,
        DisasterLogEntry,
        DisasterBatch,
        RootAnnouncement,
        PeerAdvertisement,
        BootstrapList,
        L2BootNonce,
        L2GroupEpoch,
        L2PairwiseInit,
        L2PairwiseResponse,
        TlsKeyDelegation,
        NebulaWithdrawals,
        NebulaHostKey,
        SiteRootSuccessor,
        SiteRootPredecessor,
        SiteRootRecovery,
    ]
};

#[test]
fn all_registered_purposes_have_distinct_authenticated_contexts() {
    let (pk, sk) = derive_keyset_from_seed([69; 32]);
    for purpose in PURPOSES {
        let env =
            Ed25519Envelope::sign(b"same payload".to_vec(), purpose, &sk.ed25519).expect("sign");
        for expected in PURPOSES {
            assert_eq!(
                env.verify(expected, &pk.ed25519).is_ok(),
                purpose == expected
            );
        }
    }
}

#[test]
fn every_purpose_matches_independent_standard_inputs_and_envelope_bytes() {
    use ml_dsa::Keypair as _;
    let inputs = include_str!("../../../spec/vectors/cose/purpose-inputs.tsv");
    let locked = include_str!("../../../spec/vectors/cose/purpose-envelope-digests.tsv");
    let ed = ed25519_dalek::SigningKey::from_bytes(&[0x91; 32]);
    let ml = ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(&[0x92; 32].into());
    let mut witnessed = std::collections::HashSet::new();
    let mut want = locked.lines().filter(|line| !line.starts_with('#'));
    for row in inputs.lines().filter(|line| !line.starts_with('#')) {
        let fields: Vec<_> = row.split('\t').collect();
        let [label, profile, binding_name, binding, want_ed, want_ml] = fields.as_slice() else {
            panic!("invalid COSE purpose witness row {row}");
        };
        let case = format!("{label}/{binding_name}");
        let purpose = PURPOSES
            .iter()
            .copied()
            .find(|purpose| purpose.label() == label.as_bytes())
            .expect("registered purpose");
        assert!(
            witnessed.insert((*label, *binding_name)),
            "duplicate {case}"
        );
        let binding = if *binding == "-" {
            Vec::new()
        } else {
            hex::decode(binding).unwrap()
        };
        let context = CoseContext::with_binding(purpose, &binding).unwrap();
        let mut changed_binding = binding.clone();
        changed_binding.push(0);
        let wrong = CoseContext::with_binding(purpose, &changed_binding).unwrap();
        let aad = context.external_aad();
        let payload = b"public COSE purpose witness\0\xff".to_vec();
        let wire = match *profile {
            "sign1" => {
                assert_eq!(*want_ml, "-", "{case}");
                let env = Ed25519Envelope::sign(payload, context, &ed).unwrap();
                let wire = env.encode().unwrap();
                let cose = CoseSign1::from_slice(&wire).unwrap();
                assert_eq!(hex::encode(cose.tbs_data(&aad)), *want_ed, "{case}");
                let reparsed = Ed25519Envelope::decode(&wire).unwrap();
                reparsed.verify(context, &ed.verifying_key()).unwrap();
                assert!(
                    reparsed.verify(wrong, &ed.verifying_key()).is_err(),
                    "{case}"
                );
                wire
            }
            "hybrid44" => {
                let env = HybridEnvelope44::sign(payload, context, &ed, &ml).unwrap();
                let wire = env.encode().unwrap();
                let cose = CoseSign::from_slice(&wire).unwrap();
                assert_eq!(
                    hex::encode(cose.tbs_data(&aad, &cose.signatures[0])),
                    *want_ed,
                    "{case}"
                );
                assert_eq!(
                    hex::encode(cose.tbs_data(&aad, &cose.signatures[1])),
                    *want_ml,
                    "{case}"
                );
                let reparsed = HybridEnvelope44::decode(&wire).unwrap();
                reparsed
                    .verify(context, &ed.verifying_key(), &ml.verifying_key())
                    .unwrap();
                assert!(
                    reparsed
                        .verify(wrong, &ed.verifying_key(), &ml.verifying_key())
                        .is_err(),
                    "{case}"
                );
                wire
            }
            _ => panic!("unknown COSE profile {profile}"),
        };
        let got = format!(
            "{label}\t{binding_name}\t{}",
            hex::encode(Sha256::digest(wire))
        );
        assert_eq!(Some(got.as_str()), want.next(), "{case}");
    }
    assert!(want.next().is_none(), "additional envelope digests");
    for purpose in PURPOSES {
        let label = std::str::from_utf8(purpose.label()).unwrap();
        assert!(
            witnessed.iter().any(|(witness, _)| *witness == label),
            "missing {label}"
        );
    }
}

#[test]
fn admission_audience_matches_the_shared_external_aad_vectors() {
    use prudent_core::credentials::AdmissionAudience;

    let vectors = include_str!("../../../spec/vectors/cose/admission-audience.tsv");
    let mut checked = 0;
    for line in vectors.lines().filter(|line| !line.starts_with('#')) {
        let fields: Vec<_> = line.split('\t').collect();
        let [label, audience, aad] = fields.as_slice() else {
            panic!("invalid audience fixture");
        };
        let purpose = match *label {
            "member-vc" => CosePurpose::MemberVc,
            "x-site-trust" => CosePurpose::XSiteTrust,
            "federation-group" => CosePurpose::FederationGroup,
            "capability-delta" => CosePurpose::CapabilityDelta,
            _ => panic!("invalid audience fixture purpose"),
        };
        let audience =
            AdmissionAudience::new(hex::decode(audience).unwrap().try_into().unwrap()).unwrap();
        assert_eq!(
            audience.context(purpose).external_aad(),
            hex::decode(aad).unwrap()
        );
        checked += 1;
    }
    assert_eq!(checked, 8);
}

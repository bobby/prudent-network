//! One-off generator for the locked prudent-l2 control-frame
//! conformance vectors (Phase L2.0 per ADR-0084, `PROTOCOLS.md §9.5`).
//!
//! Use the strict RFC COSE signing/verification API with the operation-selected
//! expected purpose/context (PROTOCOLS §3.1 / ADR-0090).
//!
//! Deterministic — re-running on a clean tree produces byte-identical
//! files. KEM ciphertexts are REAL `hybrid_kem` encapsulations under
//! fixed entropy so the exact 1120-byte wire shape is exercised; the
//! epoch envelope's AEAD fields are deterministic fill (the DEK wrap is
//! keyed agent-side state, not wire shape — same posture as the
//! ADR-0078 `GroupFrame` vectors).
//!
//! The packed DATA frame (`PROTOCOLS.md §9.2`) deliberately has no
//! vectors here: it is not CBOR, and its round-trip is owned by the
//! `prudent-l2` crate's codec unit tests (the ADR-0048
//! `datagram.cddl` carve-out precedent).

use std::fs;
use std::path::Path;

use prudent_core::crypto::hybrid_kem;
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes};
use prudent_core::l2::{
    BootNonceAnnouncement, GroupEpochEnvelope, MacAddr, PairwiseInit, PairwiseResp,
};

const FIXTURE_GROUP: [u8; 16] = [0x4C; 16];
const T0: u64 = 1_700_000_000_000;

/// Initiator identities (also the epoch-envelope recipients).
const MEMBER_SEEDS: [[u8; 32]; 3] = [[0xD0; 32], [0xD1; 32], [0xD2; 32]];
/// The responder identity for all pairwise vectors.
const RESPONDER_SEED: [u8; 32] = [0xDA; 32];
/// Boot-nonce announcers.
const BOOT_SEEDS: [[u8; 32]; 2] = [[0xD8; 32], [0xD9; 32]];
/// The single distributor (PROTOCOLS.md §9.6) for the epoch envelopes.
const DISTRIBUTOR_SEED: [u8; 32] = [0xDB; 32];

fn member_mac(i: u8) -> MacAddr {
    // Locally-administered unicast MACs, one per fixture identity.
    MacAddr([0x02, 0x00, 0x5E, 0x10, 0x00, i])
}

/// Static hybrid-KEM public key from a member keyset:
/// `x25519_pk(32) ‖ mlkem_ek(1184)` (PROTOCOLS.md §9.3).
fn static_hybrid_pk(kb: &KeySetBytes) -> Vec<u8> {
    let pk = hybrid_kem::hybrid_public_key(&kb.x25519, &kb.mlkem);
    assert_eq!(pk.len(), hybrid_kem::PUBLIC_KEY_LEN);
    pk
}

fn main() {
    let positive_dir = Path::new("spec/vectors/l2/positive");
    let negative_dir = Path::new("spec/vectors/l2/negative");
    fs::create_dir_all(positive_dir).expect("mkdir positive");
    fs::create_dir_all(negative_dir).expect("mkdir negative");

    write_positive_pairwise_inits(positive_dir);
    write_positive_pairwise_resps(positive_dir);
    write_positive_boot_nonces(positive_dir);
    write_positive_group_epoch_envelopes(positive_dir);
    write_negative_vectors(negative_dir);

    println!("\nGenerated l2 conformance vectors under spec/vectors/l2/");
}

fn sample_init(i: usize) -> PairwiseInit {
    let (init_ks, _) = derive_keyset_from_seed(MEMBER_SEEDS[i]);
    let (resp_ks, _) = derive_keyset_from_seed(RESPONDER_SEED);
    // Fresh ephemeral hybrid keypair per fixture, derived from a pinned ikm.
    let eph = hybrid_kem::derive_keypair(format!("l2-vector-eph-{i}").as_bytes()).expect("derive");
    PairwiseInit {
        init_id: [0x10 + i as u8; 16],
        initiator_thumbprint: init_ks.thumbprint().0,
        responder_thumbprint: resp_ks.thumbprint().0,
        initiator_mac: member_mac(i as u8 + 1),
        eph_kem_pub: {
            let mut pk = Box::new([0u8; hybrid_kem::PUBLIC_KEY_LEN]);
            pk.copy_from_slice(&eph.public[..]);
            pk
        },
        issued_at_ms: T0 + i as u64 * 1_000,
    }
}

fn write_positive_pairwise_inits(dir: &Path) {
    for (i, seed) in MEMBER_SEEDS.iter().enumerate() {
        let (_, init_sks) = derive_keyset_from_seed(*seed);
        let msg = sample_init(i);
        let payload = msg.encode_payload();

        let sig = prudent_core::codec::cose::HybridEnvelope44::sign(
            payload.to_vec(),
            PairwiseInit::signing_context(&FIXTURE_GROUP),
            &init_sks.ed25519,
            &init_sks.mldsa,
        )
        .expect("COSE payload must fit the profile")
        .signature;
        let bytes = msg.encode_to_envelope(sig).encode().expect("encode env");
        write_bytes(dir, &format!("pairwise-init-{:03}.cbor", i + 1), &bytes);
    }
}

fn write_positive_pairwise_resps(dir: &Path) {
    let (_, resp_sks) = derive_keyset_from_seed(RESPONDER_SEED);
    for (i, seed) in MEMBER_SEEDS.iter().enumerate() {
        let (init_ks, _) = derive_keyset_from_seed(*seed);
        let init_kb: KeySetBytes = (&init_ks).into();
        let init_msg = sample_init(i);

        // Real encapsulations under pinned entropy: one to the init
        // message's ephemeral key, one to the initiator's static keys.
        let (_ss_e, ct_eph) = hybrid_kem::encapsulate(
            init_msg.eph_kem_pub.as_slice(),
            &[0x20 + i as u8; 32],
            &[0x30 + i as u8; 32],
        )
        .expect("encap eph");
        let (_ss_s, ct_static) = hybrid_kem::encapsulate(
            &static_hybrid_pk(&init_kb),
            &[0x40 + i as u8; 32],
            &[0x50 + i as u8; 32],
        )
        .expect("encap static");

        let msg = PairwiseResp {
            init_id: [0x10 + i as u8; 16],
            kem_ct_eph: ct_eph,
            kem_ct_static: ct_static,
            responder_mac: member_mac(0x0A),
            issued_at_ms: T0 + i as u64 * 1_000 + 500,
        };
        let payload = msg.encode_payload();

        let sig = prudent_core::codec::cose::HybridEnvelope44::sign(
            payload.to_vec(),
            PairwiseResp::signing_context(&FIXTURE_GROUP),
            &resp_sks.ed25519,
            &resp_sks.mldsa,
        )
        .expect("COSE payload must fit the profile")
        .signature;
        let bytes = msg.encode_to_envelope(sig).encode().expect("encode env");
        write_bytes(dir, &format!("pairwise-resp-{:03}.cbor", i + 1), &bytes);
    }
}

fn write_positive_boot_nonces(dir: &Path) {
    for (i, seed) in BOOT_SEEDS.iter().enumerate() {
        let (ks, sks) = derive_keyset_from_seed(*seed);
        let msg = BootNonceAnnouncement {
            sender_thumbprint: ks.thumbprint().0,
            src_mac: member_mac(0x20 + i as u8),
            boot_nonce: [0xB0 + i as u8; 8],
            issued_at_ms: T0 + i as u64 * 60_000,
        };
        let payload = msg.encode_payload();

        let sig = prudent_core::codec::cose::HybridEnvelope44::sign(
            payload.to_vec(),
            BootNonceAnnouncement::signing_context(&FIXTURE_GROUP),
            &sks.ed25519,
            &sks.mldsa,
        )
        .expect("COSE payload must fit the profile")
        .signature;
        let bytes = msg.encode_to_envelope(sig).encode().expect("encode env");
        write_bytes(dir, &format!("boot-nonce-{:03}.cbor", i + 1), &bytes);
    }
}

fn write_positive_group_epoch_envelopes(dir: &Path) {
    let (dist_ks, dist_sks) = derive_keyset_from_seed(DISTRIBUTOR_SEED);
    for (i, seed) in MEMBER_SEEDS.iter().enumerate() {
        let (recip_ks, _) = derive_keyset_from_seed(*seed);
        let recip_kb: KeySetBytes = (&recip_ks).into();
        let (_ss, kem_ct) = hybrid_kem::encapsulate(
            &static_hybrid_pk(&recip_kb),
            &[0x60 + i as u8; 32],
            &[0x70 + i as u8; 32],
        )
        .expect("encap recipient");

        let msg = GroupEpochEnvelope {
            generation: 2,
            // Fixture 3 sits at the u16 boundary so the decode-side
            // range check's accept path is frozen in a vector.
            epoch: if i == 2 { u16::MAX } else { 3 + i as u16 },
            distributor_thumbprint: dist_ks.thumbprint().0,
            recipient_thumbprint: recip_ks.thumbprint().0,
            kem_ciphertext: kem_ct,
            // Deterministic fill: the DEK wrap is keyed agent-side
            // state; what's frozen here is the envelope framing.
            aead_ciphertext: [0xDD; 48],
            aead_nonce: [0xEE; 12],
            issued_at_ms: T0 + i as u64 * 2_000,
        };
        let payload = msg.encode_payload();

        let sig = prudent_core::codec::cose::HybridEnvelope44::sign(
            payload.to_vec(),
            GroupEpochEnvelope::signing_context(&FIXTURE_GROUP),
            &dist_sks.ed25519,
            &dist_sks.mldsa,
        )
        .expect("COSE payload must fit the profile")
        .signature;
        let bytes = msg.encode_to_envelope(sig).encode().expect("encode env");
        write_bytes(
            dir,
            &format!("group-epoch-envelope-{:03}.cbor", i + 1),
            &bytes,
        );
    }
}

fn write_negative_vectors(dir: &Path) {
    use coset::CborSerializable;
    use dcbor::{Map, CBOR};

    fn payload_map(bytes: &[u8]) -> Map {
        match CBOR::try_from_data(bytes).expect("decode").into_case() {
            dcbor::CBORCase::Map(m) => m,
            _ => panic!("not a map"),
        }
    }

    fn insert_raw_bytes(map: &mut Map, key: &str, bytes: &[u8]) {
        map.insert(key.to_string(), dcbor::ByteString::from(bytes));
    }

    // 1. stripping-pairwise-init: the ML-DSA signature entry removed
    //    from an otherwise-valid envelope (L4 — single-entry COSE_Sign
    //    must be rejected at decode, before any crypto).
    {
        let (_, sks) = derive_keyset_from_seed(MEMBER_SEEDS[0]);
        let msg = sample_init(0);
        let payload = msg.encode_payload();

        let sig = prudent_core::codec::cose::HybridEnvelope44::sign(
            payload.to_vec(),
            PairwiseInit::signing_context(&FIXTURE_GROUP),
            &sks.ed25519,
            &sks.mldsa,
        )
        .expect("COSE payload must fit the profile")
        .signature;
        let mut cs = coset::CoseSign::from_slice(
            &prudent_core::codec::cose::HybridEnvelope44 {
                payload: payload.clone(),
                signature: sig.clone(),
            }
            .encode()
            .expect("encode valid baseline"),
        )
        .expect("parse for mutation");
        cs.signatures.pop();
        write_bytes(
            dir,
            "stripping-pairwise-init-001.cbor",
            &cs.to_vec().expect("serialize"),
        );
    }

    // 2. stripping-epoch-envelope: same L4 case for the group-DEK
    //    envelope (the artifact an attacker most wants to forge).
    {
        let (dist_ks, dist_sks) = derive_keyset_from_seed(DISTRIBUTOR_SEED);
        let (recip_ks, _) = derive_keyset_from_seed(MEMBER_SEEDS[0]);
        let msg = GroupEpochEnvelope {
            generation: 2,
            epoch: 3,
            distributor_thumbprint: dist_ks.thumbprint().0,
            recipient_thumbprint: recip_ks.thumbprint().0,
            kem_ciphertext: Box::new([0xC3; hybrid_kem::CIPHERTEXT_LEN]),
            aead_ciphertext: [0xDD; 48],
            aead_nonce: [0xEE; 12],
            issued_at_ms: T0,
        };
        let payload = msg.encode_payload();

        let sig = prudent_core::codec::cose::HybridEnvelope44::sign(
            payload.to_vec(),
            GroupEpochEnvelope::signing_context(&FIXTURE_GROUP),
            &dist_sks.ed25519,
            &dist_sks.mldsa,
        )
        .expect("COSE payload must fit the profile")
        .signature;
        let mut cs = coset::CoseSign::from_slice(
            &prudent_core::codec::cose::HybridEnvelope44 {
                payload: payload.clone(),
                signature: sig.clone(),
            }
            .encode()
            .expect("encode valid baseline"),
        )
        .expect("parse for mutation");
        cs.signatures.remove(0);
        write_bytes(
            dir,
            "stripping-epoch-envelope-001.cbor",
            &cs.to_vec().expect("serialize"),
        );
    }

    // 3. cross-tag-replay: a byte-valid l2_pairwise_init payload inside
    //    an envelope whose hybrid signature was computed under the
    //    PAIRWISE-RESP domain tag. Decodes fine; signature verification
    //    against the init signing input MUST fail (L25 — the tag, not
    //    the CBOR "type" field, is the primary replay defense).
    {
        let (_, sks) = derive_keyset_from_seed(MEMBER_SEEDS[0]);
        let msg = sample_init(0);
        let payload = msg.encode_payload();

        let sig = prudent_core::codec::cose::HybridEnvelope44::sign(
            payload.to_vec(),
            PairwiseResp::signing_context(&FIXTURE_GROUP),
            &sks.ed25519,
            &sks.mldsa,
        )
        .expect("COSE payload must fit the profile")
        .signature;
        let bytes = msg.encode_to_envelope(sig).encode().expect("encode env");
        write_bytes(dir, "cross-tag-replay-001.cbor", &bytes);
    }

    // 4. noncanonical-pairwise-init: the canonical payload with the
    //    `"v": 1` value re-encoded as the two-byte form `0x18 0x01` —
    //    valid CBOR, invalid dCBOR (shortest-form rule). The strict-
    //    subset decoder (L2) must reject.
    {
        let payload = sample_init(0).encode_payload();
        // Canonical bytes open with the map header, then the shortest
        // key `"v"` (0x61 0x76) and its value 0x01.
        let pat = [0x61, 0x76, 0x01];
        let pos = payload
            .windows(3)
            .position(|w| w == pat)
            .expect("canonical \"v\": 1 pattern present");
        let mut bytes = Vec::with_capacity(payload.len() + 1);
        bytes.extend_from_slice(&payload[..pos + 2]);
        bytes.push(0x18); // uint8-encoded 1 — non-shortest form
        bytes.push(0x01);
        bytes.extend_from_slice(&payload[pos + 3..]);
        write_bytes(dir, "noncanonical-pairwise-init-001.cbor", &bytes);
    }

    // 5. wrong-kem-ct-len-pairwise-resp: kem_ct_static one byte short.
    {
        let mut map = payload_map(&{
            let (init_ks, _) = derive_keyset_from_seed(MEMBER_SEEDS[0]);
            let init_kb: KeySetBytes = (&init_ks).into();
            let (_ss, ct) =
                hybrid_kem::encapsulate(&static_hybrid_pk(&init_kb), &[0x40; 32], &[0x50; 32])
                    .expect("encap");
            PairwiseResp {
                init_id: [0x10; 16],
                kem_ct_eph: ct.clone(),
                kem_ct_static: ct,
                responder_mac: member_mac(0x0A),
                issued_at_ms: T0,
            }
            .encode_payload()
        });
        insert_raw_bytes(
            &mut map,
            "kem_ct_static",
            &[0u8; hybrid_kem::CIPHERTEXT_LEN - 1],
        );
        write_bytes(
            dir,
            "wrong-kem-ct-len-pairwise-resp-001.cbor",
            &CBOR::from(map).to_cbor_data(),
        );
    }

    // 6. wrong-mac-len-boot-nonce: src_mac is 7 bytes.
    {
        let (ks, _) = derive_keyset_from_seed(BOOT_SEEDS[0]);
        let mut map = payload_map(
            &BootNonceAnnouncement {
                sender_thumbprint: ks.thumbprint().0,
                src_mac: member_mac(0x20),
                boot_nonce: [0xB0; 8],
                issued_at_ms: T0,
            }
            .encode_payload(),
        );
        insert_raw_bytes(&mut map, "src_mac", &[0u8; 7]);
        write_bytes(
            dir,
            "wrong-mac-len-boot-nonce-001.cbor",
            &CBOR::from(map).to_cbor_data(),
        );
    }

    fn sample_epoch_payload() -> Vec<u8> {
        let (dist_ks, _) = derive_keyset_from_seed(DISTRIBUTOR_SEED);
        let (recip_ks, _) = derive_keyset_from_seed(MEMBER_SEEDS[0]);
        GroupEpochEnvelope {
            generation: 2,
            epoch: 3,
            distributor_thumbprint: dist_ks.thumbprint().0,
            recipient_thumbprint: recip_ks.thumbprint().0,
            kem_ciphertext: Box::new([0xC3; hybrid_kem::CIPHERTEXT_LEN]),
            aead_ciphertext: [0xDD; 48],
            aead_nonce: [0xEE; 12],
            issued_at_ms: T0,
        }
        .encode_payload()
    }

    // 7. wrong-nonce-len-epoch-envelope: aead_nonce is 13 bytes.
    {
        let mut map = payload_map(&sample_epoch_payload());
        insert_raw_bytes(&mut map, "aead_nonce", &[0u8; 13]);
        write_bytes(
            dir,
            "wrong-nonce-len-epoch-envelope-001.cbor",
            &CBOR::from(map).to_cbor_data(),
        );
    }

    // 8. epoch-out-of-range: epoch = 70000 (> u16::MAX). Wire shape is
    //    uint; the decoder's range check must reject (PROTOCOLS §9.6 —
    //    never modular comparison).
    {
        let mut map = payload_map(&sample_epoch_payload());
        map.insert("epoch", 70_000u64);
        write_bytes(
            dir,
            "epoch-out-of-range-001.cbor",
            &CBOR::from(map).to_cbor_data(),
        );
    }

    // 9. wrong-version: `"v": 2` on an otherwise-valid epoch envelope.
    {
        let mut map = payload_map(&sample_epoch_payload());
        map.insert("v", 2u64);
        write_bytes(
            dir,
            "wrong-version-001.cbor",
            &CBOR::from(map).to_cbor_data(),
        );
    }
}

fn write_bytes(dir: &Path, name: &str, bytes: &[u8]) {
    let path = dir.join(name);
    fs::write(&path, bytes).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
    println!("wrote {} ({} bytes)", path.display(), bytes.len());
}

//! One-off generator for the locked routing conformance vectors
//! (Phase 2B.0 per ADR-0041).
//!
//! Writes positive vectors to `spec/vectors/routing/positive/` and
//! negative vectors to `spec/vectors/routing/negative/`. Three wire
//! types: `tree_coordinate` (5 positives), `root_announcement` (5),
//! `peer_advertisement` (5). Negatives are 3: wrong-type-discriminator
//! (root sent under peer type), depth-cap-exceeded (path > MAX_TREE_DEPTH),
//! wrong-port (port number > u16::MAX).
//!
//! Use the strict RFC COSE signing/verification API with the operation-selected
//! expected purpose/context (PROTOCOLS §3.1 / ADR-0090).

use std::fs;
use std::path::Path;

use prudent_core::address::Ipv6Prefix;
use prudent_core::address::{derive_address_rfc4193, NetworkGid};
use prudent_core::codec::cose::HybridEnvelope44;
use prudent_core::identity::PubkeyThumbprint;
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes};
use prudent_core::routing::group::GroupFrame;
use prudent_core::routing::{PeerAdvertisement, RootAnnouncement, TreeCoordinate};

const T0: u64 = 1_700_000_000_000;

const TREE_COORD_SEEDS: [[u8; 32]; 5] =
    [[0xA0; 32], [0xA1; 32], [0xA2; 32], [0xA3; 32], [0xA4; 32]];

const ROOT_SEEDS: [[u8; 32]; 5] = [[0xB0; 32], [0xB1; 32], [0xB2; 32], [0xB3; 32], [0xB4; 32]];

const PEER_SEEDS: [[u8; 32]; 5] = [[0xC0; 32], [0xC1; 32], [0xC2; 32], [0xC3; 32], [0xC4; 32]];

fn main() {
    let positive_dir = Path::new("spec/vectors/routing/positive");
    let negative_dir = Path::new("spec/vectors/routing/negative");
    fs::create_dir_all(positive_dir).expect("mkdir positive");
    fs::create_dir_all(negative_dir).expect("mkdir negative");

    write_positive_tree_coordinates(positive_dir);
    write_positive_root_announcements(positive_dir);
    write_positive_peer_advertisements(positive_dir);
    write_positive_group_frames(positive_dir);
    write_negative_vectors(negative_dir);

    println!("\nGenerated routing conformance vectors under spec/vectors/routing/");
}

fn write_positive_tree_coordinates(dir: &Path) {
    let paths: [Vec<u16>; 5] = [
        vec![],                       // root coordinate
        vec![3],                      // depth 1
        vec![3, 1, 4],                // depth 3
        vec![1, 2, 3, 4, 5, 6, 7, 8], // depth 8
        (0..32u16).collect(),         // at MAX_TREE_DEPTH boundary
    ];
    for (i, seed) in TREE_COORD_SEEDS.iter().enumerate() {
        let (root_ks, _) = derive_keyset_from_seed(*seed);
        let tc = TreeCoordinate {
            root_pubkey_thumbprint: root_ks.thumbprint().0,
            root_sequence: (i + 1) as u64,
            path: paths[i].clone(),
        };
        let bytes = tc.encode_payload();
        write_bytes(dir, &format!("tree-coordinate-{:03}.cbor", i + 1), &bytes);
    }
}

fn write_positive_root_announcements(dir: &Path) {
    for (i, seed) in ROOT_SEEDS.iter().enumerate() {
        let (root_ks, root_sks) = derive_keyset_from_seed(*seed);
        let kb: KeySetBytes = (&root_ks).into();
        let ra = RootAnnouncement {
            root_pubkey_thumbprint: root_ks.thumbprint().0,
            root_keyset: kb,
            root_sequence: (i + 1) as u64,
            announced_at: T0 + (i as u64) * 1000,
            epoch_id: [0xE0 + i as u8; 16],
        };
        let payload = ra.encode_payload();

        let sig = prudent_core::codec::cose::HybridEnvelope44::sign(
            payload.to_vec(),
            prudent_core::codec::CosePurpose::RootAnnouncement,
            &root_sks.ed25519,
            &root_sks.mldsa,
        )
        .expect("COSE payload must fit the profile")
        .signature;
        let env = HybridEnvelope44 {
            payload,
            signature: sig,
        };
        let bytes = env.encode().expect("encode envelope");
        write_bytes(dir, &format!("root-announcement-{:03}.cbor", i + 1), &bytes);
    }
}

fn write_positive_peer_advertisements(dir: &Path) {
    // Fixed network GID + root pubkey across all PA fixtures so they
    // could plausibly belong to the same tree.
    let gid = NetworkGid::new([0xFE, 0xED, 0xC0, 0xDE, 0x42]);
    let (root_ks, _) = derive_keyset_from_seed([0xB0; 32]);
    let root_thumb = root_ks.thumbprint().0;
    for (i, seed) in PEER_SEEDS.iter().enumerate() {
        let (node_ks, node_sks) = derive_keyset_from_seed(*seed);
        let kb: KeySetBytes = (&node_ks).into();
        let addr = derive_address_rfc4193(gid, &kb).expect("derive");
        let pa = PeerAdvertisement {
            node_pubkey_thumbprint: node_ks.thumbprint().0,
            node_keyset: kb,
            node_address: addr,
            tree_coord: TreeCoordinate {
                root_pubkey_thumbprint: root_thumb,
                root_sequence: 1,
                path: (0..(i as u16) + 1).collect(),
            },
            neighbor_count: (i + 3) as u32,
            uptime_ms: 60_000 * (i + 1) as u64,
            advertised_at: T0 + (i as u64) * 30_000,
            // ADR-0077: the five baseline positive vectors are all
            // non-gateway; the gateway=true positive lives in the
            // dedicated `peer-advertisement-gateway-001` vector below.
            is_gateway: false,
            // M5: baseline positives federate no prefixes (empty array).
            // The federation positive lives in `peer-advertisement-federated-001`.
            federated_prefixes: Vec::new(),
        };
        let payload = pa.encode_payload();

        let sig = prudent_core::codec::cose::HybridEnvelope44::sign(
            payload.to_vec(),
            prudent_core::codec::CosePurpose::PeerAdvertisement,
            &node_sks.ed25519,
            &node_sks.mldsa,
        )
        .expect("COSE payload must fit the profile")
        .signature;
        let env = HybridEnvelope44 {
            payload,
            signature: sig,
        };
        let bytes = env.encode().expect("encode envelope");
        write_bytes(
            dir,
            &format!("peer-advertisement-{:03}.cbor", i + 1),
            &bytes,
        );
    }

    // ADR-0077: a positive vector carrying `is_gateway = true`. Reuses
    // peer seed [0] but flips the gateway flag so the conformance
    // harness exercises decode + signature-verify of a gateway advert.
    {
        let (node_ks, node_sks) = derive_keyset_from_seed(PEER_SEEDS[0]);
        let kb: KeySetBytes = (&node_ks).into();
        let addr = derive_address_rfc4193(gid, &kb).expect("derive");
        let pa = PeerAdvertisement {
            node_pubkey_thumbprint: node_ks.thumbprint().0,
            node_keyset: kb,
            node_address: addr,
            tree_coord: TreeCoordinate {
                root_pubkey_thumbprint: root_thumb,
                root_sequence: 1,
                path: vec![1],
            },
            neighbor_count: 3,
            uptime_ms: 60_000,
            advertised_at: T0,
            is_gateway: true,
            federated_prefixes: Vec::new(),
        };
        let payload = pa.encode_payload();

        let sig = prudent_core::codec::cose::HybridEnvelope44::sign(
            payload.to_vec(),
            prudent_core::codec::CosePurpose::PeerAdvertisement,
            &node_sks.ed25519,
            &node_sks.mldsa,
        )
        .expect("COSE payload must fit the profile")
        .signature;
        let env = HybridEnvelope44 {
            payload,
            signature: sig,
        };
        let bytes = env.encode().expect("encode envelope");
        write_bytes(dir, "peer-advertisement-gateway-001.cbor", &bytes);
    }

    // M5: a positive vector carrying scoped `federated_prefixes` (a peer-Site
    // /48 ULA + the Yggdrasil 0200::/7 range; the latter is wire-valid but
    // routing-inert in v1, which is exactly why it belongs in a wire vector —
    // decoders must accept it even though ADR-0082 bounds routing to
    // fc00::/7) with is_gateway = false — the
    // federation-only node shape. Exercises decode + canonical-prefix + hybrid
    // signature verify of a federation advert.
    {
        let (node_ks, node_sks) = derive_keyset_from_seed(PEER_SEEDS[1]);
        let kb: KeySetBytes = (&node_ks).into();
        let addr = derive_address_rfc4193(gid, &kb).expect("derive");
        let mut site = [0u8; 16];
        site[..6].copy_from_slice(&[0xfd, 0xAB, 0xCD, 0xEF, 0x00, 0x02]);
        let mut ygg = [0u8; 16];
        ygg[0] = 0x02;
        let pa = PeerAdvertisement {
            node_pubkey_thumbprint: node_ks.thumbprint().0,
            node_keyset: kb,
            node_address: addr,
            tree_coord: TreeCoordinate {
                root_pubkey_thumbprint: root_thumb,
                root_sequence: 1,
                path: vec![2],
            },
            neighbor_count: 4,
            uptime_ms: 120_000,
            advertised_at: T0,
            is_gateway: false,
            federated_prefixes: vec![
                Ipv6Prefix::new(site, 48).expect("canonical /48"),
                Ipv6Prefix::new(ygg, 7).expect("canonical /7"),
            ],
        };
        let payload = pa.encode_payload();

        let sig = prudent_core::codec::cose::HybridEnvelope44::sign(
            payload.to_vec(),
            prudent_core::codec::CosePurpose::PeerAdvertisement,
            &node_sks.ed25519,
            &node_sks.mldsa,
        )
        .expect("COSE payload must fit the profile")
        .signature;
        let env = HybridEnvelope44 {
            payload,
            signature: sig,
        };
        let bytes = env.encode().expect("encode envelope");
        write_bytes(dir, "peer-advertisement-federated-001.cbor", &bytes);
    }
}

/// ADR-0078 `GroupFrame` positive vectors — three instances exercising an
/// empty member_set_ref with small ciphertext, a non-empty member_set_ref with
/// mid-size ciphertext, and a beyond-u32 epoch with a large member_set_ref plus
/// an MLS-message-sized ciphertext. The MLS ciphertext is opaque to the wire
/// type, so the bytes are deterministic fill — what's frozen is the envelope
/// framing, not any keyed payload.
fn write_positive_group_frames(dir: &Path) {
    let frames = [
        GroupFrame {
            group_id: [0x6D; 32],
            epoch: 0,
            sender_thumbprint: PubkeyThumbprint([0xA0; 32]),
            member_set_ref: vec![],
            ciphertext: vec![0x99; 64],
        },
        GroupFrame {
            group_id: [0x6E; 32],
            epoch: 7,
            sender_thumbprint: PubkeyThumbprint([0xA1; 32]),
            member_set_ref: vec![0xC0, 0xFF, 0xEE],
            ciphertext: vec![0x42; 512],
        },
        GroupFrame {
            group_id: [0x6F; 32],
            // 2^32: exercises a `uint` epoch that does not fit in u32.
            epoch: 4_294_967_296,
            sender_thumbprint: PubkeyThumbprint([0xA2; 32]),
            member_set_ref: vec![0x01; 128],
            ciphertext: vec![0x7F; 1500],
        },
    ];
    for (i, f) in frames.iter().enumerate() {
        let bytes = f.encode();
        write_bytes(dir, &format!("group-frame-{:03}.cbor", i + 1), &bytes);
    }
}

fn write_negative_vectors(dir: &Path) {
    use dcbor::{ByteString, Map, CBOR};

    // wrong-type-discriminator: a RootAnnouncement-shaped payload
    // labelled "peer_advertisement" instead of "root_announcement".
    {
        let (root_ks, _) = derive_keyset_from_seed([0xDD; 32]);
        let kb: KeySetBytes = (&root_ks).into();
        let ra = RootAnnouncement {
            root_pubkey_thumbprint: root_ks.thumbprint().0,
            root_keyset: kb,
            root_sequence: 1,
            announced_at: T0,
            epoch_id: [0xEE; 16],
        };
        let bytes = ra.encode_payload();
        // Decode → mutate type field → re-encode.
        let mut decoded_map = match CBOR::try_from_data(&bytes).expect("decode").into_case() {
            dcbor::CBORCase::Map(m) => m,
            _ => panic!("not a map"),
        };
        decoded_map.insert("type", "peer_advertisement".to_string());
        let bytes_mut = CBOR::from(decoded_map).to_cbor_data();
        write_bytes(dir, "wrong-type-discriminator-001.cbor", &bytes_mut);
    }

    // depth-cap-exceeded: TreeCoordinate with a path of length
    // MAX_TREE_DEPTH + 1.
    {
        let tc = TreeCoordinate {
            root_pubkey_thumbprint: [0xAA; 32],
            root_sequence: 1,
            path: (0..33u16).collect(), // MAX_TREE_DEPTH = 32 → 33 entries overshoots
        };
        let bytes = tc.encode_payload();
        write_bytes(dir, "depth-cap-exceeded-001.cbor", &bytes);
    }

    // wrong-port: TreeCoordinate with a path entry > u16::MAX.
    {
        let mut map = Map::new();
        map.insert("v", 1u64);
        map.insert(
            "root_pubkey_thumbprint",
            ByteString::from([0xCCu8; 32].as_slice()),
        );
        map.insert("root_sequence", 1u64);
        map.insert("path", vec![70_000u64]);
        let bytes = CBOR::from(map).to_cbor_data();
        write_bytes(dir, "wrong-port-001.cbor", &bytes);
    }

    // keyset-mldsa-wrong-len: a RootAnnouncement payload whose
    // `root_keyset.mldsa` field is the right shape (bstr) but the
    // wrong length — 1311 bytes instead of MLDSA44_PUBKEY_LEN=1312.
    // Exercises the L7 per-field cap inside the keyset decoder + the
    // promoted top-level `RoutingWireError::KeysetFieldWrongLen`
    // discriminator (commit 003b8a2 follow-up).
    {
        let (root_ks, _) = derive_keyset_from_seed([0xDD; 32]);
        let kb: KeySetBytes = (&root_ks).into();
        let ra = RootAnnouncement {
            root_pubkey_thumbprint: root_ks.thumbprint().0,
            root_keyset: kb,
            root_sequence: 1,
            announced_at: T0,
            epoch_id: [0x11; 16],
        };
        let bytes = ra.encode_payload();
        // Surgically truncate the `mldsa` field inside the encoded
        // payload by re-decoding, replacing the field, and re-encoding.
        let mut map = match CBOR::try_from_data(&bytes).expect("decode").into_case() {
            dcbor::CBORCase::Map(m) => m,
            _ => panic!("not a map"),
        };
        // Replace root_keyset.mldsa with one-byte-short payload.
        let ks_cbor = map
            .get::<&str, CBOR>("root_keyset")
            .expect("keyset present");
        let mut ks_map = match ks_cbor.into_case() {
            dcbor::CBORCase::Map(m) => m,
            _ => panic!("keyset not a map"),
        };
        // Short by 1 byte.
        let short_mldsa = vec![0u8; 1311];
        ks_map.insert("mldsa", ByteString::from(short_mldsa.as_slice()));
        map.insert("root_keyset", CBOR::from(ks_map));
        let bytes_mut = CBOR::from(map).to_cbor_data();
        write_bytes(dir, "keyset-mldsa-wrong-len-001.cbor", &bytes_mut);
    }

    // ADR-0077: peer_advertisement-missing-is_gateway — a valid
    // peer_advertisement payload with the required `is_gateway` field
    // removed. The decoder must reject with the discriminated
    // `MissingField("is_gateway")` (L11), never silently default to
    // non-gateway. Built by encoding a real advert, decoding to a map,
    // and copying every field EXCEPT is_gateway into a fresh map.
    {
        let gid = NetworkGid::new([0xFE, 0xED, 0xC0, 0xDE, 0x42]);
        let (node_ks, _) = derive_keyset_from_seed(PEER_SEEDS[0]);
        let kb: KeySetBytes = (&node_ks).into();
        let addr = derive_address_rfc4193(gid, &kb).expect("derive");
        let pa = PeerAdvertisement {
            node_pubkey_thumbprint: node_ks.thumbprint().0,
            node_keyset: kb,
            node_address: addr,
            tree_coord: TreeCoordinate {
                root_pubkey_thumbprint: [0xB0; 32],
                root_sequence: 1,
                path: vec![1],
            },
            neighbor_count: 3,
            uptime_ms: 60_000,
            advertised_at: T0,
            is_gateway: true,
            federated_prefixes: Vec::new(),
        };
        let src = match CBOR::try_from_data(pa.encode_payload())
            .expect("decode")
            .into_case()
        {
            dcbor::CBORCase::Map(m) => m,
            _ => panic!("not a map"),
        };
        // Copy every field EXCEPT is_gateway (and federated_prefixes too, so the
        // vector predates both required fields); the decoder extracts is_gateway
        // first, so it must still fail on `MissingField("is_gateway")`.
        let mut out = Map::new();
        for key in [
            "v",
            "type",
            "node_pubkey_thumbprint",
            "node_keyset",
            "node_address",
            "tree_coord",
            "neighbor_count",
            "uptime_ms",
            "advertised_at",
        ] {
            let v = src.get::<&str, CBOR>(key).expect("field present");
            out.insert(key.to_string(), v);
        }
        let bytes = CBOR::from(out).to_cbor_data();
        write_bytes(
            dir,
            "peer-advertisement-missing-is_gateway-001.cbor",
            &bytes,
        );
    }

    // M5: peer_advertisement-missing-federated_prefixes — a valid advert with
    // is_gateway PRESENT but the required `federated_prefixes` array removed.
    // The decoder must reject with `MissingField("federated_prefixes")` (L11) —
    // proving the M5 field is required, never defaulted to "no federation".
    {
        let gid = NetworkGid::new([0xFE, 0xED, 0xC0, 0xDE, 0x42]);
        let (node_ks, _) = derive_keyset_from_seed(PEER_SEEDS[0]);
        let kb: KeySetBytes = (&node_ks).into();
        let addr = derive_address_rfc4193(gid, &kb).expect("derive");
        let pa = PeerAdvertisement {
            node_pubkey_thumbprint: node_ks.thumbprint().0,
            node_keyset: kb,
            node_address: addr,
            tree_coord: TreeCoordinate {
                root_pubkey_thumbprint: [0xB0; 32],
                root_sequence: 1,
                path: vec![1],
            },
            neighbor_count: 3,
            uptime_ms: 60_000,
            advertised_at: T0,
            is_gateway: false,
            federated_prefixes: Vec::new(),
        };
        let src = match CBOR::try_from_data(pa.encode_payload())
            .expect("decode")
            .into_case()
        {
            dcbor::CBORCase::Map(m) => m,
            _ => panic!("not a map"),
        };
        // Copy every field EXCEPT federated_prefixes (is_gateway IS present, so
        // the decoder gets past it and fails on federated_prefixes).
        let mut out = Map::new();
        for key in [
            "v",
            "type",
            "node_pubkey_thumbprint",
            "node_keyset",
            "node_address",
            "tree_coord",
            "neighbor_count",
            "uptime_ms",
            "advertised_at",
            "is_gateway",
        ] {
            let v = src.get::<&str, CBOR>(key).expect("field present");
            out.insert(key.to_string(), v);
        }
        let bytes = CBOR::from(out).to_cbor_data();
        write_bytes(
            dir,
            "peer-advertisement-missing-federated_prefixes-001.cbor",
            &bytes,
        );
    }

    // ADR-0078: group-frame-wrong-type — a valid GroupFrame payload whose
    // `type` discriminator is mislabelled. The decoder must reject with
    // `WrongTypeDiscriminator { expected: "group_frame", .. }`.
    {
        let f = GroupFrame {
            group_id: [0x6D; 32],
            epoch: 1,
            sender_thumbprint: PubkeyThumbprint([0xA0; 32]),
            member_set_ref: vec![],
            ciphertext: vec![0x99; 32],
        };
        let mut map = match CBOR::try_from_data(f.encode()).expect("decode").into_case() {
            dcbor::CBORCase::Map(m) => m,
            _ => panic!("not a map"),
        };
        map.insert("type", "not_a_group_frame".to_string());
        let bytes = CBOR::from(map).to_cbor_data();
        write_bytes(dir, "group-frame-wrong-type-001.cbor", &bytes);
    }
}

fn write_bytes(dir: &Path, name: &str, bytes: &[u8]) {
    let path = dir.join(name);
    fs::write(&path, bytes).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
    println!("wrote {} ({} bytes)", path.display(), bytes.len());
}

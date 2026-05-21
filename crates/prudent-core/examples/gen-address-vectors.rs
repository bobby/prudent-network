//! One-off generator for the locked address conformance vectors
//! (Phase 2A.0 per ADR-0039).
//!
//! Runs as a standalone binary:
//!
//! ```bash
//! cargo run --example gen-address-vectors -p prudent-core
//! ```
//!
//! Writes positive vectors to `spec/vectors/address/positive/` and
//! negative vectors to `spec/vectors/address/negative/`. Each vector
//! is a dCBOR map carrying `(seed, mode-params, expected_address)`
//! so the conformance harness can re-derive deterministically and
//! check byte-equality.
//!
//! All inputs are pinned `const` values; re-running the generator on
//! a clean tree produces byte-identical files.

use std::fs;
use std::path::Path;

use dcbor::{ByteString, Map, CBOR};
use prudent_core::address::{
    derive_address_orchidv2, derive_address_rfc4193, NetworkGid, OrchidContextId,
};
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes};

const RFC4193_SEEDS: [[u8; 32]; 5] = [[0xA0; 32], [0xA1; 32], [0xA2; 32], [0xA3; 32], [0xA4; 32]];

const RFC4193_GIDS: [[u8; 5]; 5] = [
    [0xCA, 0xFE, 0xBA, 0xBE, 0x01],
    [0xCA, 0xFE, 0xBA, 0xBE, 0x02],
    [0xDE, 0xAD, 0xBE, 0xEF, 0x03],
    [0x11, 0x22, 0x33, 0x44, 0x55],
    [0xFE, 0xED, 0xC0, 0xDE, 0x99],
];

const ORCHIDV2_SEEDS: [[u8; 32]; 5] = [[0xB0; 32], [0xB1; 32], [0xB2; 32], [0xB3; 32], [0xB4; 32]];

const ORCHIDV2_CONTEXT_IDS: [[u8; 16]; 5] =
    [[0xC1; 16], [0xC2; 16], [0xC3; 16], [0xC4; 16], [0xC5; 16]];

fn main() {
    let positive_dir = Path::new("spec/vectors/address/positive");
    let negative_dir = Path::new("spec/vectors/address/negative");
    fs::create_dir_all(positive_dir).expect("mkdir positive");
    fs::create_dir_all(negative_dir).expect("mkdir negative");

    write_positive_rfc4193(positive_dir);
    write_positive_orchidv2(positive_dir);
    write_negative_vectors(negative_dir);

    println!("\nGenerated address conformance vectors under spec/vectors/address/");
}

fn write_positive_rfc4193(dir: &Path) {
    for (i, (seed, gid_bytes)) in RFC4193_SEEDS.iter().zip(RFC4193_GIDS.iter()).enumerate() {
        let (typed, _) = derive_keyset_from_seed(*seed);
        let ks: KeySetBytes = (&typed).into();
        let gid = NetworkGid::new(*gid_bytes);
        let addr = derive_address_rfc4193(gid, &ks).expect("derive");
        let mut map = Map::new();
        map.insert("v", 1u64);
        map.insert("mode", "rfc4193".to_string());
        map.insert("seed", ByteString::from(seed.as_slice()));
        map.insert("gid", ByteString::from(gid_bytes.as_slice()));
        map.insert(
            "expected_address",
            ByteString::from(addr.as_bytes().as_slice()),
        );
        write_vector(dir, &format!("rfc4193-{:03}.cbor", i + 1), map);
    }
}

fn write_positive_orchidv2(dir: &Path) {
    for (i, (seed, cid_bytes)) in ORCHIDV2_SEEDS
        .iter()
        .zip(ORCHIDV2_CONTEXT_IDS.iter())
        .enumerate()
    {
        let (typed, _) = derive_keyset_from_seed(*seed);
        let ks: KeySetBytes = (&typed).into();
        let cid = OrchidContextId::new(*cid_bytes);
        let addr = derive_address_orchidv2(cid, &ks).expect("derive");
        let mut map = Map::new();
        map.insert("v", 1u64);
        map.insert("mode", "orchidv2".to_string());
        map.insert("seed", ByteString::from(seed.as_slice()));
        map.insert("context_id", ByteString::from(cid_bytes.as_slice()));
        map.insert(
            "expected_address",
            ByteString::from(addr.as_bytes().as_slice()),
        );
        write_vector(dir, &format!("orchidv2-{:03}.cbor", i + 1), map);
    }
}

fn write_negative_vectors(dir: &Path) {
    // wrong-keyset: locked address claims to belong to seed A but is
    // actually derived from seed B. Harness asserts:
    //
    //   1. derived(seed=A) != expected_address  (wrong-keyset rejected)
    //   2. derived(seed=wrong_seed=B) == expected_address  (fixture is
    //      provably "correct for some other specific keyset", not just
    //      "anything that doesn't match A"). The `wrong_seed` field is
    //      carried by the fixture so the harness can pin both halves
    //      without hardcoding B.
    {
        let (typed_a, _) = derive_keyset_from_seed([0xA0; 32]);
        let ks_a: KeySetBytes = (&typed_a).into();
        let (typed_b, _) = derive_keyset_from_seed([0xB0; 32]);
        let ks_b: KeySetBytes = (&typed_b).into();
        let gid = NetworkGid::new(RFC4193_GIDS[0]);
        let _ = ks_a; // seed embedded in vector is A
        let addr_b = derive_address_rfc4193(gid, &ks_b).expect("derive");
        let mut map = Map::new();
        map.insert("v", 1u64);
        map.insert("mode", "rfc4193".to_string());
        map.insert("scenario", "wrong-keyset".to_string());
        map.insert("seed", ByteString::from([0xA0; 32].as_slice()));
        map.insert("wrong_seed", ByteString::from([0xB0; 32].as_slice()));
        map.insert("gid", ByteString::from(RFC4193_GIDS[0].as_slice()));
        // expected_address is from seed B even though seed says A —
        // the harness must REJECT (derived != claimed) AND ACCEPT
        // (derive(wrong_seed) == claimed).
        map.insert(
            "expected_address",
            ByteString::from(addr_b.as_bytes().as_slice()),
        );
        write_vector(dir, "wrong-keyset-001.cbor", map);
    }

    // wrong-gid: locked address derived from a different GID than
    // the vector's `gid` field.
    {
        let (typed, _) = derive_keyset_from_seed(RFC4193_SEEDS[0]);
        let ks: KeySetBytes = (&typed).into();
        let claimed_gid = NetworkGid::new(RFC4193_GIDS[0]);
        let used_gid = NetworkGid::new(RFC4193_GIDS[1]);
        let addr = derive_address_rfc4193(used_gid, &ks).expect("derive");
        let mut map = Map::new();
        map.insert("v", 1u64);
        map.insert("mode", "rfc4193".to_string());
        map.insert("scenario", "wrong-gid".to_string());
        map.insert("seed", ByteString::from(RFC4193_SEEDS[0].as_slice()));
        map.insert("gid", ByteString::from(claimed_gid.as_bytes().as_slice()));
        map.insert(
            "expected_address",
            ByteString::from(addr.as_bytes().as_slice()),
        );
        write_vector(dir, "wrong-gid-001.cbor", map);
    }

    // wrong-context-id: locked ORCHIDv2 address derived from a
    // different Context ID than the vector's `context_id` field.
    {
        let (typed, _) = derive_keyset_from_seed(ORCHIDV2_SEEDS[0]);
        let ks: KeySetBytes = (&typed).into();
        let claimed_cid = OrchidContextId::new(ORCHIDV2_CONTEXT_IDS[0]);
        let used_cid = OrchidContextId::new(ORCHIDV2_CONTEXT_IDS[1]);
        let addr = derive_address_orchidv2(used_cid, &ks).expect("derive");
        let mut map = Map::new();
        map.insert("v", 1u64);
        map.insert("mode", "orchidv2".to_string());
        map.insert("scenario", "wrong-context-id".to_string());
        map.insert("seed", ByteString::from(ORCHIDV2_SEEDS[0].as_slice()));
        map.insert(
            "context_id",
            ByteString::from(claimed_cid.as_bytes().as_slice()),
        );
        map.insert(
            "expected_address",
            ByteString::from(addr.as_bytes().as_slice()),
        );
        write_vector(dir, "wrong-context-id-001.cbor", map);
    }
}

fn write_vector(dir: &Path, name: &str, map: Map) {
    let cbor: CBOR = map.into();
    let bytes = cbor.to_cbor_data();
    let path = dir.join(name);
    fs::write(&path, &bytes).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
    println!("wrote {} ({} bytes)", path.display(), bytes.len());
}

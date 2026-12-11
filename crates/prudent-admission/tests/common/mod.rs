//! Shared fixtures for the Phase 1C agent end-to-end tests.
//!
//! Each agent's `*_e2e.rs` test file exercises the same poller →
//! agent pipeline with the same in-memory status provider, so the
//! bucket / view / bitstring helpers are identical. Centralising
//! them here prevents fixture drift as 1C.3 (MeshCore) and 1C.4
//! (Tor) land their own e2e suites.
//!
//! Included via `mod common;` from each `tests/<agent>_e2e.rs` file;
//! cargo wires `tests/common/mod.rs` as a non-test sibling module
//! per the standard integration-test pattern.

#![allow(dead_code)] // Each e2e file uses only a subset of these helpers.

use std::io::Write;

use flate2::write::GzEncoder;
use flate2::Compression;
use prudent_admission::agents::MemberView;
use prudent_core::capability::ScopeSet;
use prudent_core::credentials::{DidUri, StatusListRef};
use prudent_core::identity::{KeySetBytes, PubkeyThumbprint};
use prudent_core::status_list::StatusListBucket;

/// Build a gzipped bitstring with the given total size + revoked
/// indices set to 1. Mirrors the wire shape the verifier consumes
/// per `ADMISSION.md §7.2`.
pub fn gzip_bitstring(size: u32, revoked: &[u32]) -> Vec<u8> {
    let bytes_needed = (size as usize).div_ceil(8);
    let mut bits = vec![0u8; bytes_needed];
    for idx in revoked {
        let byte = (*idx / 8) as usize;
        let bit_in_byte = 7 - (*idx % 8) as u8;
        bits[byte] |= 1 << bit_in_byte;
    }
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&bits).expect("encode");
    enc.finish().expect("gzip finalise")
}

/// Construct an `(url, StatusListBucket)` pair the
/// `InMemoryStatusProvider` consumes.
pub fn bucket(url: &str, revoked: &[u32]) -> (String, StatusListBucket) {
    (
        url.to_string(),
        StatusListBucket {
            bucket: 0,
            bucket_url: url.to_string(),
            issuer_did: DidUri::new("did:web:site.example").unwrap(),
            size: 1024,
            frozen: false,
            issued_at: 1_700_000_000_000,
            valid_until: (1_700_000_000_000) + prudent_core::status_list::MAX_BUCKET_VALIDITY_MS,
            generation: 0,
            bitstring: gzip_bitstring(1024, revoked),
        },
    )
}

/// Construct a synthetic `MemberView` with the given thumbprint
/// seed byte, capability scopes, and bucket index. All four pubkeys
/// in `subject_keys` are filled from `thumb` so tests can predict
/// the hex encodings deterministically.
pub fn view(thumb: u8, caps: &[&str], idx: u32) -> MemberView {
    MemberView {
        vc_id: [thumb; 16],
        issuer: DidUri::new("did:web:site.example").unwrap(),
        subject_pubkey_thumbprint: PubkeyThumbprint([thumb; 32]),
        subject_keys: KeySetBytes {
            ed25519: [thumb; 32],
            mldsa: vec![thumb; 1312],
            x25519: [thumb ^ 0xFF; 32],
            mlkem: vec![thumb; 1184],
        },
        capabilities: ScopeSet::from_strings(caps.iter().map(|s| (*s).to_string())).unwrap(),
        valid_until: 1_900_000_000_000,
        status_list_ref: StatusListRef::new("https://site.example/status/0.cbor", 0, idx).unwrap(),
    }
}

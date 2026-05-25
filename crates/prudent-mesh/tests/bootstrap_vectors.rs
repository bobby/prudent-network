//! Locked-vector loader test for `SignedBootstrapList` (ADR-0064 close-out).
//!
//! Loads `spec/vectors/bootstrap/positive/signed-bootstrap-list-001.cbor`
//! produced by `crates/prudent-mesh/examples/gen-bootstrap-vectors.rs`
//! and asserts:
//!
//! 1. `SignedBootstrapList::decode` succeeds.
//! 2. Re-encoding produces the exact on-disk bytes (L5).
//! 3. The inner `BootstrapList::decode(envelope.payload)` reproduces
//!    the fixture (typed-layer canonicality, L1 + L2).
//! 4. The bootstrap envelope's hybrid signature verifies against the
//!    signer's derived pubkeys using `bootstrap_list_signing_input` —
//!    locks the L25 signing-input contract that the future Go-side
//!    implementation must match.
//!
//! The admission-Verifier 8-step pipeline on the `signer_credential`
//! field is NOT exercised here; the placeholder credential in the
//! vector is deliberately not a real MemberVC. End-to-end Verifier
//! coverage lives in `bootstrap_signature.rs`.

use std::path::PathBuf;

use prudent_core::address::NetworkGid;
use prudent_core::crypto::hybrid::verify_hybrid_44_bytes;
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes, PubkeyThumbprint};
use prudent_mesh::bootstrap::sign::sign_bootstrap_list;
use prudent_mesh::bootstrap::types::{bootstrap_list_signing_input, SignedBootstrapList};
use prudent_mesh::bootstrap::{BootstrapList, BootstrapPeer};

/// Mirrors `prudent_conformance::loader::workspace_root` so this test
/// doesn't add a dev-dep on `prudent-conformance` (which would create
/// a cycle once Phase 1E pulls the bootstrap vector into the
/// language-agnostic harness).
fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root is two parents above CARGO_MANIFEST_DIR")
        .to_path_buf()
}

fn vector_path() -> PathBuf {
    workspace_root().join("spec/vectors/bootstrap/positive/signed-bootstrap-list-001.cbor")
}

/// Fixture values — MUST match the constants in
/// `crates/prudent-mesh/examples/gen-bootstrap-vectors.rs`. Drift between
/// generator and test fails the round-trip assertion, which is exactly
/// the L5 lock the vector enforces.
const SIGNER_SEED: [u8; 32] = [0x64; 32];
const PEER_THUMBPRINT: [u8; 32] = [0xB0; 32];
const NETWORK_GID: [u8; 5] = [0x64, 0x64, 0x64, 0x64, 0x64];
const VALID_FROM: u64 = 1_700_000_000_000;
const VALID_UNTIL: u64 = 1_900_000_000_000;

fn fixture_inner_list() -> BootstrapList {
    BootstrapList {
        version: 1,
        network_gid: NetworkGid::new(NETWORK_GID),
        valid_from: VALID_FROM,
        valid_until: VALID_UNTIL,
        peers: vec![BootstrapPeer {
            thumbprint: PubkeyThumbprint(PEER_THUMBPRINT),
            addresses: vec!["192.0.2.1:4242".parse().unwrap()],
            comment: Some("locked-vector-fixture-peer".to_string()),
        }],
    }
}

#[test]
fn locked_signed_bootstrap_list_001_decodes() {
    let bytes = std::fs::read(vector_path()).expect(
        "vector spec/vectors/bootstrap/positive/signed-bootstrap-list-001.cbor must exist; \
         regenerate with: cargo run --example gen-bootstrap-vectors -p prudent-mesh",
    );

    let decoded = SignedBootstrapList::decode(&bytes).expect("SignedBootstrapList::decode");
    assert_eq!(decoded.version, 1);
    // Placeholder signer credential — non-empty payload + all-zero sig.
    assert!(!decoded.signer_credential.payload.is_empty());
    assert_eq!(decoded.signer_credential.signature.ed25519, [0u8; 64]);
    assert_eq!(decoded.signer_credential.signature.mldsa, vec![0u8; 2420]);
    assert!(decoded.chain.is_empty());
}

#[test]
fn locked_signed_bootstrap_list_001_round_trips_byte_identical() {
    // L5: re-encoding the decoded value must produce the exact on-disk
    // bytes. Encoder drift in either direction (Rust or Go, eventually)
    // breaks this gate.
    let bytes = std::fs::read(vector_path()).expect("vector must exist");
    let decoded = SignedBootstrapList::decode(&bytes).expect("decode");
    let re_encoded = decoded.encode().expect("encode");
    assert_eq!(
        re_encoded, bytes,
        "SignedBootstrapList round-trip is not byte-identical — encoder drift"
    );
}

#[test]
fn locked_signed_bootstrap_list_001_inner_payload_matches_fixture() {
    let bytes = std::fs::read(vector_path()).expect("vector must exist");
    let decoded = SignedBootstrapList::decode(&bytes).expect("decode");
    let inner = BootstrapList::decode(&decoded.envelope.payload).expect("inner decode");
    assert_eq!(inner, fixture_inner_list());
}

#[test]
fn locked_signed_bootstrap_list_001_signature_verifies_against_signer_pubkeys() {
    // L25 contract: the signature is over
    // `bootstrap_list_signing_input(envelope.payload)`, computed against
    // the signer's hybrid keypair. The Go side must reproduce the same
    // signing input to verify.
    let bytes = std::fs::read(vector_path()).expect("vector must exist");
    let decoded = SignedBootstrapList::decode(&bytes).expect("decode");

    let (signer_typed, _signer_secrets) = derive_keyset_from_seed(SIGNER_SEED);
    let signer_keys: KeySetBytes = (&signer_typed).into();

    let signing_input = bootstrap_list_signing_input(&decoded.envelope.payload);
    verify_hybrid_44_bytes(
        &signer_keys.ed25519,
        &signer_keys.mldsa,
        &signing_input,
        &decoded.envelope.signature,
    )
    .expect("envelope signature verifies against derived signer pubkeys");
}

/// L5 regeneration guard — if the generator is re-run and produces
/// different bytes than what's on disk, this test fails. Sister of the
/// `locked_signed_bootstrap_list_001_round_trips_byte_identical` test;
/// that one catches *encoder* drift, this one catches drift in the
/// generator's inputs or in the deterministic signing pipeline.
#[test]
fn locked_signed_bootstrap_list_001_matches_generator_output() {
    let bytes = std::fs::read(vector_path()).expect("vector must exist");

    let (_typed, signer_secrets) = derive_keyset_from_seed(SIGNER_SEED);
    let signer_credential = prudent_core::codec::cose::HybridEnvelope44 {
        payload: b"placeholder-signer-member-vc-bytes".to_vec(),
        signature: prudent_core::crypto::hybrid::HybridSignature44 {
            ed25519: [0u8; 64],
            mldsa: vec![0u8; 2420],
        },
    };
    let regenerated = sign_bootstrap_list(
        &fixture_inner_list(),
        &signer_secrets,
        signer_credential,
        vec![],
    )
    .expect("regenerate sign");
    let regenerated_bytes = regenerated.encode().expect("re-encode");

    assert_eq!(
        regenerated_bytes, bytes,
        "regenerated bytes diverge from the locked vector — either the deterministic signing path \
         or the dCBOR encoding drifted. Fix the drift; do NOT re-pin the vector without an ADR action."
    );
}

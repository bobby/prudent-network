//! One-off generator for the locked `SignedBootstrapList` conformance
//! vector (ADR-0064 close-out).
//!
//! Runs as a standalone binary (not part of the `prudent-mesh` library):
//!
//! ```bash
//! cargo run --example gen-bootstrap-vectors -p prudent-mesh
//! ```
//!
//! Writes one positive vector to `spec/vectors/bootstrap/positive/`.
//! The bytes are checked in verbatim and serve as the byte-equality
//! gate (L5); re-running the generator on the same seeds must produce
//! identical bytes. Phase 1E (Go reference impl) will load the same
//! file from disk and decode through its own `SignedBootstrapList`
//! implementation, asserting byte-equality.
//!
//! All seeds are pinned `const` values below so the output is
//! reproducible across machines and toolchain versions. The
//! `derive_keyset_from_seed` four-keygen pipeline + `sign_hybrid_44`
//! are deterministic by design.
//!
//! # Scope of this first vector
//!
//! The bootstrap envelope's hybrid signature in this vector is
//! cryptographically real (verifiable against the signer's derived
//! pubkeys + the L25 signing input). The `signer_credential` field
//! is a placeholder hybrid envelope shape — well-formed bytes with
//! all-zero signature — because exercising the full admission-Verifier
//! path against the signer credential needs a trusted-root setup that
//! the bootstrap loader test does not need.
//!
//! - **What this vector locks (L5):** the dCBOR encoding of the
//!   `SignedBootstrapList` wrapper + the inner `BootstrapList` payload
//!   + the L25 signing-input contract that signer and verifier share
//!     (`bootstrap_list_signing_input`).
//! - **What it does NOT lock:** the admission-Verifier 8-step pipeline
//!   on the signer credential — that's covered by
//!   `crates/prudent-mesh/tests/bootstrap_signature.rs` which already
//!   tests every negative path (revoked signer, missing capability,
//!   expired, wrong network GID, stripped signature) end-to-end.
//!
//! Future vectors that exercise the full Verifier path can be added
//! alongside this one as `signed-bootstrap-list-002.cbor` etc.

use std::fs;
use std::path::Path;

use prudent_core::address::NetworkGid;
use prudent_core::codec::cose::HybridEnvelope44;
use prudent_core::crypto::hybrid::HybridSignature44;
use prudent_core::identity::{derive_keyset_from_seed, PubkeyThumbprint};
use prudent_mesh::bootstrap::sign::sign_bootstrap_list;
use prudent_mesh::bootstrap::{BootstrapList, BootstrapPeer};

/// Pinned signer seed. Changing this changes the vector bytes.
const SIGNER_SEED: [u8; 32] = [0x64; 32]; // 0x64 == 'd' for ADR-0064

/// Pinned peer thumbprint inside the fixture `BootstrapList`.
const PEER_THUMBPRINT: [u8; 32] = [0xB0; 32];

/// Pinned network GID.
const NETWORK_GID: [u8; 5] = [0x64, 0x64, 0x64, 0x64, 0x64];

/// Pinned validity window. Both values are absolute epoch ms.
const VALID_FROM: u64 = 1_700_000_000_000;
const VALID_UNTIL: u64 = 1_900_000_000_000;

fn main() {
    let positive_dir = Path::new("spec/vectors/bootstrap/positive");
    fs::create_dir_all(positive_dir).expect("mkdir positive");

    // --- signer keys (deterministic from SIGNER_SEED) -----------------
    let (_signer_typed, signer_secrets) = derive_keyset_from_seed(SIGNER_SEED);

    // --- placeholder signer_credential envelope -----------------------
    // Well-formed `HybridEnvelope44` shape but all-zero signature. The
    // bootstrap loader test does NOT verify this envelope through the
    // admission Verifier; it only asserts the outer wrapper round-trips
    // byte-identically. Full Verifier-path coverage lives in
    // `tests/bootstrap_signature.rs`.
    let signer_credential = HybridEnvelope44 {
        payload: b"placeholder-signer-member-vc-bytes".to_vec(),
        signature: HybridSignature44 {
            ed25519: [0u8; 64],
            mldsa: vec![0u8; 2420],
        },
    };

    // --- inner BootstrapList ------------------------------------------
    let payload = BootstrapList {
        version: 1,
        network_gid: NetworkGid::new(NETWORK_GID),
        valid_from: VALID_FROM,
        valid_until: VALID_UNTIL,
        peers: vec![BootstrapPeer {
            thumbprint: PubkeyThumbprint(PEER_THUMBPRINT),
            addresses: vec!["192.0.2.1:4242".parse().expect("valid socket addr")],
            comment: Some("locked-vector-fixture-peer".to_string()),
        }],
    };

    // --- sign + wrap --------------------------------------------------
    let signed =
        sign_bootstrap_list(&payload, &signer_secrets, signer_credential, vec![]).expect("sign ok");

    let bytes = signed.encode().expect("encode signed-bootstrap-list");
    write_bytes(positive_dir, "signed-bootstrap-list-001.cbor", &bytes);

    println!("Generated 1 positive vector under spec/vectors/bootstrap/");
}

fn write_bytes(dir: &Path, name: &str, bytes: &[u8]) {
    let path = dir.join(name);
    fs::write(&path, bytes).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
    println!("wrote {} ({} bytes)", path.display(), bytes.len());
}

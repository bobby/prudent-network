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
//! The fixture constants and the inner-`BootstrapList` /
//! placeholder-credential constructors live in
//! `prudent_mesh::bootstrap::test_fixtures` so the generator here and
//! the loader test in `tests/bootstrap_vectors.rs` share a single
//! source of truth. The `derive_keyset_from_seed` four-keygen pipeline
//! + `sign_hybrid_44` are deterministic by design.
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

use prudent_core::identity::derive_keyset_from_seed;
use prudent_mesh::bootstrap::sign::sign_bootstrap_list;
use prudent_mesh::bootstrap::test_fixtures::{
    fixture_inner_list, fixture_signer_credential, FIXTURE_SIGNER_SEED,
};

fn main() {
    let positive_dir = Path::new("spec/vectors/bootstrap/positive");
    fs::create_dir_all(positive_dir).expect("mkdir positive");

    // Signer keys are deterministic from FIXTURE_SIGNER_SEED.
    let (_signer_typed, signer_secrets) = derive_keyset_from_seed(FIXTURE_SIGNER_SEED);

    let signed = sign_bootstrap_list(
        &fixture_inner_list(),
        &signer_secrets,
        fixture_signer_credential(),
        vec![],
    )
    .expect("sign ok");

    let bytes = signed.encode().expect("encode signed-bootstrap-list");
    write_bytes(positive_dir, "signed-bootstrap-list-001.cbor", &bytes);

    println!("Generated 1 positive vector under spec/vectors/bootstrap/");
}

fn write_bytes(dir: &Path, name: &str, bytes: &[u8]) {
    let path = dir.join(name);
    fs::write(&path, bytes).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
    println!("wrote {} ({} bytes)", path.display(), bytes.len());
}

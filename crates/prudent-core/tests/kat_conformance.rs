//! Phase-0.E KAT conformance gate (L5).
//!
//! Two property bundles, each gated by deterministic byte equality:
//!
//! 1. **Ed25519 RFC 8032 §7.1 TEST 1** — the canonical (sk, pk, msg, sig)
//!    tuple. Pinned as `pub const` hex literals so a porter who changes
//!    the signing path fails this test before any sim runs. Deterministic
//!    Ed25519 means signature byte-equality is straightforward.
//!
//! 2. **ML-DSA-44 + ML-KEM-768 byte interop with the `pqcrypto-*`
//!    oracle** (PQClean FFI). Two implementations sharing one wire
//!    format: `prudent-core` (Rust Crypto's `ml-dsa` / `ml-kem`) signs
//!    / encapsulates, `pqcrypto-mldsa` / `pqcrypto-mlkem` verifies /
//!    decapsulates the same bytes. If the FIPS 204 / FIPS 203
//!    encodings drift between implementations, this fires.
//!
//! Per DEPENDENCIES.md §4, the `pqcrypto-*` crates were scheduled to
//! land in `prudent-conformance` when that crate exists. ADR-0004 §"KAT
//! oracle strategy" activates them in `prudent-core` dev-deps now so
//! the Phase-0.E exit gate is enforceable; the migration to
//! `prudent-conformance` is tracked in ROADMAP §4.3.
//!
//! # Why not seed-keygen byte equality on pqcrypto?
//!
//! `pqcrypto-mldsa::keypair()` and `pqcrypto-mlkem::keypair()` use
//! internal randomness — there is no seeded-keygen surface. The
//! property we actually need is **byte-format interop**: if
//! `prudent-core` produces a signature, the oracle must accept it (and
//! vice versa). That's what these tests assert. A seeded-keygen
//! cross-impl byte-equality test (where both implementations derive
//! the same key from the same seed and produce byte-identical
//! signatures) waits for `prudent-conformance` to land NIST ACVP
//! vectors as the source of truth.

#![cfg(feature = "crypto")]

use prudent_core::crypto::primitives::{
    mlkem768_decapsulate, sign_ed25519, sign_mldsa44, verify_ed25519, verify_mldsa44,
    MLDSA44_SIG_LEN,
};
use prudent_core::identity::derive_keyset_from_seed;

// =====================================================================
// Ed25519 RFC 8032 §7.1 — TEST 1
// =====================================================================
//
// Per RFC 8032 §7.1 the first test vector is:
//   SECRET KEY: 9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60
//   PUBLIC KEY: d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a
//   MESSAGE:    (empty)
//   SIGNATURE:  e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155
//               5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b

const RFC8032_T1_SK: [u8; 32] = [
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
];
const RFC8032_T1_PK: [u8; 32] = [
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];
const RFC8032_T1_SIG: [u8; 64] = [
    0xe5, 0x56, 0x43, 0x00, 0xc3, 0x60, 0xac, 0x72, 0x90, 0x86, 0xe2, 0xcc, 0x80, 0x6e, 0x82, 0x8a,
    0x84, 0x87, 0x7f, 0x1e, 0xb8, 0xe5, 0xd9, 0x74, 0xd8, 0x73, 0xe0, 0x65, 0x22, 0x49, 0x01, 0x55,
    0x5f, 0xb8, 0x82, 0x15, 0x90, 0xa3, 0x3b, 0xac, 0xc6, 0x1e, 0x39, 0x70, 0x1c, 0xf9, 0xb4, 0x6b,
    0xd2, 0x5b, 0xf5, 0xf0, 0x59, 0x5b, 0xbe, 0x24, 0x65, 0x51, 0x41, 0x43, 0x8e, 0x7a, 0x10, 0x0b,
];

#[test]
fn ed25519_rfc8032_test_1_pubkey_byte_equality() {
    // Derive the verifying key from the RFC 8032 secret-key bytes and
    // confirm it matches the spec's pubkey verbatim. This guards
    // against any drift in how `ed25519-dalek` derives a verifying key
    // from a secret-key seed (RFC 8032 §5.1.5 — SHA-512 of the secret,
    // clamping, scalar multiplication).
    let sk = ed25519_dalek::SigningKey::from_bytes(&RFC8032_T1_SK);
    let pk = sk.verifying_key();
    assert_eq!(
        pk.to_bytes(),
        RFC8032_T1_PK,
        "RFC 8032 §7.1 TEST 1: derived pubkey diverged from spec"
    );
}

#[test]
fn ed25519_rfc8032_test_1_signature_byte_equality() {
    // Sign the empty message with the spec's secret key and confirm
    // the signature matches verbatim. Ed25519 is deterministic, so
    // any drift in the signing path (SHA-512 message hash, scalar
    // arithmetic, point encoding) fires this assertion.
    let sk = ed25519_dalek::SigningKey::from_bytes(&RFC8032_T1_SK);
    let sig = sign_ed25519(&sk, b"");
    assert_eq!(
        sig, RFC8032_T1_SIG,
        "RFC 8032 §7.1 TEST 1: produced signature diverged from spec"
    );
}

#[test]
fn ed25519_rfc8032_test_1_verifies() {
    // Closing the loop: the spec's signature MUST verify under the
    // spec's pubkey for the empty message.
    let pk = ed25519_dalek::VerifyingKey::from_bytes(&RFC8032_T1_PK).expect("valid pubkey");
    verify_ed25519(&pk, b"", &RFC8032_T1_SIG).expect("RFC 8032 §7.1 TEST 1 must verify");
}

// =====================================================================
// ML-DSA-44 byte interop: prudent-core signs, pqcrypto-mldsa verifies
// =====================================================================

#[test]
fn mldsa44_byte_interop_prudent_sign_pqcrypto_verify() {
    use pqcrypto_traits::sign::{DetachedSignature, PublicKey};

    // Derive a keyset via the deterministic four-keygen pipeline.
    let (ks, sks) = derive_keyset_from_seed([0xA1u8; 32]);
    let msg: &[u8] = b"prudent-core <-> pqcrypto-mldsa byte-interop test";
    // Sign with ml-dsa 0.1.0.
    let sig = sign_mldsa44(&sks.mldsa, msg);
    assert_eq!(sig.len(), MLDSA44_SIG_LEN);

    // Export prudent-core's verifying-key bytes (FIPS 204 encoded).
    use ml_dsa::EncodedVerifyingKey;
    let pk_enc: EncodedVerifyingKey<ml_dsa::MlDsa44> = ks.mldsa.encode();
    let pk_bytes: &[u8] = pk_enc.as_slice();
    assert_eq!(
        pk_bytes.len(),
        1312,
        "FIPS 204 ML-DSA-44 pubkey is 1312 bytes"
    );

    // Cross-load into pqcrypto-mldsa's PublicKey + DetachedSignature.
    let pq_pk = <pqcrypto_mldsa::mldsa44::PublicKey as PublicKey>::from_bytes(pk_bytes)
        .expect("ml-dsa pubkey bytes accepted by pqcrypto-mldsa (byte-format interop)");
    let pq_sig =
        <pqcrypto_mldsa::mldsa44::DetachedSignature as DetachedSignature>::from_bytes(&sig)
            .expect("ml-dsa sig bytes accepted by pqcrypto-mldsa (byte-format interop)");

    // Verify the cross-implementation signature.
    pqcrypto_mldsa::mldsa44::verify_detached_signature(&pq_sig, msg, &pq_pk)
        .expect("pqcrypto-mldsa must verify a signature produced by ml-dsa over the same msg");
}

#[test]
fn mldsa44_byte_interop_pqcrypto_sign_prudent_verify() {
    use ml_dsa::{EncodedVerifyingKey, KeyInit as _};
    use pqcrypto_traits::sign::{DetachedSignature as _, PublicKey as _};

    // The reverse direction: pqcrypto-mldsa signs (using its own
    // random keypair), prudent-core's `verify_mldsa44` accepts.
    let msg: &[u8] = b"reverse-direction ml-dsa-44 byte interop";
    let (pq_pk, pq_sk) = pqcrypto_mldsa::mldsa44::keypair();
    let pq_sig = pqcrypto_mldsa::mldsa44::detached_sign(msg, &pq_sk);

    // Re-encode pqcrypto's outputs as ml-dsa types.
    let pk_bytes = pq_pk.as_bytes();
    let sig_bytes = pq_sig.as_bytes();
    assert_eq!(sig_bytes.len(), MLDSA44_SIG_LEN);
    assert_eq!(
        pk_bytes.len(),
        1312,
        "FIPS 204 ML-DSA-44 pubkey is 1312 bytes"
    );

    // hybrid_array's Array<u8, N> implements TryFrom<&[u8]>; we copy
    // the bytes once and feed them to VerifyingKey::new (KeyInit).
    let pk_array = EncodedVerifyingKey::<ml_dsa::MlDsa44>::try_from(pk_bytes)
        .expect("1312 bytes copy into ml-dsa EncodedVerifyingKey");
    let ml_pk = ml_dsa::VerifyingKey::<ml_dsa::MlDsa44>::new(&pk_array);

    verify_mldsa44(&ml_pk, msg, sig_bytes).expect(
        "prudent-core must verify a signature produced by pqcrypto-mldsa over the same msg",
    );
}

// =====================================================================
// ML-KEM-768 byte interop: prudent-core EK -> pqcrypto encap -> prudent decap
// =====================================================================
//
// Strategy: prudent-core derives the keypair (deterministic, four-keygen
// pipeline). We export the EK bytes (FIPS 203 1184 bytes), load them
// into pqcrypto's PublicKey, pqcrypto encapsulates with its own
// internal randomness, and we hand the ciphertext back to prudent-core
// to decapsulate. Asserting the shared secrets match exercises:
//
// - FIPS 203 EK byte-format interop (ml-kem -> pqcrypto)
// - FIPS 203 ciphertext byte-format interop (pqcrypto -> ml-kem)
// - The decapsulation algorithm agreeing across implementations.
//
// We can't go the reverse direction (load a pqcrypto SK into ml-kem)
// because ml-kem 0.3.2 stores DK as a 64-byte seed while pqcrypto holds
// the FIPS 203 expanded 2400-byte SK — different formats, not a byte-
// interop property. The direction we test above is the one that fires
// if either side's byte encoding drifts from FIPS 203.

#[test]
fn mlkem768_byte_interop_prudent_ek_pqcrypto_encap_prudent_decap() {
    use ml_kem::KeyExport as _;
    use pqcrypto_traits::kem::{Ciphertext as _, PublicKey as _, SharedSecret as _};

    let (ks, sks) = derive_keyset_from_seed([0xC3u8; 32]);
    // Export prudent-core's EK to FIPS 203 bytes (1184 bytes).
    let ek_bytes_array = ks.mlkem.to_bytes();
    let ek_bytes: &[u8] = ek_bytes_array.as_slice();
    assert_eq!(
        ek_bytes.len(),
        1184,
        "FIPS 203 ML-KEM-768 pubkey is 1184 bytes"
    );

    // Load into pqcrypto-mlkem's PublicKey.
    let pq_pk = pqcrypto_mlkem::mlkem768::PublicKey::from_bytes(ek_bytes)
        .expect("ml-kem EK bytes accepted by pqcrypto-mlkem (FIPS 203 byte-format interop)");

    // pqcrypto encapsulates → (shared_secret, ciphertext).
    let (pq_shared, pq_ct) = pqcrypto_mlkem::mlkem768::encapsulate(&pq_pk);
    let ct_bytes = pq_ct.as_bytes();
    assert_eq!(
        ct_bytes.len(),
        1088,
        "FIPS 203 ML-KEM-768 ciphertext is 1088 bytes"
    );

    // prudent-core's DK decapsulates the pqcrypto-produced ciphertext.
    let prudent_shared = mlkem768_decapsulate(&sks.mlkem, ct_bytes)
        .expect("ml-kem must decapsulate a pqcrypto-produced ciphertext");

    assert_eq!(
        prudent_shared.as_slice(),
        pq_shared.as_bytes(),
        "shared secret must match across implementations (FIPS 203 byte-format interop)"
    );
}

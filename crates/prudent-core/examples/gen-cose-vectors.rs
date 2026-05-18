//! One-off generator for the locked COSE_Sign hybrid envelope
//! conformance vectors (Phase 0.F per ADR-0005).
//!
//! Runs as a standalone binary (not part of the `prudent-core` library):
//!
//! ```bash
//! cargo run --example gen-cose-vectors
//! # or by direct rustc invocation; see the workspace [[example]] entry
//! ```
//!
//! Writes 5 positive vectors to `spec/vectors/cose/positive/` and 5
//! negative vectors to `spec/vectors/cose/negative/`. The vectors are
//! checked in verbatim and serve as the byte-equality gate (L5);
//! re-running the generator on the same seeds must produce identical
//! bytes.
//!
//! All seeds are pinned `pub const` values below so the output is
//! reproducible across machines and toolchain versions. The
//! `derive_keyset_from_seed` four-keygen pipeline is deterministic by
//! design (see `prudent_core::identity::derive`).
//!
//! NOTE: this binary is *not* a library test. It produces files that
//! are checked into git. The `codec_cose` integration tests load the
//! files and assert behaviour against them.

use std::fs;
use std::path::Path;

use prudent_core::codec::cose::{
    build_cose_sign_for_tests, HybridEnvelope44, HybridEnvelope65, COSE_ALG_ED25519,
    COSE_ALG_HYBRID_ED25519_MLDSA44, COSE_ALG_HYBRID_ED25519_MLDSA65, COSE_ALG_MLDSA44,
    COSE_ALG_MLDSA65,
};
use prudent_core::crypto::hybrid::{sign_hybrid_44, sign_hybrid_65};
use prudent_core::identity::derive_keyset_from_seed;

/// Pinned seeds. Changing any of these changes the corresponding
/// vector bytes; the L5 lock-in is that this never happens without
/// an ADR action.
const SEED_HYBRID44_EMPTY: [u8; 32] = [0x10; 32];
const SEED_HYBRID44_32: [u8; 32] = [0x11; 32];
const SEED_HYBRID44_1K: [u8; 32] = [0x12; 32];
const SEED_HYBRID65_EMPTY: [u8; 32] = [0x20; 32];
const SEED_HYBRID65_32: [u8; 32] = [0x21; 32];
const SEED_NEG: [u8; 32] = [0x30; 32];

fn main() {
    let positive_dir = Path::new("spec/vectors/cose/positive");
    let negative_dir = Path::new("spec/vectors/cose/negative");
    fs::create_dir_all(positive_dir).expect("mkdir positive");
    fs::create_dir_all(negative_dir).expect("mkdir negative");

    // --- positive ------------------------------------------------------
    write_positive_44(
        positive_dir,
        "hybrid44-empty-payload.cbor",
        SEED_HYBRID44_EMPTY,
        &[],
    );
    write_positive_44(
        positive_dir,
        "hybrid44-32byte-payload.cbor",
        SEED_HYBRID44_32,
        &[0xAA; 32],
    );
    write_positive_44(
        positive_dir,
        "hybrid44-1kb-payload.cbor",
        SEED_HYBRID44_1K,
        &vec![0x5A; 1024],
    );
    write_positive_65(
        positive_dir,
        "hybrid65-empty-payload.cbor",
        SEED_HYBRID65_EMPTY,
        &[],
    );
    write_positive_65(
        positive_dir,
        "hybrid65-32byte-payload.cbor",
        SEED_HYBRID65_32,
        &[0xBB; 32],
    );

    // --- negative ------------------------------------------------------
    let (_ks, sks) = derive_keyset_from_seed(SEED_NEG);
    let payload = b"prudent codec::cose negative-vector payload";
    let sig44 = sign_hybrid_44(&sks.ed25519, &sks.mldsa, payload);

    // 1. Strip the ML-DSA inner sig (envelope-level stripping, L4/L6 case 6)
    {
        let mut cs = build_cose_sign_for_tests(
            COSE_ALG_HYBRID_ED25519_MLDSA44,
            payload,
            COSE_ALG_ED25519,
            &sig44.ed25519,
            COSE_ALG_MLDSA44,
            &sig44.mldsa,
        );
        cs.signatures.pop();
        write_bytes(
            negative_dir,
            "stripping-mldsa-removed.cbor",
            &coset_to_bytes(cs),
        );
    }

    // 2. Strip the Ed25519 inner sig (same attack from the other side)
    {
        let mut cs = build_cose_sign_for_tests(
            COSE_ALG_HYBRID_ED25519_MLDSA44,
            payload,
            COSE_ALG_ED25519,
            &sig44.ed25519,
            COSE_ALG_MLDSA44,
            &sig44.mldsa,
        );
        cs.signatures.remove(0);
        write_bytes(
            negative_dir,
            "stripping-ed25519-removed.cbor",
            &coset_to_bytes(cs),
        );
    }

    // 3. Wrong outer alg — claim hybrid-65 but contain hybrid-44 inner
    {
        let cs = build_cose_sign_for_tests(
            COSE_ALG_HYBRID_ED25519_MLDSA65, // wrong outer alg for a 44-inner envelope
            payload,
            COSE_ALG_ED25519,
            &sig44.ed25519,
            COSE_ALG_MLDSA44,
            &sig44.mldsa,
        );
        write_bytes(negative_dir, "wrong-outer-alg.cbor", &coset_to_bytes(cs));
    }

    // 4. Inner alg mismatch — outer says 44 but signatures[1].alg is -49
    {
        let cs = build_cose_sign_for_tests(
            COSE_ALG_HYBRID_ED25519_MLDSA44,
            payload,
            COSE_ALG_ED25519,
            &sig44.ed25519,
            COSE_ALG_MLDSA65, // inner alg mismatch
            &sig44.mldsa,
        );
        write_bytes(negative_dir, "inner-alg-mismatch.cbor", &coset_to_bytes(cs));
    }

    // 5. Wrong inner sig length — truncate ML-DSA by 1 byte
    {
        let mut truncated_ml = sig44.mldsa.clone();
        truncated_ml.pop();
        let cs = build_cose_sign_for_tests(
            COSE_ALG_HYBRID_ED25519_MLDSA44,
            payload,
            COSE_ALG_ED25519,
            &sig44.ed25519,
            COSE_ALG_MLDSA44,
            &truncated_ml,
        );
        write_bytes(
            negative_dir,
            "wrong-inner-sig-length.cbor",
            &coset_to_bytes(cs),
        );
    }

    // 6. Detached payload — COSE_Sign with payload = nil. Permitted by
    //    COSE proper, rejected by the Prudent profile (every signed
    //    artifact carries its payload inline; relying-party
    //    re-attachment of the wrong payload is stripping-adjacent).
    {
        let mut cs = build_cose_sign_for_tests(
            COSE_ALG_HYBRID_ED25519_MLDSA44,
            payload,
            COSE_ALG_ED25519,
            &sig44.ed25519,
            COSE_ALG_MLDSA44,
            &sig44.mldsa,
        );
        cs.payload = None;
        write_bytes(negative_dir, "detached-payload.cbor", &coset_to_bytes(cs));
    }

    println!("Generated 5 positive + 6 negative vectors under spec/vectors/cose/");
}

fn write_positive_44(dir: &Path, name: &str, seed: [u8; 32], payload: &[u8]) {
    let (_ks, sks) = derive_keyset_from_seed(seed);
    let sig = sign_hybrid_44(&sks.ed25519, &sks.mldsa, payload);
    let env = HybridEnvelope44 {
        payload: payload.to_vec(),
        signature: sig,
    };
    let bytes = env.encode().expect("encode");
    write_bytes(dir, name, &bytes);
}

fn write_positive_65(dir: &Path, name: &str, seed: [u8; 32], payload: &[u8]) {
    let (_ks, sks) = derive_keyset_from_seed(seed);
    let ml_seed: ml_dsa::B32 = seed.into();
    let ml_sk = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&ml_seed);
    let sig = sign_hybrid_65(&sks.ed25519, &ml_sk, payload);
    let env = HybridEnvelope65 {
        payload: payload.to_vec(),
        signature: sig,
    };
    let bytes = env.encode().expect("encode");
    write_bytes(dir, name, &bytes);
}

fn coset_to_bytes(cs: coset::CoseSign) -> Vec<u8> {
    use coset::CborSerializable;
    cs.to_vec().expect("coset encode")
}

fn write_bytes(dir: &Path, name: &str, bytes: &[u8]) {
    let path = dir.join(name);
    fs::write(&path, bytes).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
    println!("wrote {} ({} bytes)", path.display(), bytes.len());
}

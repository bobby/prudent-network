//! Byte-identity pin for the hybrid-KEM promotion (ADR-0084 / D2).
//!
//! The X25519+ML-KEM-768 combiner moved from this crate's
//! `group::kem` into `prudent_core::crypto::hybrid_kem`; the mesh
//! `HybridKem` is now a thin `KemType` adapter over it. These vectors
//! were captured from the **pre-promotion** implementation under fixed
//! seeds (GroupRng seed `[0x5A; 32]`, derive ikm `b"pin-ikm-l2"`) and
//! pin that the promotion changed zero output bytes: secret-key
//! material, public-key bytes, encapsulation bytes, the combined
//! shared secret, and the HKDF-derived deterministic keypair.
//!
//! If this test fails, the combiner math (draw order, HKDF info,
//! combiner transcript, wire concatenation) drifted during or after
//! the promotion — that is a wire-breaking change for every ADR-0078
//! group session and every ADR-0084 pairwise SA in flight.

#![cfg(feature = "group")]

use mls_rs_crypto_traits::KemType;
use prudent_mesh::group::kem::HybridKem;
use prudent_mesh::group::rng::GroupRng;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Captured 2026-07-06 from the pre-promotion `group::kem` under
/// GroupRng seed `[0x5A; 32]` (generate → encap draw sequence).
const PIN_SK_HEX: &str = "570416449232bd07fdecc45ca6e6df181b0b695cc5dc82f8b5c372dade245b45bc4cb4e2638b9b1b4b47e92abb4b923601fe657944065ce19658896195d6d805c9537aaedc650def3aced5d458f2586c570d37a4b29bbf56114bb2519fc002bf";
const PIN_PK_FIRST8_HEX: &str = "7d82e9da1ada19b2";
const PIN_ENC_FIRST16_HEX: &str = "af46deb805f8c4007c3cfbe8e8d6caa6";
const PIN_SS_HEX: &str = "b6c2432eda0dc9ad6ed26f9f623efb55bbb1908832ac18d96acef2ebf07f1d4c";

/// Captured from `generate_deterministic(b"pin-ikm-l2")` (RNG-free —
/// pins the HKDF info string + expansion shape).
const PIN_DSK_HEX: &str = "ab2f8b9ef440e78cfa0f62f7d514ab2f38d35221f886b8411cbfaba19a669c81e451bedfa61cdd3f7b945e42ae507c482692d033d4a1776ab587e07dc3e03fd51091e306e6ad982d5d12fb9adb85bd4e271c13117ef3e05e100ebfcfa35fe0b0";
const PIN_DPK_FIRST16_HEX: &str = "1960cf22807efd94278af9527de63e13";

#[test]
fn promotion_preserved_generate_encap_bytes() {
    let k = HybridKem::new(GroupRng::from_seed([0x5A; 32]));
    let (sk, pk) = k.generate().expect("generate");
    assert_eq!(hex(sk.as_ref()), PIN_SK_HEX, "secret material drifted");
    assert_eq!(
        hex(&pk.as_ref()[..8]),
        PIN_PK_FIRST8_HEX,
        "public key drifted"
    );

    let res = k.encap(&pk).expect("encap");
    assert_eq!(
        hex(&res.enc()[..16]),
        PIN_ENC_FIRST16_HEX,
        "encapsulation bytes drifted (draw order or X25519 path)"
    );
    assert_eq!(
        hex(res.shared_secret()),
        PIN_SS_HEX,
        "combined shared secret drifted (combiner transcript)"
    );

    // And the pinned encapsulation still decapsulates to the same secret.
    let ss2 = k.decap(res.enc(), &sk, &pk).expect("decap");
    assert_eq!(hex(&ss2), PIN_SS_HEX);
}

#[test]
fn promotion_preserved_deterministic_derive_bytes() {
    let k = HybridKem::new(GroupRng::from_seed([0x5A; 32]));
    let (dsk, dpk) = k
        .generate_deterministic(b"pin-ikm-l2")
        .expect("deterministic derive");
    assert_eq!(hex(dsk.as_ref()), PIN_DSK_HEX, "derive secret drifted");
    assert_eq!(
        hex(&dpk.as_ref()[..16]),
        PIN_DPK_FIRST16_HEX,
        "derive public drifted (HKDF info string?)"
    );
}

/// The core combiner and the mesh adapter must agree end-to-end: a
/// core-side encapsulation decapsulates through the adapter and vice
/// versa (the prudent-l2 shim will encap with the core API against
/// keys the group provider generated).
#[test]
fn core_and_adapter_interoperate() {
    use prudent_core::crypto::hybrid_kem as core_kem;

    let k = HybridKem::new(GroupRng::from_seed([0x77; 32]));
    let (sk, pk) = k.generate().expect("generate");

    // Core-side encap against adapter-generated keys.
    let (ss_core, enc_core) =
        core_kem::encapsulate(pk.as_ref(), &[0x21; 32], &[0x42; 32]).expect("core encap");
    let ss_adapter = k
        .decap(enc_core.as_slice(), &sk, &pk)
        .expect("adapter decap");
    assert_eq!(ss_core.as_slice(), ss_adapter.as_slice());

    // Adapter-side encap decapsulates through the core API.
    let res = k.encap(&pk).expect("adapter encap");
    let secret: &[u8; core_kem::SECRET_KEY_LEN] = sk.as_ref().try_into().expect("96B secret");
    let ss_core2 = core_kem::decapsulate(res.enc(), secret).expect("core decap");
    assert_eq!(res.shared_secret(), ss_core2.as_slice());
}

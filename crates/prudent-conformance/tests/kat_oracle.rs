//! Independent primitive oracle gate (L5/L6, ADR-0092).
//!
//! RFC 8032 vectors pin Ed25519. Pinned libcrux implementations independently
//! cross-check RustCrypto's ML-DSA-44/65 and ML-KEM-768 with fixed public test
//! seeds. No OS randomness, unsafe PQClean FFI, or production oracle dependency.
//! These checks supplement, and do not replace, the Rust–Go freeze gate (#74).

use prudent_core::crypto::primitives::{sign_ed25519, verify_ed25519};
use zeroize::Zeroize;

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

// Libcrux's ML-DSA key type has no Drop scrub. Even synthetic oracle key
// material gets an unwind-safe cleanup; the production key types are unchanged.
struct OracleSigningKey<const N: usize>(libcrux_ml_dsa::MLDSASigningKey<N>);
impl<const N: usize> Zeroize for OracleSigningKey<N> {
    fn zeroize(&mut self) {
        self.0.as_mut_slice().zeroize();
    }
}

macro_rules! mldsa_oracle {
    ($name:ident, $module:ident, $param:ty, $sig:ident, $sign:ident, $verify:ident) => {
        #[test]
        fn $name() {
            use libcrux_ml_dsa::$module as oracle;
            use ml_dsa::Keypair as _;
            use prudent_core::crypto::primitives::{$sign, $verify};
            for byte in [0u8, 1, 0xa1, 0xff] {
                let seed = [byte; 32]; // public fixture entropy
                let sk = ml_dsa::SigningKey::<$param>::from_seed(&seed.into());
                let pk = sk.verifying_key();
                let pair = oracle::generate_key_pair(seed);
                let oracle_sk = zeroize::Zeroizing::new(OracleSigningKey(pair.signing_key));
                assert_eq!(pk.encode().as_slice(), pair.verification_key.as_slice());
                for msg in [b"".as_slice(), b"prudent independent primitive oracle"] {
                    let sig = $sign(&sk, msg);
                    let oracle_sig = oracle::sign(&oracle_sk.0, msg, b"", [0; 32]).unwrap();
                    // FIPS 204 deterministic mode is rnd = 0^32.
                    assert_eq!(sig.as_slice(), oracle_sig.as_slice());
                    $verify(&pk, msg, oracle_sig.as_slice()).unwrap();
                    let imported = oracle::$sig::new(sig.clone().try_into().unwrap());
                    oracle::verify(&pair.verification_key, msg, b"", &imported).unwrap();
                    let mut changed = sig;
                    changed[0] ^= 1;
                    let changed_oracle = oracle::$sig::new(changed.clone().try_into().unwrap());
                    assert!($verify(&pk, msg, &changed).is_err());
                    assert!(
                        oracle::verify(&pair.verification_key, msg, b"", &changed_oracle).is_err()
                    );
                    assert!(
                        oracle::verify(&pair.verification_key, b"different", b"", &imported)
                            .is_err()
                    );
                    assert!(oracle::verify(
                        &pair.verification_key,
                        msg,
                        b"other context",
                        &imported
                    )
                    .is_err());
                    assert!($verify(&pk, msg, &changed[..changed.len() - 1]).is_err());
                }
                // Check the public context boundary without reading any uninitialized output.
                assert!(oracle::sign(&oracle_sk.0, b"message", &[0; 256], [0; 32]).is_err());
                let max_context = [0; 255];
                let sig = oracle::sign(&oracle_sk.0, b"message", &max_context, [0; 32]).unwrap();
                oracle::verify(&pair.verification_key, b"message", &max_context, &sig).unwrap();
                assert!(
                    oracle::verify(&pair.verification_key, b"message", &[0; 256], &sig).is_err()
                );
            }
        }
    };
}
mldsa_oracle!(
    mldsa44_libcrux_byte_equality_and_rejection,
    ml_dsa_44,
    ml_dsa::MlDsa44,
    MLDSA44Signature,
    sign_mldsa44,
    verify_mldsa44
);
mldsa_oracle!(
    mldsa65_libcrux_byte_equality_and_rejection,
    ml_dsa_65,
    ml_dsa::MlDsa65,
    MLDSA65Signature,
    sign_mldsa65,
    verify_mldsa65
);

#[test]
fn mlkem768_libcrux_byte_equality_and_rejection() {
    use libcrux_ml_kem::mlkem768 as oracle;
    use ml_kem::{KeyExport as _, TryKeyInit as _};
    use prudent_core::crypto::primitives::{
        mlkem768_decapsulate, mlkem768_encapsulate_deterministic,
    };
    for byte in [0u8, 1, 0xc3, 0xff] {
        let seed = [byte; 64]; // FIPS 203 d || z; public test material
        let dk = ml_kem::DecapsulationKey768::from_seed(seed.into());
        let ek = dk.encapsulation_key();
        let pair = oracle::generate_key_pair(seed);
        assert_eq!(ek.to_bytes().as_slice(), pair.pk());
        let imported = oracle::MlKem768PublicKey::try_from(ek.to_bytes().as_slice()).unwrap();
        assert!(oracle::validate_public_key(&imported));
        for m in [[0u8; 32], [0x61; 32], [0xff; 32]] {
            let (ct, shared) = mlkem768_encapsulate_deterministic(ek, &m);
            let (other_ct, other_shared) = oracle::encapsulate(&imported, m);
            let other_shared = zeroize::Zeroizing::new(other_shared);
            assert_eq!(ct.as_slice(), other_ct.as_slice());
            assert_eq!(shared.as_slice(), other_shared.as_slice());
            assert_eq!(
                mlkem768_decapsulate(&dk, other_ct.as_slice())
                    .unwrap()
                    .as_slice(),
                other_shared.as_slice()
            );
            assert_eq!(
                oracle::decapsulate(pair.private_key(), &other_ct).as_slice(),
                shared.as_slice()
            );
            let mut changed = ct;
            changed[0] ^= 1;
            let changed_ct = oracle::MlKem768Ciphertext::try_from(changed.as_slice()).unwrap();
            let rejected = mlkem768_decapsulate(&dk, &changed).unwrap();
            let oracle_rejected =
                zeroize::Zeroizing::new(oracle::decapsulate(pair.private_key(), &changed_ct));
            // FIPS 203 implicit rejection: deterministic alternate secret, no error oracle.
            assert_ne!(rejected.as_slice(), shared.as_slice());
            assert_eq!(rejected.as_slice(), oracle_rejected.as_slice());
        }
        let mut invalid = ek.to_bytes().to_vec();
        // One non-canonical 12-bit coefficient exceeds q=3329.
        invalid[0] = 0xff;
        invalid[1] |= 0x0f;
        let invalid_pk = oracle::MlKem768PublicKey::try_from(invalid.as_slice()).unwrap();
        assert!(!oracle::validate_public_key(&invalid_pk));
        assert!(ml_kem::EncapsulationKey768::new_from_slice(&invalid).is_err());
    }
}

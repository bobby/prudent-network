//! Reciprocal ADR-0151 wire witnesses produced by the Go standard library.
#![cfg(feature = "crypto")]

use std::{fs, path::Path};

use prudent_core::{
    identity::{derive_keyset_from_seed, KeySetBytes},
    nebula_withdrawals::WithdrawalSnapshot,
};

#[test]
fn rust_verifies_and_reproduces_independent_nebula_withdrawal_witnesses() {
    let fixtures =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/nebula-withdrawals");
    let (_, mut keys) = derive_keyset_from_seed([0x11; 32]);
    keys.ed25519 = ed25519_dalek::SigningKey::from_bytes(&[0x91; 32]);
    keys.mldsa = ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(&[0x92; 32].into());
    let pin = KeySetBytes::from(&keys.public_keys());
    let deployment_id = [0x21; 32];
    let positives = [
        ("empty", 0, 0, Vec::new()),
        ("overlap", 0x0100000001, 2, vec![[0x31; 32], [0x32; 32]]),
    ];
    for (name, generation, withdrawn_subjects_without_records, fingerprints) in positives {
        let wire = fs::read(fixtures.join("positive").join(format!("{name}.cbor"))).unwrap();
        let expected = WithdrawalSnapshot {
            deployment_id,
            generation,
            withdrawn_subjects_without_records,
            fingerprints,
        };
        assert_eq!(
            WithdrawalSnapshot::verify(&wire, &deployment_id, &pin).unwrap(),
            expected,
            "{name}"
        );
        assert_eq!(expected.sign(&keys).unwrap(), wire, "{name}");
    }

    for name in [
        "wrong-purpose",
        "wrong-context",
        "wrong-deployment",
        "unsorted",
        "duplicate",
        "partial-fingerprint",
        "noncanonical-key",
        "unknown-key",
        "ed-corrupt",
        "ml-corrupt",
    ] {
        let wire = fs::read(fixtures.join("negative").join(format!("{name}.cbor"))).unwrap();
        assert!(
            WithdrawalSnapshot::verify(&wire, &deployment_id, &pin).is_err(),
            "{name}"
        );
    }
}

//! Public synthetic ADR-0109 certificates. Never deploy these known keys.
use prudent_core::{
    address::NetworkGid,
    identity::{derive_keyset_from_seed, KeySetBytes},
};
use prudent_mesh::tls::{build_self_signed_hybrid_cert, HybridCertParams};
use std::{fs, path::Path};
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn main() {
    let root = Path::new("spec/vectors/tls");
    fs::create_dir_all(root.join("positive")).unwrap();
    fs::create_dir_all(root.join("negative")).unwrap();
    let mut metadata = String::from("# Public synthetic identity material; root signing seeds 61/62 (other: 71/72) repeated 32. Never deploy.\n");
    for (name, other, tls, gid, before, after) in [
        (
            "positive/current",
            false,
            0x66,
            [0xA1, 2, 3, 4, 5],
            1_600_000_000,
            4_102_444_800,
        ),
        (
            "positive/rotated",
            false,
            0x67,
            [0xA1, 2, 3, 4, 5],
            1_600_000_000,
            4_102_444_800,
        ),
        (
            "positive/other-identity",
            true,
            0x68,
            [0xA1, 2, 3, 4, 5],
            1_600_000_000,
            4_102_444_800,
        ),
        (
            "negative/future",
            false,
            0x66,
            [0xA1, 2, 3, 4, 5],
            4_102_444_700,
            4_102_444_800,
        ),
        (
            "negative/expired",
            false,
            0x66,
            [0xA1, 2, 3, 4, 5],
            1_600_000_000,
            1_600_000_001,
        ),
        (
            "negative/cross-network",
            false,
            0x66,
            [0xB1, 2, 3, 4, 5],
            1_600_000_000,
            4_102_444_800,
        ),
    ] {
        let (_, mut secret) = derive_keyset_from_seed([if other { 0xE9 } else { 0xD8 }; 32]);
        secret.ed25519 =
            ed25519_dalek::SigningKey::from_bytes(&[if other { 0x71 } else { 0x61 }; 32]);
        secret.mldsa = ml_dsa::SigningKey::from_seed(&[if other { 0x72 } else { 0x62 }; 32].into());
        let keys = secret.public_keys();
        if name == "positive/current" || other {
            let identity = KeySetBytes::from(&keys);
            let prefix = if other { "other" } else { "current" };
            for (label, bytes) in [
                ("ed25519", identity.ed25519.as_slice()),
                ("mldsa", &identity.mldsa),
                ("x25519", &identity.x25519),
                ("mlkem", &identity.mlkem),
            ] {
                metadata.push_str(&format!("{prefix}_{label}\t{}\n", hex(bytes)));
            }
        }
        let cert = build_self_signed_hybrid_cert(
            &keys,
            &secret,
            NetworkGid(gid),
            HybridCertParams {
                not_before_unix_secs: before,
                not_after_unix_secs: after,
                serial_number: [0x77; 20],
                tls_mldsa_seed: [tls; 32],
            },
        )
        .unwrap();
        fs::write(root.join(format!("{name}.der")), cert.cert.as_ref()).unwrap();
    }
    fs::write(root.join("synthetic-public-keys.tsv"), metadata).unwrap();
}

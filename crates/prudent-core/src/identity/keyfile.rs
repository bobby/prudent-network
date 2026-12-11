//! PKCS#8 PEM I/O for the four-algorithm [`SecretKeyBundle`].
//!
//! ADR-0068 decision 1: each algorithm's private key lives in its own
//! `mode 0600` PEM file under the configured `keys_dir`. Ed25519,
//! ML-DSA-44, and ML-KEM-768 use their crates' native PKCS#8 PEM
//! support via the `EncodePrivateKey` / `DecodePrivateKey` traits
//! re-exported from each crate (so we pick up the correct pkcs8
//! version per algorithm — all three now on pkcs8 0.11). X25519 has no `pkcs8` feature on `x25519-dalek 3`,
//! so this module hand-wraps the 32-byte StaticSecret using the
//! `pkcs8` types re-exported from `ed25519_dalek` (pkcs8 0.11 + RFC
//! 8410 X25519 OID `1.3.101.110`).
//!
//! Every PEM file is wrapped with the standard `PRIVATE KEY` label;
//! the algorithm is identified by the OID inside the PKCS#8
//! structure, per RFC 5958.
//!
//! Per-algorithm error messages render to `String` (not a typed
//! `pkcs8::Error`) so the enum doesn't need to track which pkcs8
//! minor version produced each variant.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use super::{KeySetTyped, SecretKeyBundle};

/// Per-algorithm PEM filenames under `keys_dir`. Stable wire-format
/// contract per ADR-0068 — operators script around them.
pub const ED25519_FILE: &str = "ed25519.pem";
pub const MLDSA_FILE: &str = "mldsa.pem";
pub const X25519_FILE: &str = "x25519.pem";
pub const MLKEM_FILE: &str = "mlkem.pem";

/// Mode bits for newly-written PEM files — owner read/write only.
const KEYFILE_MODE: u32 = 0o600;

/// L7 cap on a single PEM file's byte length. Bound at decode time
/// before any base64/ASN.1 parsing, per the per-field-caps discipline.
/// Hard ceiling above the largest plausible PKCS#8 PEM for ML-DSA-44
/// (~4.5 KB) and ML-KEM-768 (~3 KB).
pub const MAX_KEYFILE_BYTES: usize = 16 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum KeyfileError {
    #[error("keyfile I/O at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("keyfile too large at {path}: {len} bytes > {}", MAX_KEYFILE_BYTES)]
    TooLarge { path: PathBuf, len: usize },
    #[error("ed25519 PKCS#8 PEM at {path}: {msg}")]
    Ed25519Pkcs8 { path: PathBuf, msg: String },
    #[error("ml-dsa PKCS#8 PEM at {path}: {msg}")]
    MlDsaPkcs8 { path: PathBuf, msg: String },
    #[error("ml-kem PKCS#8 PEM at {path}: {msg}")]
    MlKemPkcs8 { path: PathBuf, msg: String },
    #[error("x25519 PKCS#8 PEM at {path}: {msg}")]
    X25519Pkcs8 { path: PathBuf, msg: String },
    #[error("x25519 OID mismatch at {path}: expected 1.3.101.110, got {oid}")]
    X25519OidMismatch { path: PathBuf, oid: String },
    #[error("x25519 key length wrong at {path}: expected 32 bytes, got {len}")]
    X25519BadLen { path: PathBuf, len: usize },
    #[error("x25519 AlgorithmIdentifier parameters must be absent at {path}")]
    X25519Parameters { path: PathBuf },
    #[error("x25519 public key does not match the private key at {path}")]
    X25519PublicKeyMismatch { path: PathBuf },
}

// ===== Public API ========================================================

/// Write all four PEM files into `dir`, creating it if needed. Each
/// file is `mode 0600`. Existing files are truncated; the caller is
/// responsible for `--force` semantics.
pub fn write_keyset(dir: &Path, bundle: &SecretKeyBundle) -> Result<(), KeyfileError> {
    std::fs::create_dir_all(dir).map_err(|e| KeyfileError::Io {
        path: dir.to_path_buf(),
        source: e,
    })?;

    write_ed25519(&dir.join(ED25519_FILE), &bundle.ed25519)?;
    write_mldsa(&dir.join(MLDSA_FILE), &bundle.mldsa)?;
    write_x25519(&dir.join(X25519_FILE), &bundle.x25519)?;
    write_mlkem(&dir.join(MLKEM_FILE), &bundle.mlkem)?;

    Ok(())
}

/// Derive the public [`KeySetTyped`] (the four verifying / encapsulation
/// keys, hence the thumbprint + address) from a loaded [`SecretKeyBundle`].
/// Each public key is the projection of the corresponding secret; the
/// `secret_bundle_pairs_with_keyset` test in `identity::derive` is the
/// regression guard.
pub fn keyset_from_secrets(secrets: &SecretKeyBundle) -> KeySetTyped {
    KeySetTyped {
        ed25519: secrets.ed25519.verifying_key(),
        mldsa: {
            use ml_dsa::Keypair as _;
            secrets.mldsa.verifying_key()
        },
        x25519: x25519_dalek::PublicKey::from(&secrets.x25519),
        mlkem: secrets.mlkem.encapsulation_key().clone(),
    }
}

/// Load all four PEM files from `dir` and reconstruct a
/// `SecretKeyBundle`. Each file is bounded by `MAX_KEYFILE_BYTES`;
/// each algorithm's PKCS#8 envelope is parsed by its crate's native
/// support (or hand-decoded for X25519).
pub fn load_keyset(dir: &Path) -> Result<SecretKeyBundle, KeyfileError> {
    let ed25519 = load_ed25519(&dir.join(ED25519_FILE))?;
    let mldsa = load_mldsa(&dir.join(MLDSA_FILE))?;
    let x25519 = load_x25519(&dir.join(X25519_FILE))?;
    let mlkem = load_mlkem(&dir.join(MLKEM_FILE))?;
    Ok(SecretKeyBundle {
        ed25519,
        mldsa,
        x25519,
        mlkem,
    })
}

// ===== Shared file helpers ===============================================

fn write_pem_0600(path: &Path, body: &str) -> Result<(), KeyfileError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(KEYFILE_MODE);
    }
    let mut f = opts.open(path).map_err(|e| KeyfileError::Io {
        path: path.to_path_buf(),
        source: e,
    })?;
    f.write_all(body.as_bytes()).map_err(|e| KeyfileError::Io {
        path: path.to_path_buf(),
        source: e,
    })?;
    Ok(())
}

fn read_pem_capped(path: &Path) -> Result<Zeroizing<String>, KeyfileError> {
    let mut f = File::open(path).map_err(|e| KeyfileError::Io {
        path: path.to_path_buf(),
        source: e,
    })?;
    let mut buf = Zeroizing::new(String::with_capacity(2048));
    // `take` to bound the read at the L7 cap before allocating; +1 so
    // we can distinguish "at cap" from "over cap" without reading the
    // whole file.
    let n = (&mut f)
        .take((MAX_KEYFILE_BYTES + 1) as u64)
        .read_to_string(&mut buf)
        .map_err(|e| KeyfileError::Io {
            path: path.to_path_buf(),
            source: e,
        })?;
    if n > MAX_KEYFILE_BYTES {
        return Err(KeyfileError::TooLarge {
            path: path.to_path_buf(),
            len: n,
        });
    }
    Ok(buf)
}

// ===== Per-algorithm helpers =============================================
//
// Each helper imports the relevant algorithm's PKCS#8 trait re-export.
// All three algorithms now use PKCS#8 0.11.

// ---- Ed25519 (pkcs8 0.11 via ed25519_dalek::pkcs8 re-export) ----

fn write_ed25519(path: &Path, sk: &ed25519_dalek::SigningKey) -> Result<(), KeyfileError> {
    use ed25519_dalek::pkcs8::{spki::der::pem::LineEnding, EncodePrivateKey};
    let pem = sk
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| KeyfileError::Ed25519Pkcs8 {
            path: path.to_path_buf(),
            msg: e.to_string(),
        })?;
    write_pem_0600(path, &pem)
}

fn load_ed25519(path: &Path) -> Result<ed25519_dalek::SigningKey, KeyfileError> {
    use ed25519_dalek::pkcs8::DecodePrivateKey;
    let pem = read_pem_capped(path)?;
    ed25519_dalek::SigningKey::from_pkcs8_pem(&pem).map_err(|e| KeyfileError::Ed25519Pkcs8 {
        path: path.to_path_buf(),
        msg: e.to_string(),
    })
}

// ---- ML-DSA (pkcs8 0.11 via ml_dsa::pkcs8 re-export) ----

fn write_mldsa(path: &Path, sk: &ml_dsa::SigningKey<ml_dsa::MlDsa44>) -> Result<(), KeyfileError> {
    use ml_dsa::pkcs8::{EncodePrivateKey, LineEnding};
    let pem = sk
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| KeyfileError::MlDsaPkcs8 {
            path: path.to_path_buf(),
            msg: e.to_string(),
        })?;
    write_pem_0600(path, &pem)
}

fn load_mldsa(path: &Path) -> Result<ml_dsa::SigningKey<ml_dsa::MlDsa44>, KeyfileError> {
    use ml_dsa::pkcs8::DecodePrivateKey;
    let pem = read_pem_capped(path)?;
    ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_pkcs8_pem(&pem).map_err(|e| {
        KeyfileError::MlDsaPkcs8 {
            path: path.to_path_buf(),
            msg: e.to_string(),
        }
    })
}

// ---- ML-KEM (pkcs8 0.11 via ml_kem::pkcs8 re-export) ----

fn write_mlkem(path: &Path, dk: &ml_kem::DecapsulationKey768) -> Result<(), KeyfileError> {
    // `LineEnding` isn't re-exported from `ml_kem::pkcs8` (that module
    // re-exports only the `EncodePrivateKey` / `DecodePrivateKey` traits),
    // so we pull it from `ml_dsa::pkcs8` — both crates share pkcs8 0.11.
    use ml_dsa::pkcs8::LineEnding;
    use ml_kem::pkcs8::EncodePrivateKey;
    let pem = dk
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| KeyfileError::MlKemPkcs8 {
            path: path.to_path_buf(),
            msg: e.to_string(),
        })?;
    write_pem_0600(path, &pem)
}

fn load_mlkem(path: &Path) -> Result<ml_kem::DecapsulationKey768, KeyfileError> {
    use ml_kem::pkcs8::DecodePrivateKey;
    let pem = read_pem_capped(path)?;
    ml_kem::DecapsulationKey768::from_pkcs8_pem(&pem).map_err(|e| KeyfileError::MlKemPkcs8 {
        path: path.to_path_buf(),
        msg: e.to_string(),
    })
}

// ---- X25519 (hand-encoded via ed25519_dalek::pkcs8 re-export — pkcs8 0.11) ----

fn write_x25519(path: &Path, sk: &x25519_dalek::StaticSecret) -> Result<(), KeyfileError> {
    use ed25519_dalek::pkcs8::{
        spki::{
            der::{asn1::OctetStringRef, pem::LineEnding, AnyRef, Encode as _},
            AlgorithmIdentifier,
        },
        PrivateKeyInfoRef, SecretDocument,
    };

    let raw = Zeroizing::new(sk.to_bytes());
    // RFC 8410 §7: PKCS#8's privateKey OctetString contains a
    // CurvePrivateKey, which is itself an OctetString of the raw key.
    let inner = OctetStringRef::new(&*raw).map_err(|e| KeyfileError::X25519Pkcs8 {
        path: path.to_path_buf(),
        msg: format!("OctetString::new: {e}"),
    })?;
    let inner_der = Zeroizing::new(inner.to_der().map_err(|e| KeyfileError::X25519Pkcs8 {
        path: path.to_path_buf(),
        msg: format!("OctetString::to_der: {e}"),
    })?);

    let pki = PrivateKeyInfoRef {
        algorithm: AlgorithmIdentifier::<AnyRef<'_>> {
            oid: X25519_OID,
            parameters: None,
        },
        private_key: OctetStringRef::new(&inner_der).map_err(|e| KeyfileError::X25519Pkcs8 {
            path: path.to_path_buf(),
            msg: e.to_string(),
        })?,
        public_key: None,
    };
    let doc = SecretDocument::try_from(pki).map_err(|e| KeyfileError::X25519Pkcs8 {
        path: path.to_path_buf(),
        msg: format!("SecretDocument::try_from(PrivateKeyInfo): {e}"),
    })?;
    let pem = doc
        .to_pem("PRIVATE KEY", LineEnding::LF)
        .map_err(|e| KeyfileError::X25519Pkcs8 {
            path: path.to_path_buf(),
            msg: format!("doc.to_pem: {e}"),
        })?;
    write_pem_0600(path, &pem)
}

fn load_x25519(path: &Path) -> Result<x25519_dalek::StaticSecret, KeyfileError> {
    use ed25519_dalek::pkcs8::{
        spki::der::{asn1::OctetStringRef, Decode as _},
        PrivateKeyInfoRef, SecretDocument,
    };

    let pem = read_pem_capped(path)?;
    let (label, doc) = SecretDocument::from_pem(&pem).map_err(|e| KeyfileError::X25519Pkcs8 {
        path: path.to_path_buf(),
        msg: format!("SecretDocument::from_pem: {e}"),
    })?;
    if label != "PRIVATE KEY" {
        return Err(KeyfileError::X25519Pkcs8 {
            path: path.to_path_buf(),
            msg: format!("unexpected PEM label {label:?}"),
        });
    }
    let pki =
        PrivateKeyInfoRef::try_from(doc.as_bytes()).map_err(|e| KeyfileError::X25519Pkcs8 {
            path: path.to_path_buf(),
            msg: format!("PrivateKeyInfo::try_from: {e}"),
        })?;
    if pki.algorithm.oid != X25519_OID {
        return Err(KeyfileError::X25519OidMismatch {
            path: path.to_path_buf(),
            oid: pki.algorithm.oid.to_string(),
        });
    }
    if pki.algorithm.parameters.is_some() {
        return Err(KeyfileError::X25519Parameters {
            path: path.to_path_buf(),
        });
    }
    let inner = <&OctetStringRef>::from_der(pki.private_key.as_bytes()).map_err(|e| {
        KeyfileError::X25519Pkcs8 {
            path: path.to_path_buf(),
            msg: format!("inner OctetString decode: {e}"),
        }
    })?;
    if inner.as_bytes().len() != 32 {
        return Err(KeyfileError::X25519BadLen {
            path: path.to_path_buf(),
            len: inner.as_bytes().len(),
        });
    }
    let mut bytes = Zeroizing::new([0u8; 32]);
    bytes.copy_from_slice(inner.as_bytes());
    let secret = x25519_dalek::StaticSecret::from(*bytes);
    if let Some(public) = pki.public_key {
        let expected = x25519_dalek::PublicKey::from(&secret);
        if public.as_bytes() != Some(expected.as_bytes().as_slice()) {
            return Err(KeyfileError::X25519PublicKeyMismatch {
                path: path.to_path_buf(),
            });
        }
    }
    Ok(secret)
}

/// X25519 OID per RFC 8410 §3. Constructed via the pkcs8 0.11 const
/// API (via ed25519-dalek's re-export).
const X25519_OID: ed25519_dalek::pkcs8::ObjectIdentifier =
    ed25519_dalek::pkcs8::ObjectIdentifier::new_unwrap("1.3.101.110");

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::derive_keyset_from_seed;
    use tempfile::tempdir;

    #[test]
    fn independent_go_pkcs8_keys_through_production_api() {
        let dir = tempdir().unwrap();
        let (_, keys) = derive_keyset_from_seed([0x51; 32]);
        write_keyset(dir.path(), &keys).unwrap();
        let ed = include_str!("../../../../spec/vectors/keyfile/go-ed25519.pem");
        let x = include_str!("../../../../spec/vectors/keyfile/go-x25519.pem");
        std::fs::write(dir.path().join(ED25519_FILE), ed).unwrap();
        std::fs::write(dir.path().join(X25519_FILE), x).unwrap();
        let loaded = load_keyset(dir.path()).unwrap();
        assert_eq!(loaded.ed25519.to_bytes(), [0x31; 32]);
        assert_eq!(loaded.x25519.to_bytes(), [0x31; 32]);
        let out = tempdir().unwrap();
        write_keyset(out.path(), &loaded).unwrap();
        // The RFC 8410 minimal X25519 DER representation must be byte-identical.
        use ed25519_dalek::pkcs8::SecretDocument;
        let (_, go_der) = SecretDocument::from_pem(x).unwrap();
        let rust_pem = read_pem_capped(&out.path().join(X25519_FILE)).unwrap();
        let (_, rust_der) = SecretDocument::from_pem(&rust_pem).unwrap();
        assert_eq!(go_der.as_bytes(), rust_der.as_bytes());
    }

    #[test]
    fn rejects_x25519_parameters_forbidden_by_rfc8410() {
        let dir = tempdir().unwrap();
        let path = dir.path().join(X25519_FILE);
        std::fs::write(
            &path,
            include_str!("../../../../spec/vectors/keyfile/go-x25519-null.pem"),
        )
        .unwrap();
        assert!(matches!(
            load_x25519(&path),
            Err(KeyfileError::X25519Parameters { .. })
        ));
    }

    #[test]
    fn x25519_optional_public_key_must_match_secret() {
        use ed25519_dalek::pkcs8::{
            spki::{
                der::{
                    asn1::{BitStringRef, OctetStringRef},
                    pem::LineEnding,
                    AnyRef,
                },
                AlgorithmIdentifier,
            },
            PrivateKeyInfoRef, SecretDocument,
        };
        let dir = tempdir().unwrap();
        let path = dir.path().join(X25519_FILE);
        let secret = x25519_dalek::StaticSecret::from([0x31; 32]);
        let expected = x25519_dalek::PublicKey::from(&secret);
        let mut inner = vec![0x04, 0x20];
        inner.extend_from_slice(&[0x31; 32]); // public synthetic seed
        for (public, good) in [(expected.to_bytes(), true), ([0; 32], false)] {
            let pki = PrivateKeyInfoRef {
                algorithm: AlgorithmIdentifier::<AnyRef<'_>> {
                    oid: X25519_OID,
                    parameters: None,
                },
                private_key: OctetStringRef::new(&inner).unwrap(),
                public_key: Some(BitStringRef::from_bytes(&public).unwrap()),
            };
            let doc = SecretDocument::try_from(pki).unwrap();
            std::fs::write(
                &path,
                doc.to_pem("PRIVATE KEY", LineEnding::LF)
                    .unwrap()
                    .as_bytes(),
            )
            .unwrap();
            let result = load_x25519(&path);
            if good {
                assert_eq!(result.unwrap().to_bytes(), [0x31; 32]);
            } else {
                assert!(matches!(
                    result,
                    Err(KeyfileError::X25519PublicKeyMismatch { .. })
                ));
            }
        }
    }

    #[test]
    fn roundtrip_all_four_algorithms() {
        let dir = tempdir().expect("tempdir");
        let (_pubs, secrets) = derive_keyset_from_seed([0x42; 32]);

        write_keyset(dir.path(), &secrets).expect("write");
        let loaded = load_keyset(dir.path()).expect("load");

        // Ed25519: verify the loaded signing key produces the same
        // verifying key (cheap public projection check).
        assert_eq!(
            loaded.ed25519.verifying_key(),
            secrets.ed25519.verifying_key()
        );

        // X25519: same projection check via PublicKey::from.
        let orig_pub = x25519_dalek::PublicKey::from(&secrets.x25519);
        let loaded_pub = x25519_dalek::PublicKey::from(&loaded.x25519);
        assert_eq!(orig_pub.as_bytes(), loaded_pub.as_bytes());

        // ML-DSA: verify the verifying keys match.
        use ml_dsa::Keypair as _;
        assert_eq!(
            loaded.mldsa.verifying_key().encode(),
            secrets.mldsa.verifying_key().encode()
        );

        // ML-KEM: verify the encapsulation keys match.
        assert_eq!(
            loaded.mlkem.encapsulation_key(),
            secrets.mlkem.encapsulation_key()
        );
    }

    #[test]
    fn keyfiles_emit_with_mode_0600() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let dir = tempdir().expect("tempdir");
            let (_pubs, secrets) = derive_keyset_from_seed([0x55; 32]);
            write_keyset(dir.path(), &secrets).expect("write");
            for name in [ED25519_FILE, MLDSA_FILE, X25519_FILE, MLKEM_FILE] {
                let meta = std::fs::metadata(dir.path().join(name))
                    .unwrap_or_else(|_| panic!("metadata {name}"));
                let mode = meta.permissions().mode() & 0o777;
                assert_eq!(mode, KEYFILE_MODE, "{name} got mode {mode:o}");
            }
        }
    }

    #[test]
    fn oversize_file_rejected_at_cap() {
        let dir = tempdir().expect("tempdir");
        let bad = dir.path().join(ED25519_FILE);
        std::fs::write(&bad, vec![b'a'; MAX_KEYFILE_BYTES + 1]).expect("seed bad file");
        let err = load_ed25519(&bad).unwrap_err();
        assert!(matches!(err, KeyfileError::TooLarge { .. }), "got {err:?}");
    }

    #[test]
    fn malformed_pem_surfaces_as_pkcs8_error() {
        let dir = tempdir().expect("tempdir");
        let bad = dir.path().join(ED25519_FILE);
        std::fs::write(&bad, "not-a-valid-pem").expect("seed bad file");
        let err = load_ed25519(&bad).unwrap_err();
        assert!(
            matches!(err, KeyfileError::Ed25519Pkcs8 { .. }),
            "got {err:?}"
        );
    }

    #[test]
    fn wrong_algorithm_oid_rejected_on_x25519_load() {
        // Write an Ed25519 PKCS#8 into the X25519 slot. The OID in the
        // ASN.1 structure is Ed25519 (1.3.101.112), not X25519
        // (1.3.101.110), so x25519 loader should reject.
        use ed25519_dalek::pkcs8::{spki::der::pem::LineEnding, EncodePrivateKey};
        let dir = tempdir().expect("tempdir");
        let (_pubs, secrets) = derive_keyset_from_seed([0x77; 32]);
        let ed_pem = secrets
            .ed25519
            .to_pkcs8_pem(LineEnding::LF)
            .expect("ed pem");
        let x25519_slot = dir.path().join(X25519_FILE);
        std::fs::write(&x25519_slot, &*ed_pem).expect("seed wrong-OID file");
        // `StaticSecret` deliberately has no `Debug` (it's secret
        // material), so `unwrap_err()` won't compile here — pattern-
        // match the Err branch directly.
        match load_x25519(&x25519_slot) {
            Ok(_) => panic!("expected X25519OidMismatch error"),
            Err(KeyfileError::X25519OidMismatch { .. }) => {}
            Err(other) => panic!("expected X25519OidMismatch, got {other:?}"),
        }
    }
}

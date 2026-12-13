//! [`SiteRootPubkey`] — on-disk wire format for a Site root trust
//! anchor (3-D.3c.0a; ADR-0071).
//!
//! `prudent-meshd` reads a `SiteRootPubkey` from
//! `cfg.site_root_pubkey_path` at startup and converts it into a
//! [`TrustedRoot`](prudent_admission::verifier::TrustedRoot) to seed
//! the admission [`Verifier`](prudent_admission::verifier::Verifier)
//! (`admission-trust` feature). Operators install the file
//! out-of-band; filesystem permissions (`chmod 0600`) are the trust
//! gate. No outer hybrid signature on the file itself — a Site root
//! is the trust anchor; self-signing adds no security, and the
//! out-of-band install path is the operator's authoritative channel.
//!
//! # Wire format
//!
//! See `spec/cddl/admission/site-root-pubkey.cddl`. Summary:
//!
//! ```text
//! SiteRootPubkey = {
//!     "v"           => uint,                 ; format version (= 1)
//!     "site_did"    => tstr .size (1..256),  ; DID URI for the Site
//!     "ed25519"     => bytes .size 32,
//!     "mldsa"       => bytes .size 1312,
//!     "x25519"      => bytes .size 32,
//!     "mlkem"       => bytes .size 1184,
//! }
//! ```
//!
//! dCBOR canonical encoding with explicit `ByteString` at every
//! byte-string field (L3). Map keys are emitted in lexicographic
//! order by `dcbor::Map::to_cbor_data()`, so insertion order in
//! `encode()` does not affect wire bytes.
//!
//! # Validity window
//!
//! Deliberately absent. ADR-0071: the spec specifies 10-year Site
//! root validity but operators rotate by re-deploying the file, not
//! by reading an embedded expiration. An in-band `valid_until` would
//! be observed only by the daemon that read the file — every other
//! consumer (offline auditor, status-bucket signer, federation peer
//! holding a cross-site TC) gets validity by external means.
//! Skipping the field also means a Site root pubkey file emitted in
//! 2026 doesn't need re-emission in 2036 just to extend the window.
//! Operators wanting time-bounded trust anchors enforce it at the
//! filesystem layer (cron job removing the file after a date) or via
//! their config-management system.
//!
//! # No outer signature
//!
//! Same reasoning as no validity window — a Site root self-signature
//! provides corruption detection only, not security. A bit-flip in
//! the file would fail the dCBOR decode anyway (a wrong byte in
//! e.g. the `mldsa` field would either change the length or violate
//! the L7 cap). For deployments that want stronger corruption
//! detection, operators can run their own external integrity check
//! (sha256sum + a config-management-system audit).

use std::io::Read;
use std::path::Path;

use dcbor::{ByteString, CBORCase, Map, CBOR};

use prudent_core::codec::cbor::decode_with_limit;
use prudent_core::credentials::DidUri;
use prudent_core::identity::{
    KeySetBytes, ED25519_PUBKEY_LEN, MLDSA44_PUBKEY_LEN, MLKEM768_PUBKEY_LEN, X25519_PUBKEY_LEN,
};

/// Format version. `decode` accepts the current version + future
/// versions are a hard parse error (forward-compat is a serde-style
/// "ignore unknown fields" pattern, which dCBOR strict-subset
/// doesn't grant — versions are explicit).
pub const SITE_ROOT_PUBKEY_VERSION: u8 = 1;

/// L7 cap on the on-disk encoded `SiteRootPubkey`. The four pubkeys
/// total 2560 bytes; CBOR framing + the version + DID URI fit
/// comfortably under 4 KiB. Hard ceiling at 8 KiB so an adversary
/// can't pack the DID URI to dominate the allocator.
pub const MAX_SITE_ROOT_PUBKEY_BYTES: usize = 8 * 1024;

/// On-disk Site root trust anchor. See module docs for the wire
/// format + ADR-0071 for the "no validity window, no signature"
/// rationale.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SiteRootPubkey {
    /// Format version (currently [`SITE_ROOT_PUBKEY_VERSION`]).
    pub version: u8,
    /// Site DID. The verifier's `TrustedRoot.site` field.
    pub site_did: DidUri,
    /// Four-pubkey root keyset. Encoded as four separate
    /// byte-string fields per [`KeySetBytes`].
    pub root_keyset: KeySetBytes,
}

/// Discriminated errors for the [`SiteRootPubkey`] on-disk path.
#[derive(Debug, thiserror::Error)]
pub enum SiteRootError {
    /// File I/O failure from [`SiteRootPubkey::load_from_file`].
    #[error("read site_root_pubkey file: {0}")]
    Io(#[from] std::io::Error),

    /// dCBOR decode failed at the codec layer (oversize, structural
    /// issue, etc).
    #[error("dcbor decode: {0}")]
    Codec(String),

    /// Decoded CBOR shape didn't match the expected map / field
    /// layout.
    #[error("structural decode error: {0}")]
    Structural(String),

    /// Format version is not the expected
    /// [`SITE_ROOT_PUBKEY_VERSION`]. The parser rejects unknown
    /// versions hard — forward-compat is per-version, not
    /// optional-field tolerance.
    #[error("unsupported version: got {got}, expected {expected}")]
    UnsupportedVersion { got: u64, expected: u8 },

    /// A required map field was missing.
    #[error("missing field `{0}`")]
    MissingField(&'static str),

    /// A pubkey byte-string field had the wrong length (L7 — every
    /// pubkey length is pinned by ADR-0001 / `prudent_core::identity`).
    #[error("field `{field}` has wrong length: got {got}, expected {expected}")]
    WrongLength {
        field: &'static str,
        got: usize,
        expected: usize,
    },

    /// `site_did` failed `DidUri::new` (too long, etc).
    #[error("site_did parse: {0}")]
    SiteDid(#[from] prudent_core::credentials::CredentialError),
}

impl SiteRootPubkey {
    /// Construct from in-memory inputs. Mostly useful for tests
    /// generating fixture files; production callers use
    /// [`Self::decode`] or [`Self::load_from_file`].
    pub fn new(site_did: DidUri, root_keyset: KeySetBytes) -> Self {
        Self {
            version: SITE_ROOT_PUBKEY_VERSION,
            site_did,
            root_keyset,
        }
    }

    /// Encode to canonical dCBOR bytes (L3 — explicit `ByteString`
    /// at every byte-string field).
    pub fn encode(&self) -> Vec<u8> {
        let mut m = Map::new();
        m.insert("v", self.version as u64);
        m.insert("site_did", self.site_did.as_str().to_string());
        m.insert(
            "ed25519",
            ByteString::from(self.root_keyset.ed25519.as_slice()),
        );
        m.insert("mldsa", ByteString::from(self.root_keyset.mldsa.as_slice()));
        m.insert(
            "x25519",
            ByteString::from(self.root_keyset.x25519.as_slice()),
        );
        m.insert("mlkem", ByteString::from(self.root_keyset.mlkem.as_slice()));
        let cbor: CBOR = m.into();
        cbor.to_cbor_data()
    }

    /// Decode from dCBOR bytes. Enforces:
    /// - body cap ([`MAX_SITE_ROOT_PUBKEY_BYTES`])
    /// - version is [`SITE_ROOT_PUBKEY_VERSION`]
    /// - exactly the six declared map fields are present
    /// - every pubkey field's exact byte length
    /// - `site_did` is a valid [`DidUri`]
    pub fn decode(bytes: &[u8]) -> Result<Self, SiteRootError> {
        let cbor = decode_with_limit(bytes, MAX_SITE_ROOT_PUBKEY_BYTES)
            .map_err(|e| SiteRootError::Codec(e.to_string()))?;
        let map = match cbor.into_case() {
            CBORCase::Map(m) => m,
            _ => return Err(SiteRootError::Structural("expected top-level map".into())),
        };

        let version: u64 = extract_u64(&map, "v")?;
        if version != SITE_ROOT_PUBKEY_VERSION as u64 {
            return Err(SiteRootError::UnsupportedVersion {
                got: version,
                expected: SITE_ROOT_PUBKEY_VERSION,
            });
        }
        let version: u8 = SITE_ROOT_PUBKEY_VERSION;

        let site_did_str = extract_string(&map, "site_did")?;
        let site_did = DidUri::new(site_did_str)?;

        let ed = extract_bytes_exact(&map, "ed25519", ED25519_PUBKEY_LEN)?;
        let mldsa = extract_bytes_exact(&map, "mldsa", MLDSA44_PUBKEY_LEN)?;
        let x = extract_bytes_exact(&map, "x25519", X25519_PUBKEY_LEN)?;
        let mlkem = extract_bytes_exact(&map, "mlkem", MLKEM768_PUBKEY_LEN)?;

        if map.len() != 6 {
            return Err(SiteRootError::Structural(
                "expected six publisher pin fields".into(),
            ));
        }

        let mut ed_arr = [0u8; ED25519_PUBKEY_LEN];
        ed_arr.copy_from_slice(&ed);
        let mut x_arr = [0u8; X25519_PUBKEY_LEN];
        x_arr.copy_from_slice(&x);
        let root_keyset = KeySetBytes {
            ed25519: ed_arr,
            mldsa,
            x25519: x_arr,
            mlkem,
        };

        Ok(SiteRootPubkey {
            version,
            site_did,
            root_keyset,
        })
    }

    /// Read + decode from disk. Bounded I/O (≤
    /// [`MAX_SITE_ROOT_PUBKEY_BYTES`]); the daemon calls this at
    /// startup. The synchronous read stops after the first excess byte.
    /// Wrap in
    /// `tokio::task::spawn_blocking` if calling from inside an async
    /// runtime.
    pub fn load_from_file(path: impl AsRef<Path>) -> Result<Self, SiteRootError> {
        let mut bytes = Vec::new();
        std::fs::File::open(path.as_ref())?
            .take((MAX_SITE_ROOT_PUBKEY_BYTES + 1) as u64)
            .read_to_end(&mut bytes)?;
        Self::decode(&bytes)
    }

    /// Convert into the `prudent_admission::verifier::TrustedRoot`
    /// shape the admission verifier expects. The verifier itself
    /// doesn't know about disk encodings — this is the boundary.
    /// Feature-gated on `admission-trust` because `TrustedRoot`
    /// lives in `prudent-admission`.
    #[cfg(feature = "admission-trust")]
    pub fn to_trusted_root(&self) -> prudent_admission::verifier::TrustedRoot {
        prudent_admission::verifier::TrustedRoot {
            site: self.site_did.clone(),
            root_pubkeys: self.root_keyset.clone(),
        }
    }
}

// ------ Local extract helpers (small enough to inline; the
// prudent-core variants are pub(crate)) ------

fn extract_u64(map: &Map, key: &'static str) -> Result<u64, SiteRootError> {
    map.extract::<&str, u64>(key)
        .map_err(|e| match map.get::<&str, CBOR>(key) {
            None => SiteRootError::MissingField(key),
            Some(_) => SiteRootError::Structural(format!("field `{key}`: {e}")),
        })
}

fn extract_string(map: &Map, key: &'static str) -> Result<String, SiteRootError> {
    map.extract::<&str, String>(key)
        .map_err(|e| match map.get::<&str, CBOR>(key) {
            None => SiteRootError::MissingField(key),
            Some(_) => SiteRootError::Structural(format!("field `{key}`: {e}")),
        })
}

fn extract_bytes_exact(
    map: &Map,
    key: &'static str,
    expected_len: usize,
) -> Result<Vec<u8>, SiteRootError> {
    let bs =
        map.extract::<&str, ByteString>(key)
            .map_err(|e| match map.get::<&str, CBOR>(key) {
                None => SiteRootError::MissingField(key),
                Some(_) => SiteRootError::Structural(format!("field `{key}`: {e}")),
            })?;
    let bytes = bs.data().to_vec();
    if bytes.len() != expected_len {
        return Err(SiteRootError::WrongLength {
            field: key,
            got: bytes.len(),
            expected: expected_len,
        });
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use prudent_core::identity::derive_keyset_from_seed;

    fn fixture_site_root() -> SiteRootPubkey {
        let (typed, _) = derive_keyset_from_seed([0xA7; 32]);
        SiteRootPubkey::new(
            DidUri::new("did:web:site-a.example.com").unwrap(),
            KeySetBytes::from(&typed),
        )
    }

    #[test]
    fn round_trip_encode_decode_is_byte_identical() {
        let original = fixture_site_root();
        let bytes = original.encode();
        let decoded = SiteRootPubkey::decode(&bytes).expect("decode round-trip");
        assert_eq!(decoded, original);
        // Re-encoding the decoded form produces byte-identical
        // output (dCBOR determinism / L5 — the same data structure
        // always maps to the same bytes).
        assert_eq!(decoded.encode(), bytes);
    }

    #[test]
    fn decode_rejects_oversize_input() {
        let huge = vec![0u8; MAX_SITE_ROOT_PUBKEY_BYTES + 1];
        let err = SiteRootPubkey::decode(&huge).unwrap_err();
        assert!(matches!(err, SiteRootError::Codec(_)), "got {err:?}");
    }

    #[test]
    fn decode_rejects_unsupported_version() {
        // Tweak a valid encoding to bump the version.
        let mut m = Map::new();
        m.insert("v", 99u64);
        m.insert("site_did", "did:web:x".to_string());
        let zeros = vec![0u8; MLDSA44_PUBKEY_LEN];
        let zeros_mlkem = vec![0u8; MLKEM768_PUBKEY_LEN];
        m.insert("ed25519", ByteString::from(&[0u8; 32][..]));
        m.insert("mldsa", ByteString::from(zeros.as_slice()));
        m.insert("x25519", ByteString::from(&[0u8; 32][..]));
        m.insert("mlkem", ByteString::from(zeros_mlkem.as_slice()));
        let cbor: CBOR = m.into();
        let bytes = cbor.to_cbor_data();
        let err = SiteRootPubkey::decode(&bytes).unwrap_err();
        assert!(
            matches!(
                err,
                SiteRootError::UnsupportedVersion {
                    got: 99,
                    expected: 1
                }
            ),
            "got {err:?}"
        );
    }

    #[test]
    fn decode_rejects_wrong_length_pubkey() {
        let mut m = Map::new();
        m.insert("v", 1u64);
        m.insert("site_did", "did:web:x".to_string());
        m.insert("ed25519", ByteString::from(&[0u8; 31][..])); // wrong: 31 vs 32
        let zeros = vec![0u8; MLDSA44_PUBKEY_LEN];
        let zeros_mlkem = vec![0u8; MLKEM768_PUBKEY_LEN];
        m.insert("mldsa", ByteString::from(zeros.as_slice()));
        m.insert("x25519", ByteString::from(&[0u8; 32][..]));
        m.insert("mlkem", ByteString::from(zeros_mlkem.as_slice()));
        let cbor: CBOR = m.into();
        let bytes = cbor.to_cbor_data();
        let err = SiteRootPubkey::decode(&bytes).unwrap_err();
        match err {
            SiteRootError::WrongLength {
                field: "ed25519",
                got: 31,
                expected: 32,
            } => {}
            other => panic!("expected WrongLength on ed25519, got {other:?}"),
        }
    }

    #[test]
    fn decode_rejects_missing_field() {
        let mut m = Map::new();
        m.insert("v", 1u64);
        m.insert("site_did", "did:web:x".to_string());
        // Omit ed25519.
        let zeros = vec![0u8; MLDSA44_PUBKEY_LEN];
        let zeros_mlkem = vec![0u8; MLKEM768_PUBKEY_LEN];
        m.insert("mldsa", ByteString::from(zeros.as_slice()));
        m.insert("x25519", ByteString::from(&[0u8; 32][..]));
        m.insert("mlkem", ByteString::from(zeros_mlkem.as_slice()));
        let cbor: CBOR = m.into();
        let bytes = cbor.to_cbor_data();
        let err = SiteRootPubkey::decode(&bytes).unwrap_err();
        assert!(
            matches!(err, SiteRootError::MissingField("ed25519")),
            "got {err:?}"
        );
    }

    #[cfg(feature = "admission-trust")]
    #[test]
    fn to_trusted_root_preserves_did_and_keyset() {
        let original = fixture_site_root();
        let tr = original.to_trusted_root();
        assert_eq!(tr.site, original.site_did);
        assert_eq!(tr.root_pubkeys, original.root_keyset);
    }

    #[test]
    fn load_from_file_round_trip() {
        use std::io::Write as _;
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("site_root.cbor");
        let original = fixture_site_root();
        {
            let mut f = std::fs::File::create(&path).expect("create");
            f.write_all(&original.encode()).expect("write");
        }
        let loaded = SiteRootPubkey::load_from_file(&path).expect("load");
        assert_eq!(loaded, original);
    }
}

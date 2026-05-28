//! Daemon-side trust-anchor loaders (3-D.3c.0b onward).
//!
//! `prudent-meshd` reads three trust-relevant artifacts at startup
//! per ADR-0068 §4:
//!
//! 1. Site root pubkey envelope (`cfg.site_root_pubkey_path`,
//!    CBOR per ADR-0071) — handled by [`load_site_root_pubkey`]
//!    here.
//! 2. Signed bootstrap list (`cfg.bootstrap_list_path`, CBOR per
//!    ADR-0064) — handled by `run_daemon` directly (already wired
//!    in Wave C; the `network_gid` extraction lives there too).
//! 3. Member VC(s) (`cfg.member_vc_paths`, CBOR per ADR-0059) —
//!    handled by `load_member_vc` (lands in 3-D.3c.0c).
//!
//! All three loads are fatal-on-failure at daemon startup per
//! ADR-0068 §4: "if any are missing or fail signature verification,
//! the daemon refuses to start with a discriminated error pointing
//! at the failed path." That posture also drives the
//! `handle_sighup_reload` upgrade from a metadata-only probe to a
//! full decode — operators get the same hard rejection at SIGHUP
//! time that they would on a fresh restart, before they discover
//! the breakage by restarting.

#![cfg(all(unix, not(madsim)))]

use std::path::{Path, PathBuf};

use prudent_core::codec::cose::HybridEnvelope44;

use crate::trust::SiteRootPubkey;

use super::DaemonError;

/// L7 cap on the on-disk encoded Member VC envelope. A
/// `HybridEnvelope44`'s fixed overhead is ~2484 bytes (64-byte
/// Ed25519 sig + 2420-byte ML-DSA-44 sig); the credential payload
/// itself is bounded by
/// [`prudent_core::credentials::MAX_CREDENTIAL_PAYLOAD`] (64 KiB).
/// 80 KiB gives generous CBOR-framing headroom while still
/// rejecting an adversarially-padded fixture before the codec
/// layer would.
pub const MAX_MEMBER_VC_BYTES: usize = 80 * 1024;

/// Read + decode the [`SiteRootPubkey`] at `path`. Wraps
/// [`SiteRootPubkey::load_from_file`] into the daemon's
/// path-bearing error type so journald entries point at the offending
/// file when the operator typos a config path.
///
/// Synchronous — the file is bounded at < 8 KiB
/// ([`crate::trust::MAX_SITE_ROOT_PUBKEY_BYTES`]) so the blocking
/// window is negligible. Callers inside an async runtime that want
/// to be strict about no-blocking-IO-in-async (the
/// `handle_sighup_reload` discipline) wrap in
/// `tokio::task::spawn_blocking`.
pub fn load_site_root_pubkey(path: &Path) -> Result<SiteRootPubkey, DaemonError> {
    SiteRootPubkey::load_from_file(path).map_err(|source| DaemonError::SiteRootLoad {
        path: path.to_path_buf(),
        source,
    })
}

/// Validate-only variant: load + decode + discard. Used by
/// `handle_sighup_reload` to surface a corrupted file as a `warn!`
/// without disturbing the running runtime's already-loaded copy.
pub fn validate_site_root_pubkey(path: &Path) -> Result<(), DaemonError> {
    load_site_root_pubkey(path).map(|_| ())
}

// ---- Member VC loaders (3-D.3c.0c) ---------------------------------------

/// Discriminated reasons a Member VC file on disk can fail to load.
#[derive(Debug, thiserror::Error)]
pub enum MemberVcError {
    /// File I/O failure.
    #[error("read member_vc file: {0}")]
    Io(#[from] std::io::Error),
    /// File body exceeded [`MAX_MEMBER_VC_BYTES`] before the codec
    /// layer ran. Surfaced explicitly so the operator's journald
    /// entry distinguishes "your file is huge" from "your file is
    /// malformed CBOR".
    #[error("body size {got} exceeds cap {max}", max = MAX_MEMBER_VC_BYTES)]
    TooLarge { got: usize },
    /// Envelope structural decode failed —
    /// [`HybridEnvelope44::decode`] rejected the bytes (wrong COSE
    /// alg id, single-Sig stripping attempt, malformed structure,
    /// or wrong-length signature buffers).
    #[error("envelope decode: {0}")]
    Envelope(#[from] prudent_core::codec::cose::EnvelopeError),
}

/// Read + decode a Member VC `HybridEnvelope44` at `path`. Wraps
/// the codec-layer error into the daemon's path-bearing variant
/// for journald visibility.
///
/// **Structural decode only.** This step proves the bytes are a
/// well-formed COSE_Sign envelope with the correct hybrid algorithm
/// pair (L4 stripping defence stays in force at decode time per
/// `prudent_core::codec::cose` discipline). It does NOT verify the
/// inner credential's signature, check temporal validity, walk the
/// X-Site TC chain, query the status list, or verify Rekor
/// inclusion — all of that is the admission `Verifier`'s job,
/// wired in 3-D.3c.2+. Structural decode at startup is the fast
/// "would the verifier even look at this?" canary.
pub fn load_member_vc(path: &Path) -> Result<HybridEnvelope44, DaemonError> {
    let bytes = std::fs::read(path).map_err(|source| DaemonError::MemberVcLoad {
        path: path.to_path_buf(),
        source: MemberVcError::Io(source),
    })?;
    if bytes.len() > MAX_MEMBER_VC_BYTES {
        return Err(DaemonError::MemberVcLoad {
            path: path.to_path_buf(),
            source: MemberVcError::TooLarge { got: bytes.len() },
        });
    }
    HybridEnvelope44::decode(&bytes).map_err(|source| DaemonError::MemberVcLoad {
        path: path.to_path_buf(),
        source: MemberVcError::Envelope(source),
    })
}

/// Vector variant: load every path in `paths` in order, returning
/// the loaded envelopes. Fails fast on the first file that
/// doesn't load (`DaemonError::MemberVcLoad` carries the offending
/// path). Mirrors `cfg.member_vc_paths` shape.
pub fn load_member_vcs(paths: &[PathBuf]) -> Result<Vec<HybridEnvelope44>, DaemonError> {
    paths.iter().map(|p| load_member_vc(p)).collect()
}

/// Validate-only variant: load + decode + discard. Used by
/// `handle_sighup_reload` to surface per-VC file corruption as
/// a `warn!` without disturbing the running runtime's already-
/// loaded copies.
pub fn validate_member_vc(path: &Path) -> Result<(), DaemonError> {
    load_member_vc(path).map(|_| ())
}

// ---- Helpers re-exported for the test fixtures ---------------------------

/// Resolve a `SiteRootError` to its triggering path for tests +
/// future operator log formatting. Keeps the test-side pattern
/// matching one level shallower than reaching into the boxed
/// `DaemonError`.
pub fn site_root_load_path(err: &DaemonError) -> Option<&PathBuf> {
    match err {
        DaemonError::SiteRootLoad { path, .. } => Some(path),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust::SiteRootError;
    use prudent_core::credentials::DidUri;
    use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes};

    fn write_valid_site_root(dir: &Path) -> PathBuf {
        let path = dir.join("site-root.cbor");
        let (typed, _) = derive_keyset_from_seed([0xAB; 32]);
        let sr = SiteRootPubkey::new(
            DidUri::new("did:web:test.example.com").unwrap(),
            KeySetBytes::from(&typed),
        );
        std::fs::write(&path, sr.encode()).expect("write site-root");
        path
    }

    #[test]
    fn load_site_root_pubkey_round_trips() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = write_valid_site_root(dir.path());
        let sr = load_site_root_pubkey(&path).expect("load");
        assert_eq!(sr.site_did.as_str(), "did:web:test.example.com");
    }

    #[test]
    fn load_site_root_pubkey_missing_file_surfaces_path() {
        let bogus = std::path::PathBuf::from("/nonexistent/site-root.cbor");
        let err = load_site_root_pubkey(&bogus).unwrap_err();
        match &err {
            DaemonError::SiteRootLoad {
                path,
                source: SiteRootError::Io(_),
            } => {
                assert_eq!(path, &bogus);
            }
            other => panic!("expected SiteRootLoad(Io), got {other:?}"),
        }
        assert_eq!(site_root_load_path(&err), Some(&bogus));
    }

    #[test]
    fn load_site_root_pubkey_corrupted_bytes_surfaces_decode_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("site-root.cbor");
        std::fs::write(&path, b"\x00\x01\x02\x03 not cbor").expect("write garbage");
        let err = load_site_root_pubkey(&path).unwrap_err();
        match err {
            DaemonError::SiteRootLoad {
                source: SiteRootError::Codec(_) | SiteRootError::Structural(_),
                ..
            } => {}
            other => panic!("expected SiteRootLoad(Codec|Structural), got {other:?}"),
        }
    }

    #[test]
    fn validate_site_root_pubkey_is_a_thin_wrapper() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = write_valid_site_root(dir.path());
        validate_site_root_pubkey(&path).expect("validate ok");
    }

    /// Build a structurally valid `HybridEnvelope44` for fixture
    /// use. Payload + signatures are zeroed — this is the
    /// "decodes cleanly, would fail crypto-verify" fixture the
    /// daemon's 3-D.3c.0c loader expects (verifier-side checks
    /// land in 3-D.3c.2+).
    fn fixture_member_vc_envelope() -> HybridEnvelope44 {
        use prudent_core::crypto::hybrid::HybridSignature44;
        let signature =
            HybridSignature44::new([0u8; 64], vec![0u8; 2420]).expect("valid sig lengths");
        HybridEnvelope44 {
            payload: vec![0x42; 16],
            signature,
        }
    }

    fn write_member_vc_envelope(dir: &Path, filename: &str) -> PathBuf {
        let path = dir.join(filename);
        let env = fixture_member_vc_envelope();
        let bytes = env.encode().expect("encode envelope");
        std::fs::write(&path, bytes).expect("write member vc");
        path
    }

    #[test]
    fn load_member_vc_round_trips() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = write_member_vc_envelope(dir.path(), "vc.cbor");
        let env = load_member_vc(&path).expect("load");
        assert_eq!(env.payload, vec![0x42; 16]);
        assert_eq!(env.signature.ed25519, [0u8; 64]);
        assert_eq!(env.signature.mldsa, vec![0u8; 2420]);
    }

    #[test]
    fn load_member_vc_missing_file_surfaces_path() {
        let bogus = std::path::PathBuf::from("/nonexistent/vc.cbor");
        let err = load_member_vc(&bogus).unwrap_err();
        match err {
            DaemonError::MemberVcLoad {
                path,
                source: MemberVcError::Io(_),
            } => assert_eq!(path, bogus),
            other => panic!("expected MemberVcLoad(Io), got {other:?}"),
        }
    }

    #[test]
    fn load_member_vc_oversize_rejected_before_codec() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vc.cbor");
        let huge = vec![0u8; MAX_MEMBER_VC_BYTES + 1];
        std::fs::write(&path, huge).expect("write huge");
        let err = load_member_vc(&path).unwrap_err();
        match err {
            DaemonError::MemberVcLoad {
                source: MemberVcError::TooLarge { got },
                ..
            } => assert_eq!(got, MAX_MEMBER_VC_BYTES + 1),
            other => panic!("expected MemberVcLoad(TooLarge), got {other:?}"),
        }
    }

    #[test]
    fn load_member_vc_corrupted_bytes_surfaces_envelope_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vc.cbor");
        std::fs::write(&path, b"not a valid COSE_Sign envelope").expect("write garbage");
        let err = load_member_vc(&path).unwrap_err();
        match err {
            DaemonError::MemberVcLoad {
                source: MemberVcError::Envelope(_),
                ..
            } => {}
            other => panic!("expected MemberVcLoad(Envelope), got {other:?}"),
        }
    }

    #[test]
    fn load_member_vcs_loads_all_paths_in_order() {
        let dir = tempfile::tempdir().expect("tempdir");
        let p1 = write_member_vc_envelope(dir.path(), "vc1.cbor");
        let p2 = write_member_vc_envelope(dir.path(), "vc2.cbor");
        let envs = load_member_vcs(&[p1, p2]).expect("load");
        assert_eq!(envs.len(), 2);
    }

    #[test]
    fn load_member_vcs_fails_fast_on_first_bad_path() {
        let dir = tempfile::tempdir().expect("tempdir");
        let good = write_member_vc_envelope(dir.path(), "good.cbor");
        let bad = std::path::PathBuf::from("/nonexistent/vc.cbor");
        // Good first, bad second — should fail on the second
        // entry (collect short-circuits).
        let err = load_member_vcs(&[good.clone(), bad.clone()]).unwrap_err();
        match err {
            DaemonError::MemberVcLoad { path, .. } => assert_eq!(path, bad),
            other => panic!("expected MemberVcLoad on bad path, got {other:?}"),
        }
    }

    #[test]
    fn validate_member_vc_is_a_thin_wrapper() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = write_member_vc_envelope(dir.path(), "vc.cbor");
        validate_member_vc(&path).expect("validate ok");
    }
}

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

use crate::trust::{SiteRootPubkey, TrustMode};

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

// ---- Admission Verifier construction (3-D.3c.1) --------------------------

/// Build an admission [`prudent_admission::verifier::Verifier`]
/// from a loaded [`SiteRootPubkey`].
///
/// The Verifier is seeded with:
///   - **One trusted root** (the loaded Site root). Multi-Site
///     federation lands later — for now the daemon trusts exactly
///     the one Site whose pubkey is in `cfg.site_root_pubkey_path`.
///   - **An empty in-process status provider** (`InMemoryStatusProvider`).
///     No revocation buckets are wired; the verifier's status-list
///     check will fail-closed on any credential whose status list
///     it doesn't have. Production wiring (HTTPS fetch from the
///     issuer's `did:web` `StatusList2025` service entry) is a
///     deferred follow-up — 3-D.3c.4's admission-trust e2e will
///     pre-seed the buckets explicitly.
///   - **An empty in-process STH cache** (`MemorySTHCache`).
///     Inclusion-proof verification will fail-closed without a
///     pre-warmed checkpoint. Same production-wiring caveat as the
///     status provider; 3-D.3c.4 pre-seeds.
///   - **A caller-supplied `rekor_log_id`.** Until the daemon
///     resolves the issuer Site's `did:web` `RekorV2` service
///     entry, callers stub this with a fixed value (typically
///     all-zeros for in-process tests). Wiring the real
///     log-id discovery is a deferred follow-up.
///
/// **The returned verifier admits nothing in production yet.** It
/// will fail every `verify()` at the status-list or Rekor step
/// because the in-process stubs are empty. The structural intent
/// is to land the Verifier-construction surface so 3-D.3c.2 can
/// wire `TrustMode::AdmissionGated { verifier, required_scope }`
/// without a follow-on signature change. Tests in 3-D.3c.4 pre-
/// seed the stubs to drive end-to-end admission.
///
/// Feature-gated on `admission-trust` because `Verifier` lives in
/// `prudent-admission` and the daemon's default build doesn't link
/// it.
#[cfg(feature = "admission-trust")]
pub fn build_admission_verifier(
    site_root: &SiteRootPubkey,
    rekor_log_id: prudent_admission::transparency::LogId,
) -> std::sync::Arc<prudent_admission::verifier::Verifier> {
    use prudent_admission::transparency::{MemorySTHCache, STHCache};
    use prudent_admission::verifier::{InMemoryStatusProvider, StatusBucketProvider, Verifier};
    use std::sync::Arc;

    let trusted_roots = vec![site_root.to_trusted_root()];
    let status_provider: Arc<dyn StatusBucketProvider> =
        Arc::new(InMemoryStatusProvider::new());
    let sth_cache: Arc<dyn STHCache> = Arc::new(MemorySTHCache::new());
    Arc::new(Verifier::new(
        trusted_roots,
        status_provider,
        sth_cache,
        rekor_log_id,
    ))
}

// ---- TrustMode selection (3-D.3c.2) -------------------------------------

/// Build the [`TrustMode`] the daemon publishes into its
/// [`crate::quic::PeerEndpoint`] at boot time.
///
/// The selection is a compile-time switch on the `admission-trust`
/// Cargo feature, NOT a runtime knob — choosing trust modes via
/// config would be a silent-degradation foot-gun per ADR-0068 §4:
/// an operator who set `trust = "tofu_open"` in a config file
/// expected to gate VC presentation would discover the
/// misconfiguration only when an unverified peer joined. Cargo
/// features make the choice visible at `cargo build` time + at the
/// `prudent-meshd --version` surface (deferred follow-up).
///
/// - **`admission-trust` ON** →
///   [`TrustMode::AdmissionGated`] with
///   [`build_admission_verifier`]'s output as the verifier and
///   `Scope::admission("mesh.peer")` as the required scope. Matches
///   the in-process VC-handshake tests in
///   `tests/vc_handshake.rs` + ADR-0069 §6.
/// - **`admission-trust` OFF** → [`TrustMode::TofuOpen`]. The
///   daemon's pre-admission posture (TOFU on the L15-bound hybrid
///   cert; no post-handshake VC exchange). Used by phases 1 / 2
///   builds + by operator deployments that haven't yet provisioned
///   trust anchors.
///
/// **`rekor_log_id` placeholder.** Until the daemon resolves the
/// issuer Site's `did:web` `RekorV2` service entry — a deferred
/// follow-up — the verifier is constructed with `LogId::new([0u8;
/// 32])`. This is **not** a security shortcut: the in-process
/// `MemorySTHCache` stub is empty, so the verifier's Rekor-inclusion
/// step fails-closed on every credential it sees, log-id mismatch
/// or no. The structural plumbing lands here; 3-D.3c.4's
/// admission-trust e2e pre-seeds the STH cache + status provider +
/// LogId explicitly to drive admission end-to-end.
pub fn build_trust_mode(site_root: &SiteRootPubkey) -> TrustMode {
    #[cfg(feature = "admission-trust")]
    {
        use prudent_admission::transparency::LogId;
        use prudent_core::capability::Scope;

        // 3-D.3c.3 (review followup): warn loudly that the stub
        // all-zero `LogId` is in effect. This is NOT a security
        // shortcut today — the in-process `MemorySTHCache` is empty,
        // so the verifier's Rekor-inclusion step fails-closed on
        // every credential regardless of log-id match. The risk is
        // sequencing: when the STH-cache wiring lands and a real
        // STH is pre-seeded, the all-zero `LogId` becomes the gate
        // that silently rejects every credential. The boot warn is
        // the operator's "this build does not yet talk to a real
        // Rekor log" canary; remove the log line in the commit that
        // wires real `did:web`-resolved `RekorV2` log-id discovery.
        tracing::warn!(
            site_did = %site_root.site_did.as_str(),
            "build_trust_mode: admission verifier built with stub rekor_log_id = [0u8; 32]. \
             Every credential will fail Rekor-inclusion verification until real did:web \
             RekorV2 log-id discovery ships (deferred follow-up after 3-D.3c)."
        );

        let verifier = build_admission_verifier(site_root, LogId::new([0u8; 32]));
        let required_scope = Scope::admission("mesh.peer")
            .expect("mesh.peer is a valid admission scope (compile-time string)");
        TrustMode::AdmissionGated {
            verifier,
            required_scope,
        }
    }
    #[cfg(not(feature = "admission-trust"))]
    {
        let _ = site_root;
        TrustMode::TofuOpen
    }
}

/// Short label for a [`TrustMode`] suitable for the boot log line.
/// Kept separate from `TrustMode`'s `Debug` impl because the boot
/// log wants a single bare word, not the debug-struct shape the
/// runner uses elsewhere.
pub fn trust_mode_label(mode: &TrustMode) -> &'static str {
    match mode {
        TrustMode::TofuOpen => "TofuOpen",
        #[cfg(feature = "admission-trust")]
        TrustMode::AdmissionGated { .. } => "AdmissionGated",
        #[cfg(feature = "admission-trust")]
        TrustMode::Disaster { .. } => "Disaster",
    }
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
    ///
    /// **Scope of this fixture.** Appropriate ONLY for testing the
    /// structural-decode layer (loader IO, error path discrimination,
    /// L7 caps). If you need a fixture that survives the verifier's
    /// 8-step pipeline — hybrid signature verification, chain walk,
    /// status-list check, Rekor inclusion — reach past structural
    /// decode and use `tests/vc_handshake.rs`'s real-keyed fixture
    /// builder, or land your test inside the 3-D.3c.4 admission-trust
    /// e2e harness instead. The zero-signature shape used here would
    /// fail every crypto check at the verifier.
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

    /// `build_admission_verifier` produces a `Verifier` carrying the
    /// loaded Site root in its trusted-roots set. The verifier's
    /// `verify()` call will fail-closed on the empty in-process
    /// status + STH stubs — 3-D.3c.4 will pre-seed those — but the
    /// shape of the build is verifiable here without driving any
    /// admission flow.
    #[cfg(feature = "admission-trust")]
    #[test]
    fn build_admission_verifier_carries_the_loaded_site_root() {
        use prudent_admission::transparency::LogId;

        let dir = tempfile::tempdir().expect("tempdir");
        let path = write_valid_site_root(dir.path());
        let site_root = load_site_root_pubkey(&path).expect("load");
        let verifier = build_admission_verifier(&site_root, LogId::new([0u8; 32]));
        let roots = verifier.trusted_roots();
        assert_eq!(roots.len(), 1, "single Site root deployment");
        assert_eq!(roots[0].site, site_root.site_did);
        assert_eq!(roots[0].root_pubkeys, site_root.root_keyset);
    }

    /// `build_trust_mode` returns `AdmissionGated` when the
    /// `admission-trust` feature is on, with the loaded Site root in
    /// the verifier's trusted-roots set and `mesh.peer` as the
    /// required scope. Negative invariant: must NOT return
    /// `TofuOpen` under this feature config (would silently open the
    /// daemon to unverified peers).
    #[cfg(feature = "admission-trust")]
    #[test]
    fn build_trust_mode_returns_admission_gated_under_feature() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = write_valid_site_root(dir.path());
        let site_root = load_site_root_pubkey(&path).expect("load");
        let mode = build_trust_mode(&site_root);
        match &mode {
            TrustMode::AdmissionGated {
                verifier,
                required_scope,
            } => {
                let roots = verifier.trusted_roots();
                assert_eq!(roots.len(), 1, "single Site root deployment");
                assert_eq!(roots[0].site, site_root.site_did);
                assert_eq!(
                    required_scope.as_string(),
                    "mesh.peer",
                    "ADR-0069 §6: peer-connect scope"
                );
            }
            other => panic!("expected AdmissionGated under admission-trust feature; got {other:?}"),
        }
        assert_eq!(trust_mode_label(&mode), "AdmissionGated");
    }

    /// Without the `admission-trust` feature, `build_trust_mode`
    /// must return `TofuOpen`. The negative invariant is enforced
    /// at the type level (the `AdmissionGated` variant doesn't
    /// exist in this build), but the explicit assertion guards
    /// against a future variant being mis-routed here.
    #[cfg(not(feature = "admission-trust"))]
    #[test]
    fn build_trust_mode_returns_tofu_open_without_feature() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = write_valid_site_root(dir.path());
        let site_root = load_site_root_pubkey(&path).expect("load");
        let mode = build_trust_mode(&site_root);
        assert!(matches!(mode, TrustMode::TofuOpen));
        assert_eq!(trust_mode_label(&mode), "TofuOpen");
    }
}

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

/// Open protected history on the production blocking-I/O pool.
#[cfg(all(feature = "admission-trust", not(madsim)))]
pub async fn open_status_history_async(
    site_root: SiteRootPubkey,
    config: Option<super::config::StatusHistoryConfig>,
) -> Result<prudent_admission::verifier::StatusHistory, DaemonError> {
    tokio::task::spawn_blocking(move || open_status_history(&site_root, config.as_ref()))
        .await
        .map_err(|_| DaemonError::BlockingStartup("open status history"))?
}

/// Open existing configured history with the Site's explicit status key pin.
/// Missing or invalid state fails closed; this function never initializes it.
#[cfg(feature = "admission-trust")]
pub fn open_status_history(
    site_root: &SiteRootPubkey,
    config: Option<&super::config::StatusHistoryConfig>,
) -> Result<prudent_admission::verifier::StatusHistory, DaemonError> {
    let config = config.ok_or(super::config::ConfigError::MissingStatusHistory)?;
    config.validate()?;
    let pins = crate::trust::admission_snapshot::pinned_site_key(site_root).map_err(|source| {
        DaemonError::AdmissionSnapshotLoad {
            path: config.path.clone(),
            source,
        }
    })?;
    let id = config
        .id
        .parse()
        .map_err(|e: prudent_admission::verifier::StatusHistoryError| {
            DaemonError::StatusHistory {
                path: config.path.clone(),
                source: Box::new(e.into()),
            }
        })?;
    prudent_admission::verifier::StatusHistory::open_existing(&config.path, id, pins).map_err(
        |source| DaemonError::StatusHistory {
            path: config.path.clone(),
            source: Box::new(source),
        },
    )
}

/// Build the single-Site admission verifier from configured seed evidence.
/// With a snapshot, require explicit durable history, verify all seeded buckets
/// against the Site pin, and use the live file-backed status/STH providers.
/// Without a snapshot, retain the explicit admits-nobody boot stub (ADR-0080).
/// Authoritative online source discovery remains a separate delivery gate.
#[cfg(feature = "admission-trust")]
pub fn build_admission_verifier(
    site_root: &SiteRootPubkey,
    snapshot_path: Option<&Path>,
    status_history: Option<&super::config::StatusHistoryConfig>,
    now_ms: u64,
) -> Result<std::sync::Arc<prudent_admission::verifier::Verifier>, DaemonError> {
    match snapshot_path {
        Some(path) => {
            let snapshot = load_admission_snapshot(path)?;
            // Restore the admits-nobody boot canary (deleted when the
            // fail-closed stub warn moved to the `None` arm): a configured
            // snapshot with NO seeded STH builds a verifier that fails every
            // credential at the Rekor-inclusion step, so it admits NOBODY —
            // exactly the silent failure the operator needs pointed at the
            // seed file, not left to debug from a mesh that never converges.
            // (A *stale* STH — observed_at older than the 24h nominal window —
            // is the same admits-nobody outcome, but is no longer a permanent
            // boot cliff: #6's file-backed STH cache re-reads the file live, so
            // an operator refreshing the snapshot's STH resets the window
            // without a restart. The seeded `observed_at_ms` is logged below so
            // an operator can eyeball freshness at boot.)
            match &snapshot.rekor_sth {
                None => tracing::warn!(
                    path = %path.display(),
                    site_did = %site_root.site_did.as_str(),
                    "build_admission_verifier: admission_snapshot has NO seeded STH — \
                     every credential will fail Rekor-inclusion verification and the \
                     verifier will admit NOBODY. Re-seed the snapshot with a fresh STH \
                     (ADR-0080)."
                ),
                Some(sth) => tracing::info!(
                    path = %path.display(),
                    sth_observed_at_ms = sth.observed_at_ms,
                    "build_admission_verifier: seeded STH loaded (admission active)"
                ),
            }
            // M4.2: the verifier's status provider re-reads the snapshot file
            // on every fetch, so an operator's out-of-band revocation (rewrite
            // the file) propagates to the admission gate — a revoked peer can
            // no longer re-connect — without a daemon restart. The same
            // provider Arc is what the RevocationPoller (M4.2b) will share.
            let provider = crate::trust::admission_snapshot::build_file_status_provider(
                path,
                open_status_history(site_root, status_history)?,
            )
            .map_err(|source| DaemonError::AdmissionSnapshotLoad {
                path: path.to_path_buf(),
                source,
            })?;
            // #6: a LIVE file-backed STH cache — re-reads the snapshot's
            // rekor_sth on every lookup, so an operator refreshing the STH
            // (bumping observed_at) resets the staleness window without a
            // restart. This is what turns the boot-time "stale STH admits
            // nobody" cliff into a live, operator-refreshable window.
            let sth_cache = crate::trust::admission_snapshot::build_file_sth_cache(path);
            // A bucket that fails site-signature verification (or a
            // structurally-broken envelope) is fatal at boot, path-attributed
            // so the operator's journald entry points at the seed file.
            snapshot
                .build_verifier(
                    vec![site_root.to_trusted_root()],
                    provider,
                    sth_cache,
                    now_ms,
                )
                .map_err(|source| DaemonError::AdmissionSnapshotLoad {
                    path: path.to_path_buf(),
                    source,
                })
        }
        None => Ok(build_stub_verifier(site_root)),
    }
}

/// Load + decode the seeded [`AdmissionSnapshot`](crate::trust::AdmissionSnapshot)
/// at `path`, wrapping any failure in the path-bearing
/// [`DaemonError::AdmissionSnapshotLoad`] for journald visibility. Bounded
/// I/O (≤ [`crate::trust::MAX_ADMISSION_SNAPSHOT_BYTES`]).
#[cfg(feature = "admission-trust")]
pub fn load_admission_snapshot(
    path: &Path,
) -> Result<crate::trust::AdmissionSnapshot, DaemonError> {
    crate::trust::AdmissionSnapshot::load_from_file(path).map_err(|source| {
        DaemonError::AdmissionSnapshotLoad {
            path: path.to_path_buf(),
            source,
        }
    })
}

/// The historical fail-closed stub: a real `Verifier` seeded with an empty
/// status provider, an empty STH cache, and an all-zero `LogId`. It admits
/// nothing (fails at the status-list / Rekor step on every credential). Used
/// when no `admission_snapshot_path` is configured. See ADR-0080 for why
/// this is retained (backward-compatible TOFU-adjacent boots) rather than
/// made a hard error.
#[cfg(feature = "admission-trust")]
fn build_stub_verifier(
    site_root: &SiteRootPubkey,
) -> std::sync::Arc<prudent_admission::verifier::Verifier> {
    use prudent_admission::transparency::{LogId, MemorySTHCache, STHCache};
    use prudent_admission::verifier::{InMemoryStatusProvider, StatusBucketProvider, Verifier};
    use std::sync::Arc;

    tracing::warn!(
        site_did = %site_root.site_did.as_str(),
        "build_admission_verifier: no admission_snapshot_path configured — \
         verifier uses the fail-closed stub (empty status/STH + all-zero LogId) \
         and will admit NOBODY. Seed cfg.admission_snapshot_path (ADR-0080) to \
         enable admission."
    );

    let trusted_roots = vec![site_root.to_trusted_root()];
    let status_provider: Arc<dyn StatusBucketProvider> = Arc::new(InMemoryStatusProvider::new());
    let sth_cache: Arc<dyn STHCache> = Arc::new(MemorySTHCache::new());
    Arc::new(Verifier::new(
        trusted_roots,
        status_provider,
        sth_cache,
        LogId::new([0u8; 32]),
    ))
}

// ---- TrustMode selection (3-D.3c.2) -------------------------------------

/// Build the startup trust mode on the production blocking-I/O pool.
#[cfg(not(madsim))]
pub async fn build_trust_mode_async(
    site_root: SiteRootPubkey,
    snapshot: Option<std::path::PathBuf>,
    history: Option<super::config::StatusHistoryConfig>,
    now_ms: u64,
) -> Result<TrustMode, DaemonError> {
    tokio::task::spawn_blocking(move || {
        build_trust_mode(&site_root, snapshot.as_deref(), history.as_ref(), now_ms)
    })
    .await
    .map_err(|_| DaemonError::BlockingStartup("build admission trust mode"))?
}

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
/// **M4.1 (ADR-0080): `admission_snapshot_path`.** When set (and
/// `admission-trust` is on), the verifier is built from the seeded
/// [`AdmissionSnapshot`](crate::trust::AdmissionSnapshot) — real status
/// buckets (verified against the Site root), a seeded STH, and the
/// snapshot's real `LogId` — and admits legitimately-issued members. When
/// `None`, [`build_admission_verifier`] falls back to the fail-closed stub
/// (empty providers + all-zero `LogId`) and emits a loud boot warn: the
/// daemon admits nobody. Real `did:web`-resolved `RekorV2` `LogId`
/// discovery (replacing the seeded `LogId` with an online-resolved one) is
/// the deferred M4.4 follow-up; it does not gate this seeded floor.
///
/// Returns [`DaemonError::AdmissionSnapshotLoad`] (path-attributed) if the
/// snapshot fails to load or a seeded bucket fails site-signature
/// verification — fatal at boot per ADR-0068 §4.
pub fn build_trust_mode(
    site_root: &SiteRootPubkey,
    admission_snapshot_path: Option<&Path>,
    status_history: Option<&super::config::StatusHistoryConfig>,
    now_ms: u64,
) -> Result<TrustMode, DaemonError> {
    #[cfg(feature = "admission-trust")]
    {
        use prudent_core::capability::Scope;

        let verifier =
            build_admission_verifier(site_root, admission_snapshot_path, status_history, now_ms)?;
        let required_scope = Scope::admission("mesh.peer")
            .expect("mesh.peer is a valid admission scope (compile-time string)");
        Ok(TrustMode::AdmissionGated {
            verifier,
            required_scope,
        })
    }
    #[cfg(not(feature = "admission-trust"))]
    {
        let _ = (site_root, admission_snapshot_path, status_history, now_ms);
        Ok(TrustMode::TofuOpen)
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
    fn build_admission_verifier_stub_carries_the_loaded_site_root() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = write_valid_site_root(dir.path());
        let site_root = load_site_root_pubkey(&path).expect("load");
        // `None` snapshot path → fail-closed stub, but the loaded Site root
        // is still the sole trusted root.
        let verifier = build_admission_verifier(&site_root, None, None, 0).expect("stub builds");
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
        // `None` snapshot → fail-closed stub, but still AdmissionGated with
        // the loaded Site root + mesh.peer required scope.
        let mode = build_trust_mode(&site_root, None, None, 0).expect("build_trust_mode");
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

    /// M4.1 (ADR-0080) headline: the daemon's OWN provisioning path admits.
    /// Writing a seeded snapshot to disk and building the trust mode through
    /// `build_trust_mode(Some(path))` yields a FUNCTIONAL verifier — one that
    /// admits a legitimately-issued member — not the fail-closed stub. This
    /// closes the gap `runtime_admission_e2e.rs` leaves open (it INJECTS a
    /// pre-seeded verifier); here the verifier is built by the daemon from
    /// its own on-disk provisioning.
    #[cfg(feature = "admission-trust")]
    #[test]
    fn build_trust_mode_with_seeded_snapshot_admits_member() {
        use prudent_core::capability::Scope;

        let (snapshot, member_env, site_root, now_ms) =
            crate::trust::admission_snapshot::test_support::legit_member_setup();

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("admission-snapshot.cbor");
        std::fs::write(&path, snapshot.encode()).expect("write snapshot");

        let history_id = prudent_admission::verifier::StatusHistoryId::new([0xA2; 32]).unwrap();
        let history_path = dir.path().join("status.sqlite");
        prudent_admission::verifier::StatusHistory::initialize(&history_path, history_id).unwrap();
        let history = super::super::config::StatusHistoryConfig {
            path: history_path,
            id: history_id.to_string(),
        };
        let mode = build_trust_mode(&site_root, Some(&path), Some(&history), now_ms)
            .expect("functional trust mode builds");
        let verifier = match mode {
            TrustMode::AdmissionGated { verifier, .. } => verifier,
            _ => panic!("expected AdmissionGated with a seeded snapshot"),
        };
        let input = prudent_admission::verifier::VerifierInput::new(
            member_env,
            Scope::admission("mesh.peer").expect("scope"),
            prudent_core::clock::FixedClock::new(now_ms).decision(),
        );
        verifier
            .verify(input)
            .expect("daemon-provisioned verifier admits the legitimate member");
    }

    /// A corrupt snapshot file is fatal at boot (ADR-0068 §4): the daemon
    /// refuses to start with a path-attributed error rather than silently
    /// falling back to the fail-closed stub.
    #[cfg(feature = "admission-trust")]
    #[test]
    fn build_trust_mode_with_corrupt_snapshot_is_fatal() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sr_path = write_valid_site_root(dir.path());
        let site_root = load_site_root_pubkey(&sr_path).expect("load");

        let snap_path = dir.path().join("admission-snapshot.cbor");
        std::fs::write(&snap_path, b"\x00 not a valid snapshot").expect("write garbage");

        // `expect_err` would require `TrustMode: Debug` (it isn't), so match.
        let err = match build_trust_mode(&site_root, Some(&snap_path), None, 0) {
            Ok(_) => panic!("corrupt snapshot must be fatal at boot"),
            Err(e) => e,
        };
        assert!(
            matches!(
                err,
                DaemonError::AdmissionSnapshotLoad { ref path, .. } if path == &snap_path
            ),
            "expected path-attributed AdmissionSnapshotLoad, got {err:?}"
        );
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
        let mode = build_trust_mode(&site_root, None, None, 0).expect("build_trust_mode");
        assert!(matches!(mode, TrustMode::TofuOpen));
        assert_eq!(trust_mode_label(&mode), "TofuOpen");
    }
    #[cfg(feature = "admission-trust")]
    #[test]
    fn restarted_stock_provisioning_cannot_replay_a_pre_revocation_seed() {
        use prudent_admission::verifier::{
            StatusHistory, StatusHistoryId, VerifierError, VerifierInput,
        };
        use prudent_core::{
            capability::Scope,
            codec::{cose_sign1::Ed25519Envelope, CosePurpose},
            status_list::StatusListBucket,
        };
        use std::io::Write as _;
        let (mut snapshot, member, root, now) =
            crate::trust::admission_snapshot::test_support::legit_member_setup();
        let original = snapshot.encode();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("admission.cbor");
        let history_path = dir.path().join("status.sqlite");
        let id = StatusHistoryId::new([0xB2; 32]).unwrap();
        StatusHistory::initialize(&history_path, id).unwrap();
        let config = super::super::config::StatusHistoryConfig {
            path: history_path,
            id: id.to_string(),
        };
        std::fs::write(&path, &original).unwrap();
        let mode = build_trust_mode(&root, Some(&path), Some(&config), now).unwrap();
        let TrustMode::AdmissionGated { verifier, .. } = mode else {
            panic!("admission")
        };
        let input = || {
            VerifierInput::new(
                member.clone(),
                Scope::admission("mesh.peer").unwrap(),
                prudent_core::clock::FixedClock::new(now).decision(),
            )
        };
        verifier.verify(input()).unwrap();
        let env = Ed25519Envelope::decode(&snapshot.buckets[0].envelope_bytes).unwrap();
        let mut bucket = StatusListBucket::decode_payload(&env.payload).unwrap();
        let vc =
            prudent_core::credentials::MemberVC::decode_from_envelope(&member.envelope).unwrap();
        let mut bits = bucket.decompressed_bits().unwrap();
        let index = vc.status_list_ref.bucket_index as usize;
        bits[index / 8] |= 1 << (7 - index % 8);
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gzip.write_all(&bits).unwrap();
        bucket.bitstring = gzip.finish().unwrap();
        bucket.generation += 1;
        let (keys, secret) = prudent_core::identity::derive_keyset_from_seed([0x40; 32]);
        assert_eq!(keys.ed25519.as_bytes(), &root.root_keyset.ed25519);
        snapshot.buckets[0].envelope_bytes = Ed25519Envelope::sign(
            bucket.encode_payload(),
            CosePurpose::StatusBucket,
            &secret.ed25519,
        )
        .unwrap()
        .encode()
        .unwrap();
        std::fs::write(&path, snapshot.encode()).unwrap();
        assert!(matches!(
            verifier.verify(input()),
            Err(VerifierError::Revoked { .. })
        ));
        drop(verifier);
        std::fs::write(&path, original).unwrap();
        assert!(
            matches!(build_trust_mode(&root,Some(&path),Some(&config),now+1),Err(DaemonError::AdmissionSnapshotLoad {source:crate::trust::AdmissionSnapshotError::BucketVerify {reason,..},..}) if reason.contains("generation regressed"))
        );
    }
}

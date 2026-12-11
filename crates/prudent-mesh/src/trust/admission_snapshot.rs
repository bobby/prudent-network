//! `admission_snapshot` — mesh-side shim over the shared status-provider
//! home in `prudent-admission` (ADR-0084).
//!
//! The on-disk `AdmissionSnapshot` format + the live file-backed status/STH
//! providers were lifted to
//! [`prudent_admission::verifier::admission_snapshot`] so BOTH `prudent-meshd`
//! (this admission verifier) and `prudent-l2d` (the live membership feed,
//! ADR-0084 §3/§10) consume one implementation. This module re-exports that
//! surface and adapts mesh's [`SiteRootPubkey`] into the plane-agnostic inputs
//! the shared builders take — a pinned `{issuer_did → VerifyingKey}` map and a
//! `Vec<TrustedRoot>` — so existing `crate::trust::admission_snapshot::*` call
//! sites (including the `test_support` fixtures mesh's daemon tests consume)
//! keep working unchanged.

#[cfg(test)]
#[path = "../../../prudent-admission/tests/support/content.rs"]
pub(crate) mod content_log;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use ed25519_dalek::VerifyingKey;
use prudent_admission::verifier::StatusBucketProvider;
use prudent_core::credentials::DidUri;

use super::site_root::SiteRootPubkey;

pub use prudent_admission::verifier::admission_snapshot::{
    build_file_sth_cache, AdmissionSnapshot, AdmissionSnapshotError, SnapshotBucket,
    SnapshotFileStatusSource, SnapshotFileSthCache, SnapshotSth, ADMISSION_SNAPSHOT_TYPE,
    ADMISSION_SNAPSHOT_VERSION, MAX_ADMISSION_SNAPSHOT_BYTES, MAX_BUCKET_ENVELOPE_BYTES,
    MAX_SNAPSHOT_BUCKETS, MAX_SNAPSHOT_BUCKET_URL_LEN,
};

/// Build the pinned `{issuer_did → Ed25519 verifying key}` map for a Site
/// root — the input the shared `SignedStatusProvider` uses to authenticate
/// buckets. The mesh adapter over the plane-agnostic shared builders.
pub fn pinned_site_key(
    site_root: &SiteRootPubkey,
) -> Result<HashMap<DidUri, VerifyingKey>, AdmissionSnapshotError> {
    let key = VerifyingKey::from_bytes(&site_root.root_keyset.ed25519)
        .map_err(|_| AdmissionSnapshotError::SiteRootKeyInvalid)?;
    let mut pinned = HashMap::new();
    pinned.insert(site_root.site_did.clone(), key);
    Ok(pinned)
}

/// Build a live, file-backed status provider from the seeded snapshot at
/// `snapshot_path`, pinned to `site_root` — the mesh `SiteRootPubkey`-flavored
/// wrapper over
/// [`prudent_admission::verifier::admission_snapshot::build_file_status_provider`].
pub fn build_file_status_provider(
    snapshot_path: &Path,
    history: prudent_admission::verifier::StatusHistory,
) -> Result<Arc<dyn StatusBucketProvider>, AdmissionSnapshotError> {
    prudent_admission::verifier::admission_snapshot::build_file_status_provider(
        snapshot_path,
        history,
    )
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use prudent_core::transparency::LoggedEnvelope44;

    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write as _;

    // Previously reached through the module's own parent imports; now the
    // shared code lives in prudent-admission, so the fixtures name them here.
    use dcbor::{ByteString, Map, CBOR};
    use prudent_admission::transparency::cache::NOMINAL_TTL_SECS;
    use prudent_core::codec::cose_sign1::Ed25519Envelope;

    use prudent_core::capability::{Scope, ScopeSet};
    use prudent_core::codec::cose::HybridEnvelope44;
    use prudent_core::credentials::{DidUri, MemberVC, StatusListRef};

    use prudent_core::identity::{
        derive_keyset_from_seed, KeySetBytes, KeySetTyped, SecretKeyBundle,
    };
    use prudent_core::status_list::StatusListBucket;

    const LOG_BYTE: u8 = 0xCC;
    const NOW_MS: u64 = 1_750_000_000_000;
    const VALID_FROM: u64 = 1_700_000_000_000;
    const VALID_UNTIL: u64 = 1_900_000_000_000;
    const BUCKET_URL: &str = "https://issuer.example/status/0.cbor";

    // ---- fixture parties (mirror runtime_admission_e2e.rs) ----

    struct Party {
        did: DidUri,
        typed: KeySetTyped,
        secret: SecretKeyBundle,
        bytes: KeySetBytes,
    }

    impl Party {
        fn from_seed(seed: u8, host: &str) -> Self {
            let (typed, secret) = derive_keyset_from_seed([seed; 32]);
            let bytes = KeySetBytes::from(&typed);
            let did = DidUri::new(format!("did:web:{host}")).expect("valid DID");
            Self {
                did,
                typed,
                secret,
                bytes,
            }
        }
    }

    fn gzip_bitstring(size: u32, revoked: &[u32]) -> Vec<u8> {
        let bytes_needed = (size as usize).div_ceil(8);
        let mut bits = vec![0u8; bytes_needed];
        for idx in revoked {
            let byte = (*idx / 8) as usize;
            let bit = 7 - (*idx % 8) as u8;
            bits[byte] |= 1 << bit;
        }
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&bits).expect("encode");
        enc.finish().expect("gzip finalise")
    }

    /// Use the strict RFC COSE signing/verification API with the operation-selected
    /// expected purpose/context (PROTOCOLS §3.1 / ADR-0090).
    fn signed_bucket_envelope(issuer: &Party, revoked: &[u32]) -> Vec<u8> {
        let bucket = StatusListBucket {
            bucket: 0,
            bucket_url: BUCKET_URL.to_string(),
            issuer_did: issuer.did.clone(),
            size: 1024,
            frozen: false,
            issued_at: NOW_MS,
            valid_until: NOW_MS + prudent_core::status_list::MAX_BUCKET_VALIDITY_MS,
            generation: u64::from(!revoked.is_empty()),
            bitstring: gzip_bitstring(1024, revoked),
        };
        let payload = bucket.encode_payload();

        let signature = prudent_core::codec::cose_sign1::Ed25519Envelope::sign(
            payload.to_vec(),
            prudent_core::codec::CosePurpose::StatusBucket,
            &issuer.secret.ed25519,
        )
        .expect("COSE payload must fit the profile")
        .signature;
        Ed25519Envelope { payload, signature }
            .encode()
            .expect("envelope encode")
    }

    fn member_vc(
        vc_id: &[u8; 16],
        subject: &Party,
        issuer: &Party,
        caps: ScopeSet,
        bucket_index: u32,
    ) -> LoggedEnvelope44 {
        let vc = MemberVC {
            vc_id: *vc_id,
            issuer: issuer.did.clone(),
            subject_pubkey_thumbprint: subject.typed.thumbprint(),
            subject_keys: subject.bytes.clone(),
            capabilities: caps,
            valid_from: VALID_FROM,
            valid_until: VALID_UNTIL,
            status_list_ref: StatusListRef::new(BUCKET_URL.to_string(), 0, bucket_index)
                .expect("URL within cap"),
        };
        let payload = vc.encode_payload();

        let signature = prudent_core::codec::cose::HybridEnvelope44::sign(
            payload.to_vec(),
            prudent_core::codec::CosePurpose::MemberVc,
            &issuer.secret.ed25519,
            &issuer.secret.mldsa,
        )
        .expect("COSE payload must fit the profile")
        .signature;
        super::content_log::logged(
            HybridEnvelope44 { payload, signature },
            prudent_core::codec::CosePurpose::MemberVc,
            &issuer.bytes,
            prudent_admission::transparency::LogId([LOG_BYTE; 32]),
        )
    }

    fn snapshot_for(issuer: &Party, vc_id: &[u8; 16], revoked: &[u32]) -> AdmissionSnapshot {
        let member = Party::from_seed(0x41, "member.snap.example");
        let logged = member_vc(
            vc_id,
            &member,
            issuer,
            ScopeSet::from_strings(["mesh.peer"]).expect("caps"),
            10,
        );
        AdmissionSnapshot {
            version: ADMISSION_SNAPSHOT_VERSION,
            log_id: [LOG_BYTE; 32],
            captured_at_ms: NOW_MS,
            buckets: vec![SnapshotBucket {
                url: BUCKET_URL.to_string(),
                envelope_bytes: signed_bucket_envelope(issuer, revoked),
            }],
            rekor_sth: Some(SnapshotSth {
                tree_size: 1,
                root_hash: logged.receipt.inclusion.checkpoint.root_hash,
                observed_at_ms: NOW_MS,
            }),
        }
    }

    fn site_root_of(issuer: &Party) -> SiteRootPubkey {
        SiteRootPubkey::new(issuer.did.clone(), issuer.bytes.clone())
    }

    /// One-call fixture reused across the crate's test modules
    /// (`daemon::trust_anchors`, and later M4.2 / M4.3): a seeded snapshot
    /// with one Site-signed bucket + matching STH, a legitimately-issued
    /// `mesh.peer`-scoped member VC envelope, the Site root trust anchor,
    /// and a `now_ms` inside the VC's validity window. The single source of
    /// truth for "a snapshot that admits this member".
    pub(crate) fn legit_member_setup() -> (AdmissionSnapshot, LoggedEnvelope44, SiteRootPubkey, u64)
    {
        let issuer = Party::from_seed(0x40, "issuer.snap.example");
        let member = Party::from_seed(0x41, "member.snap.example");
        let vc_id = [0xA0u8; 16];
        let snap = snapshot_for(&issuer, &vc_id, &[]);
        let caps = ScopeSet::from_strings(["mesh.peer"]).expect("scope set");
        let env = member_vc(&vc_id, &member, &issuer, caps, 10);
        (snap, env, site_root_of(&issuer), NOW_MS)
    }

    // ---- wire round-trip + negative decode ----

    #[test]
    fn round_trip_encode_decode_is_byte_identical() {
        let issuer = Party::from_seed(0x40, "issuer.snap.example");
        let snap = snapshot_for(&issuer, &[0xA0; 16], &[]);
        let bytes = snap.encode();
        let decoded = AdmissionSnapshot::decode(&bytes).expect("decode");
        assert_eq!(decoded, snap);
        assert_eq!(
            decoded.encode(),
            bytes,
            "dCBOR re-encode must be stable (L5)"
        );
    }

    #[test]
    fn decode_rejects_wrong_type() {
        let issuer = Party::from_seed(0x40, "issuer.snap.example");
        let snap = snapshot_for(&issuer, &[0xA0; 16], &[]);
        // Rebuild the map with a mislabelled `type`.
        let mut m = Map::new();
        m.insert("v", snap.version as u64);
        m.insert("type", "not_a_snapshot".to_string());
        m.insert("captured_at", snap.captured_at_ms);
        m.insert("log_id", ByteString::from(snap.log_id.as_slice()));
        m.insert("buckets", Vec::<CBOR>::new());
        let bytes = CBOR::from(m).to_cbor_data();
        let err = AdmissionSnapshot::decode(&bytes).expect_err("must reject");
        assert!(
            matches!(err, AdmissionSnapshotError::WrongType(_)),
            "{err:?}"
        );
    }

    #[test]
    fn decode_rejects_wrong_version() {
        let issuer = Party::from_seed(0x40, "issuer.snap.example");
        let snap = snapshot_for(&issuer, &[0xA0; 16], &[]);
        // Encode a map identical to the snapshot but with v=2 — decode must
        // reject the unknown version hard (no serde-style tolerance).
        let mut m = Map::new();
        m.insert("v", 2u64);
        m.insert("type", ADMISSION_SNAPSHOT_TYPE.to_string());
        m.insert("captured_at", snap.captured_at_ms);
        m.insert("log_id", ByteString::from(snap.log_id.as_slice()));
        m.insert("buckets", Vec::<CBOR>::new());
        let bytes = CBOR::from(m).to_cbor_data();
        let err = AdmissionSnapshot::decode(&bytes).expect_err("must reject");
        assert!(
            matches!(
                err,
                AdmissionSnapshotError::UnsupportedVersion {
                    got: 2,
                    expected: 1
                }
            ),
            "{err:?}"
        );
    }

    #[test]
    fn decode_rejects_too_many_buckets() {
        let issuer = Party::from_seed(0x40, "issuer.snap.example");
        let env = ByteString::from(signed_bucket_envelope(&issuer, &[]).as_slice());
        let entries: Vec<CBOR> = (0..=MAX_SNAPSHOT_BUCKETS)
            .map(|i| {
                let mut em = Map::new();
                em.insert("url", format!("https://issuer.example/status/{i}.cbor"));
                em.insert("envelope", env.clone());
                CBOR::from(em)
            })
            .collect();
        let mut m = Map::new();
        m.insert("v", 1u64);
        m.insert("type", ADMISSION_SNAPSHOT_TYPE.to_string());
        m.insert("captured_at", NOW_MS);
        m.insert("log_id", ByteString::from([LOG_BYTE; 32].as_slice()));
        m.insert("buckets", entries);
        let bytes = CBOR::from(m).to_cbor_data();
        let err = AdmissionSnapshot::decode(&bytes).expect_err("must reject");
        assert!(
            matches!(
                err,
                AdmissionSnapshotError::TooManyBuckets {
                    got,
                    max: MAX_SNAPSHOT_BUCKETS
                } if got == MAX_SNAPSHOT_BUCKETS + 1
            ),
            "{err:?}"
        );
    }

    #[test]
    fn build_verifier_rejects_expired_and_future_signed_seed_buckets() {
        for future in [false, true] {
            let issuer = Party::from_seed(0x40, "issuer.snap.example");
            let root = site_root_of(&issuer);
            let mut snapshot = snapshot_for(&issuer, &[0xA0; 16], &[]);
            let envelope = prudent_core::codec::cose_sign1::Ed25519Envelope::decode(
                &snapshot.buckets[0].envelope_bytes,
            )
            .unwrap();
            let mut bucket =
                prudent_core::status_list::StatusListBucket::decode_payload(&envelope.payload)
                    .unwrap();
            bucket.issued_at = if future { NOW_MS + 1 } else { NOW_MS - 60_000 };
            bucket.valid_until = if future { NOW_MS + 60_001 } else { NOW_MS };
            snapshot.buckets[0].envelope_bytes =
                prudent_core::codec::cose_sign1::Ed25519Envelope::sign(
                    bucket.encode_payload(),
                    prudent_core::codec::CosePurpose::StatusBucket,
                    &issuer.secret.ed25519,
                )
                .unwrap()
                .encode()
                .unwrap();
            let status = snapshot
                .in_memory_status_provider(pinned_site_key(&root).unwrap())
                .unwrap();
            let sth = snapshot.in_memory_sth_cache().unwrap();
            let result = snapshot.build_verifier(vec![root.to_trusted_root()], status, sth, NOW_MS);
            assert!(matches!(
                result,
                Err(AdmissionSnapshotError::BucketVerify { .. })
            ));
        }
    }

    // ---- the headline: the daemon's OWN provisioning admits ----

    /// A verifier built from a seeded snapshot admits a legitimately-issued,
    /// properly-scoped member — the gap the fail-closed stub leaves open.
    #[test]
    fn build_verifier_admits_legitimate_member() {
        let issuer = Party::from_seed(0x40, "issuer.snap.example");
        let member = Party::from_seed(0x41, "member.snap.example");
        let vc_id = [0xA0u8; 16];

        let snap = snapshot_for(&issuer, &vc_id, &[]);
        let site_root = site_root_of(&issuer);
        let provider = snap
            .in_memory_status_provider(pinned_site_key(&site_root).expect("pinned key"))
            .expect("provider builds");
        let sth = snap.in_memory_sth_cache().expect("sth cache builds");
        let verifier = snap
            .build_verifier(vec![site_root.to_trusted_root()], provider, sth, NOW_MS)
            .expect("functional verifier builds");

        let caps = ScopeSet::from_strings(["mesh.peer"]).expect("scope set");
        let env = member_vc(&vc_id, &member, &issuer, caps, 10);
        let input = prudent_admission::verifier::VerifierInput::new(
            env,
            Scope::admission("mesh.peer").expect("scope"),
            prudent_core::clock::FixedClock::new(NOW_MS).decision(),
        );
        let claim = verifier
            .verify(input)
            .expect("legitimate member is admitted");
        assert_eq!(claim.issuer, issuer.did);
        assert_eq!(
            claim.claim.subject_pubkey_thumbprint,
            member.typed.thumbprint()
        );
    }

    /// A revoked member (its bucket index bit set) is rejected — proves the
    /// seeded status bucket is actually consulted, not bypassed.
    #[test]
    fn build_verifier_rejects_revoked_member() {
        let issuer = Party::from_seed(0x40, "issuer.snap.example");
        let member = Party::from_seed(0x41, "member.snap.example");
        let vc_id = [0xA0u8; 16];

        // Bucket index 10 is the member's slot; mark it revoked.
        let snap = snapshot_for(&issuer, &vc_id, &[10]);
        let site_root = site_root_of(&issuer);
        let provider = snap
            .in_memory_status_provider(pinned_site_key(&site_root).expect("pinned key"))
            .expect("provider builds");
        let sth = snap.in_memory_sth_cache().expect("sth cache builds");
        let verifier = snap
            .build_verifier(vec![site_root.to_trusted_root()], provider, sth, NOW_MS)
            .expect("builds");

        let caps = ScopeSet::from_strings(["mesh.peer"]).expect("scope set");
        let env = member_vc(&vc_id, &member, &issuer, caps, 10);
        let input = prudent_admission::verifier::VerifierInput::new(
            env,
            Scope::admission("mesh.peer").expect("scope"),
            prudent_core::clock::FixedClock::new(NOW_MS).decision(),
        );
        verifier
            .verify(input)
            .expect_err("revoked member must be rejected at the status step");
    }

    /// A tampered bucket envelope is fatal at BOOT (build_verifier), not
    /// silently deferred to first admission.
    #[test]
    fn build_verifier_rejects_tampered_bucket_at_load() {
        let issuer = Party::from_seed(0x40, "issuer.snap.example");
        let vc_id = [0xA0u8; 16];
        let mut snap = snapshot_for(&issuer, &vc_id, &[]);

        // Flip a byte inside the (already COSE-framed) envelope payload
        // region so the site-signature no longer matches. Target a middle
        // byte to stay inside the payload, not the CBOR framing.
        let mid = snap.buckets[0].envelope_bytes.len() / 2;
        snap.buckets[0].envelope_bytes[mid] ^= 0xFF;

        // `expect_err` would require `Arc<Verifier>: Debug` (it isn't), so
        // match explicitly. A broken-COSE tamper surfaces at provider build
        // (BucketEnvelopeDecode); a valid-COSE-bad-sig tamper at the eager
        // verify inside build_verifier (BucketVerify).
        let site_root = site_root_of(&issuer);
        let err = match snap
            .in_memory_status_provider(pinned_site_key(&site_root).expect("pinned key"))
            .and_then(|p| {
                let sth = snap.in_memory_sth_cache()?;
                snap.build_verifier(vec![site_root.to_trusted_root()], p, sth, NOW_MS)
            }) {
            Ok(_) => panic!("tampered bucket must be fatal at boot"),
            Err(e) => e,
        };
        assert!(
            matches!(
                err,
                AdmissionSnapshotError::BucketVerify { .. }
                    | AdmissionSnapshotError::BucketEnvelopeDecode { .. }
            ),
            "{err:?}"
        );
    }

    /// A bucket signed by a DIFFERENT key than the trusted Site root is
    /// rejected — the pinned-key check, not just integrity.
    #[test]
    fn build_verifier_rejects_foreign_signed_bucket() {
        let issuer = Party::from_seed(0x40, "issuer.snap.example");
        let attacker = Party::from_seed(0x99, "issuer.snap.example"); // same DID, different keys
        let vc_id = [0xA0u8; 16];

        // Snapshot's bucket is signed by the attacker; site root is the real
        // issuer. Same issuer_did in the bucket, but the signature won't
        // verify under the pinned Site root key.
        let mut snap = snapshot_for(&issuer, &vc_id, &[]);
        snap.buckets[0].envelope_bytes = signed_bucket_envelope(&attacker, &[]);

        let site_root = site_root_of(&issuer);
        let err = match snap
            .in_memory_status_provider(pinned_site_key(&site_root).expect("pinned key"))
            .and_then(|p| {
                let sth = snap.in_memory_sth_cache()?;
                snap.build_verifier(vec![site_root.to_trusted_root()], p, sth, NOW_MS)
            }) {
            Ok(_) => panic!("foreign-signed bucket must be rejected"),
            Err(e) => e,
        };
        assert!(
            matches!(err, AdmissionSnapshotError::BucketVerify { .. }),
            "{err:?}"
        );
    }

    /// M4.2a: the file-backed provider reflects LIVE edits to the snapshot
    /// file. An operator revoking a member out-of-band (atomically rewriting
    /// the file with the member's bucket bit set) is honoured by the SAME
    /// running verifier — no restart. This is the "static floor → live plane"
    /// upgrade the RevocationPoller (M4.2b) builds on: admission itself now
    /// rejects a revoked peer's re-connection.
    #[test]
    fn file_status_source_reflects_live_file_edits() {
        let issuer = Party::from_seed(0x40, "issuer.snap.example");
        let member = Party::from_seed(0x41, "member.snap.example");
        let vc_id = [0xA0u8; 16];
        let site_root = site_root_of(&issuer);

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("admission-snapshot.cbor");

        // Seed the file with the member's bucket bit CLEAR.
        std::fs::write(&path, snapshot_for(&issuer, &vc_id, &[]).encode()).expect("write");

        let provider = build_file_status_provider(
            &path,
            prudent_admission::verifier::StatusHistory::in_memory(
                pinned_site_key(&site_root).unwrap(),
            ),
        )
        .expect("file provider");
        let boot = snapshot_for(&issuer, &vc_id, &[]);
        let sth = boot.in_memory_sth_cache().expect("sth cache builds");
        let verifier = boot
            .build_verifier(vec![site_root.to_trusted_root()], provider, sth, NOW_MS)
            .expect("verifier builds over the live file");

        let caps = ScopeSet::from_strings(["mesh.peer"]).expect("scope set");
        let mk_input = || {
            prudent_admission::verifier::VerifierInput::new(
                member_vc(&vc_id, &member, &issuer, caps.clone(), 10),
                Scope::admission("mesh.peer").expect("scope"),
                prudent_core::clock::FixedClock::new(NOW_MS).decision(),
            )
        };

        // Clear file → admitted.
        verifier
            .verify(mk_input())
            .expect("admitted while the file bucket bit is clear");

        // Operator revokes out-of-band: rewrite the file with the member's
        // bucket index (10) set. NO new verifier, NO restart.
        std::fs::write(&path, snapshot_for(&issuer, &vc_id, &[10]).encode()).expect("rewrite");

        // The SAME verifier now rejects — the file-backed provider re-read the
        // updated bucket on this fetch.
        verifier
            .verify(mk_input())
            .expect_err("live file revocation must reject without restart");
    }

    /// #6: the file-backed STH cache reflects a LIVE STH refresh. A stale
    /// seeded STH (observed_at past the nominal 24h window) makes the verifier
    /// admit nobody — the admission cliff. Rewriting the snapshot file with a
    /// fresh `observed_at` (operator refresh, no restart) resets the staleness
    /// window and the SAME verifier admits again.
    #[test]
    fn file_sth_cache_reflects_refreshed_sth() {
        let issuer = Party::from_seed(0x40, "issuer.snap.example");
        let member = Party::from_seed(0x41, "member.snap.example");
        let vc_id = [0xA0u8; 16];
        let site_root = site_root_of(&issuer);

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("admission-snapshot.cbor");

        // Seed a STALE STH: observed_at more than the nominal TTL before NOW_MS.
        let stale_observed_ms = NOW_MS - (NOMINAL_TTL_SECS * 1_000) - 60_000;
        let mut stale = snapshot_for(&issuer, &vc_id, &[]);
        stale.rekor_sth.as_mut().unwrap().observed_at_ms = stale_observed_ms;
        std::fs::write(&path, stale.encode()).expect("write stale");

        let status = build_file_status_provider(
            &path,
            prudent_admission::verifier::StatusHistory::in_memory(
                pinned_site_key(&site_root).unwrap(),
            ),
        )
        .expect("status provider");
        let sth = build_file_sth_cache(&path);
        let verifier = stale
            .build_verifier(vec![site_root.to_trusted_root()], status, sth, NOW_MS)
            .expect("verifier builds over the live file STH");

        let caps = ScopeSet::from_strings(["mesh.peer"]).expect("scope set");
        let mk_input = || {
            prudent_admission::verifier::VerifierInput::new(
                member_vc(&vc_id, &member, &issuer, caps.clone(), 10),
                Scope::admission("mesh.peer").expect("scope"),
                prudent_core::clock::FixedClock::new(NOW_MS).decision(),
            )
        };

        // Stale STH → the verifier's Rekor-inclusion step fails → admits nobody
        // (the cliff).
        verifier
            .verify(mk_input())
            .expect_err("stale STH must reject (the admission cliff)");

        // Operator refreshes the STH out-of-band: rewrite the file with a fresh
        // observed_at (snapshot_for stamps observed_at_ms = NOW_MS). SAME
        // verifier, NO restart.
        std::fs::write(&path, snapshot_for(&issuer, &vc_id, &[]).encode()).expect("refresh");

        // The live file STH is now fresh → admitted.
        verifier
            .verify(mk_input())
            .expect("refreshed STH admits without a restart");
    }

    #[test]
    fn load_from_file_rejects_oversized_file_without_slurping_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("oversized-snapshot.cbor");
        // One byte past the cap: the size gate must reject before the whole
        // file is read into memory (L7 at the I/O boundary).
        std::fs::write(&path, vec![0u8; MAX_ADMISSION_SNAPSHOT_BYTES + 1]).expect("write");
        match AdmissionSnapshot::load_from_file(&path) {
            Err(AdmissionSnapshotError::FileTooLarge { got, max }) => {
                assert_eq!(got, MAX_ADMISSION_SNAPSHOT_BYTES as u64 + 1);
                assert_eq!(max, MAX_ADMISSION_SNAPSHOT_BYTES);
            }
            other => panic!("expected FileTooLarge, got {other:?}"),
        }
    }
}

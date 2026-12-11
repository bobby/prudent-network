//! Signed-bootstrap-list integration test (ADR-0064).
//!
//! Mints a signer `MemberVC` carrying `mesh.bootstrap`, signs a
//! `BootstrapList` via `prudent_mesh::bootstrap::sign::sign_bootstrap_list`,
//! and drives `prudent_mesh::bootstrap::admission::verify_signed_bootstrap_list`
//! against it. Covers the positive path + 6 negatives (revoked signer,
//! expired, not-yet-valid, wrong network GID, missing capability,
//! stripped signature).
//!
//! The verification step is in-process (no HTTP) — the fetcher's
//! `fetch_signed_bootstrap_list` adds a DID-resolution + HTTP-GET wrapper
//! around `verify_signed_bootstrap_list` and is exercised separately.

#![cfg(feature = "admission-bootstrap")]

#[path = "../../prudent-admission/tests/support/content.rs"]
mod content_log;
use prudent_core::transparency::{CheckpointRef, LoggedEnvelope44};
use std::io::Write as _;
use std::sync::Arc;

use prudent_admission::transparency::{LogId, MemorySTHCache, STHCache, SignedCheckpoint};
use prudent_admission::verifier::{InMemoryStatusProvider, TrustedRoot, Verifier};
use prudent_core::address::NetworkGid;
use prudent_core::capability::ScopeSet;
use prudent_core::codec::cose::HybridEnvelope44;
use prudent_core::credentials::{DidUri, MemberVC, StatusListRef};
use prudent_core::identity::{
    derive_keyset_from_seed, KeySetBytes, PubkeyThumbprint, SecretKeyBundle,
};
use prudent_core::status_list::StatusListBucket;
use prudent_mesh::bootstrap::admission::{verify_signed_bootstrap_list, AdmissionBootstrapError};
use prudent_mesh::bootstrap::sign::sign_bootstrap_list;
use prudent_mesh::bootstrap::{BootstrapList, BootstrapPeer};

// ── constants ──────────────────────────────────────────────────────────────

const NOW_MS: u64 = 1_750_000_000_000;
const VC_VALID_FROM: u64 = 1_700_000_000_000;
const VC_VALID_UNTIL: u64 = 1_900_000_000_000;
const LIST_VALID_FROM: u64 = NOW_MS - 1_000;
const LIST_VALID_UNTIL: u64 = NOW_MS + 86_400_000; // 1 day window
const LOG_BYTE: u8 = 0x64; // 0x64 == "d" for ADR-0064
const BUCKET_URL: &str = "https://issuer.example/status/0.cbor";
const NETWORK_GID: NetworkGid = NetworkGid([0x64, 0x64, 0x64, 0x64, 0x64]);

fn log_id() -> LogId {
    LogId([LOG_BYTE; 32])
}

// ── party / minting helpers ────────────────────────────────────────────────

struct Party {
    did: DidUri,
    keyset_bytes: KeySetBytes,
    secrets: Arc<SecretKeyBundle>,
}

impl Party {
    fn from_seed(seed: u8, host: &str) -> Self {
        let (typed, secrets) = derive_keyset_from_seed([seed; 32]);
        let keyset_bytes = KeySetBytes::from(&typed);
        let did = DidUri::new(format!("did:web:{host}")).expect("valid DID");
        Self {
            did,
            keyset_bytes,
            secrets: Arc::new(secrets),
        }
    }
}

fn gzip_bits(size: u32, revoked: &[u32]) -> Vec<u8> {
    let bytes_needed = (size as usize).div_ceil(8);
    let mut bits = vec![0u8; bytes_needed];
    for idx in revoked {
        let byte = (*idx / 8) as usize;
        let bit = 7 - (*idx % 8) as u8;
        bits[byte] |= 1 << bit;
    }
    let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(&bits).expect("encode");
    enc.finish().expect("gzip finalise")
}

fn make_bucket(issuer_did: &DidUri, revoked: &[u32]) -> StatusListBucket {
    StatusListBucket {
        bucket: 0,
        bucket_url: BUCKET_URL.to_string(),
        issuer_did: issuer_did.clone(),
        size: 1024,
        frozen: false,
        issued_at: NOW_MS,
        valid_until: NOW_MS + prudent_core::status_list::MAX_BUCKET_VALIDITY_MS,
        generation: 0,
        bitstring: gzip_bits(1024, revoked),
    }
}

/// Mint a MemberVC for `subject` issued by `issuer` with the supplied
/// capabilities. The status-list bucket position is `bucket_index`.
fn mint_member_vc(
    vc_id: &[u8; 16],
    subject: &Party,
    issuer: &Party,
    capabilities: ScopeSet,
    bucket_index: u32,
) -> LoggedEnvelope44 {
    let subject_thumb = subject
        .keyset_bytes
        .thumbprint()
        .expect("keyset_bytes has canonical lengths");
    let vc = MemberVC {
        vc_id: *vc_id,
        issuer: issuer.did.clone(),
        subject_pubkey_thumbprint: subject_thumb,
        subject_keys: subject.keyset_bytes.clone(),
        capabilities,
        valid_from: VC_VALID_FROM,
        valid_until: VC_VALID_UNTIL,
        status_list_ref: StatusListRef::new(BUCKET_URL.to_string(), 0, bucket_index)
            .expect("URL within cap"),
    };
    let payload = vc.encode_payload();

    let sig = prudent_core::codec::cose::HybridEnvelope44::sign(
        payload.to_vec(),
        prudent_core::codec::CosePurpose::MemberVc,
        &issuer.secrets.ed25519,
        &issuer.secrets.mldsa,
    )
    .expect("COSE payload must fit the profile")
    .signature;
    content_log::logged(
        HybridEnvelope44 {
            payload,
            signature: sig,
        },
        prudent_core::codec::CosePurpose::MemberVc,
        &issuer.keyset_bytes,
        log_id(),
    )
}

/// Build a Verifier with `issuer` as the sole trusted root. `vc_id` is
/// the credential whose proof we warm into the STH cache; `revoked_indices`
/// flips bits in the status-list bucket.
fn build_verifier(
    issuer: &Party,
    checkpoint: &CheckpointRef,
    revoked_indices: &[u32],
) -> Arc<Verifier> {
    let sth_cache = Arc::new(MemorySTHCache::new());
    sth_cache
        .advance(
            &log_id(),
            SignedCheckpoint {
                origin: "test-log".into(),
                tree_size: checkpoint.tree_size,
                root_hash: checkpoint.root_hash,
                note_bytes: vec![],
                observed_at: NOW_MS / 1000,
            },
        )
        .expect("STH advance ok");

    let status = Arc::new(InMemoryStatusProvider::new());
    status.insert(
        BUCKET_URL.to_string(),
        make_bucket(&issuer.did, revoked_indices),
    );

    Arc::new(Verifier::new(
        vec![TrustedRoot {
            site: issuer.did.clone(),
            root_pubkeys: issuer.keyset_bytes.clone(),
        }],
        status as Arc<dyn prudent_admission::verifier::StatusBucketProvider>,
        sth_cache as Arc<dyn STHCache>,
        log_id(),
    ))
}

fn fixture_bootstrap_list(network_gid: NetworkGid) -> BootstrapList {
    BootstrapList {
        version: 1,
        network_gid,
        valid_from: LIST_VALID_FROM,
        valid_until: LIST_VALID_UNTIL,
        peers: vec![BootstrapPeer {
            thumbprint: PubkeyThumbprint([0xAB; 32]),
            addresses: vec!["192.0.2.1:4242".parse().unwrap()],
            comment: Some("fixture-peer".into()),
        }],
    }
}

// ── tests ──────────────────────────────────────────────────────────────────

/// Happy path: signer holds `mesh.bootstrap`, list is within validity
/// window, network GID matches → verify succeeds and returns the inner
/// list byte-equal to what was signed.
#[tokio::test]
async fn happy_path_verifies_signed_bootstrap_list() {
    let issuer = Party::from_seed(0x10, "issuer.example");
    let signer = Party::from_seed(0x20, "signer.example");
    let vc_id = [0x01u8; 16];

    let mesh_bootstrap = ScopeSet::from_strings(["mesh.bootstrap"]).unwrap();
    let mut signer_credential = mint_member_vc(&vc_id, &signer, &issuer, mesh_bootstrap, 10);
    let checkpoint = content_log::checkpoint(&mut [&mut signer_credential]);

    let payload = fixture_bootstrap_list(NETWORK_GID);
    let signed = sign_bootstrap_list(&payload, &signer.secrets, signer_credential, vec![], vec![])
        .expect("sign ok");

    let verifier = build_verifier(&issuer, &checkpoint, &[]);
    let verified = verify_signed_bootstrap_list(
        signed,
        &verifier,
        NETWORK_GID,
        prudent_core::clock::FixedClock::new(NOW_MS).decision(),
    )
    .expect("verify ok");

    assert_eq!(verified, payload);
}

/// L27 negative: signer's status-list bit is revoked → SignerVerify
/// failure.
#[tokio::test]
async fn rejects_revoked_signer() {
    let issuer = Party::from_seed(0x10, "issuer.example");
    let signer = Party::from_seed(0x21, "signer.example");
    let vc_id = [0x02u8; 16];
    let signer_bucket_index = 10;

    let mesh_bootstrap = ScopeSet::from_strings(["mesh.bootstrap"]).unwrap();
    let mut signer_credential = mint_member_vc(
        &vc_id,
        &signer,
        &issuer,
        mesh_bootstrap,
        signer_bucket_index,
    );
    let checkpoint = content_log::checkpoint(&mut [&mut signer_credential]);

    let payload = fixture_bootstrap_list(NETWORK_GID);
    let signed = sign_bootstrap_list(&payload, &signer.secrets, signer_credential, vec![], vec![])
        .expect("sign ok");

    // Verifier's status bucket has bit `signer_bucket_index` flipped.
    let verifier = build_verifier(&issuer, &checkpoint, &[signer_bucket_index]);
    let err = verify_signed_bootstrap_list(
        signed,
        &verifier,
        NETWORK_GID,
        prudent_core::clock::FixedClock::new(NOW_MS).decision(),
    )
    .expect_err("revoked signer must be rejected");
    assert!(
        matches!(err, AdmissionBootstrapError::SignerVerify(_)),
        "expected SignerVerify, got {err:?}"
    );
}

/// L27 negative: signer carries a different capability scope (`mesh.peer`)
/// instead of `mesh.bootstrap` → SignerVerify failure (capability mismatch
/// inside the 8-step pipeline).
#[tokio::test]
async fn rejects_missing_capability() {
    let issuer = Party::from_seed(0x10, "issuer.example");
    let signer = Party::from_seed(0x22, "signer.example");
    let vc_id = [0x03u8; 16];

    let wrong_capability = ScopeSet::from_strings(["mesh.peer"]).unwrap();
    let mut signer_credential = mint_member_vc(&vc_id, &signer, &issuer, wrong_capability, 10);
    let checkpoint = content_log::checkpoint(&mut [&mut signer_credential]);

    let payload = fixture_bootstrap_list(NETWORK_GID);
    let signed = sign_bootstrap_list(&payload, &signer.secrets, signer_credential, vec![], vec![])
        .expect("sign ok");

    let verifier = build_verifier(&issuer, &checkpoint, &[]);
    let err = verify_signed_bootstrap_list(
        signed,
        &verifier,
        NETWORK_GID,
        prudent_core::clock::FixedClock::new(NOW_MS).decision(),
    )
    .expect_err("missing capability must be rejected");
    assert!(
        matches!(err, AdmissionBootstrapError::SignerVerify(_)),
        "expected SignerVerify, got {err:?}"
    );
}

/// L27 negative: list expired (`now_ms >= valid_until`) → Expired.
#[tokio::test]
async fn rejects_expired_list() {
    let issuer = Party::from_seed(0x10, "issuer.example");
    let signer = Party::from_seed(0x23, "signer.example");
    let vc_id = [0x04u8; 16];

    let mesh_bootstrap = ScopeSet::from_strings(["mesh.bootstrap"]).unwrap();
    let mut signer_credential = mint_member_vc(&vc_id, &signer, &issuer, mesh_bootstrap, 10);
    let checkpoint = content_log::checkpoint(&mut [&mut signer_credential]);

    let mut payload = fixture_bootstrap_list(NETWORK_GID);
    payload.valid_until = NOW_MS;
    let signed = sign_bootstrap_list(&payload, &signer.secrets, signer_credential, vec![], vec![])
        .expect("sign ok");

    let verifier = build_verifier(&issuer, &checkpoint, &[]);
    // Status is fresh; now equals this list's exclusive expiry.
    let err = verify_signed_bootstrap_list(
        signed,
        &verifier,
        NETWORK_GID,
        prudent_core::clock::FixedClock::new(NOW_MS).decision(),
    )
    .expect_err("expired list must be rejected");
    assert!(
        matches!(err, AdmissionBootstrapError::Expired { .. }),
        "expected Expired, got {err:?}"
    );
}

/// L27 negative: list not yet valid (`now_ms < valid_from`) → NotYetValid.
#[tokio::test]
async fn rejects_not_yet_valid_list() {
    let issuer = Party::from_seed(0x10, "issuer.example");
    let signer = Party::from_seed(0x24, "signer.example");
    let vc_id = [0x05u8; 16];

    let mesh_bootstrap = ScopeSet::from_strings(["mesh.bootstrap"]).unwrap();
    let mut signer_credential = mint_member_vc(&vc_id, &signer, &issuer, mesh_bootstrap, 10);
    let checkpoint = content_log::checkpoint(&mut [&mut signer_credential]);

    let mut payload = fixture_bootstrap_list(NETWORK_GID);
    payload.valid_from = NOW_MS + 1;
    let signed = sign_bootstrap_list(&payload, &signer.secrets, signer_credential, vec![], vec![])
        .expect("sign ok");

    let verifier = build_verifier(&issuer, &checkpoint, &[]);
    // Status is fresh; this list starts one millisecond after now.
    let err = verify_signed_bootstrap_list(
        signed,
        &verifier,
        NETWORK_GID,
        prudent_core::clock::FixedClock::new(NOW_MS).decision(),
    )
    .expect_err("not-yet-valid list must be rejected");
    assert!(
        matches!(err, AdmissionBootstrapError::NotYetValid { .. }),
        "expected NotYetValid, got {err:?}"
    );
}

/// L27 negative: list's network_gid doesn't match consumer's expected GID
/// → WrongNetworkGid (cross-network confusion defence).
#[tokio::test]
async fn rejects_wrong_network_gid() {
    let issuer = Party::from_seed(0x10, "issuer.example");
    let signer = Party::from_seed(0x25, "signer.example");
    let vc_id = [0x06u8; 16];

    let mesh_bootstrap = ScopeSet::from_strings(["mesh.bootstrap"]).unwrap();
    let mut signer_credential = mint_member_vc(&vc_id, &signer, &issuer, mesh_bootstrap, 10);
    let checkpoint = content_log::checkpoint(&mut [&mut signer_credential]);

    let foreign_gid = NetworkGid([0xFF, 0xFF, 0xFF, 0xFF, 0xFF]);
    let payload = fixture_bootstrap_list(foreign_gid);
    let signed = sign_bootstrap_list(&payload, &signer.secrets, signer_credential, vec![], vec![])
        .expect("sign ok");

    let verifier = build_verifier(&issuer, &checkpoint, &[]);
    let err = verify_signed_bootstrap_list(
        signed,
        &verifier,
        NETWORK_GID,
        prudent_core::clock::FixedClock::new(NOW_MS).decision(),
    )
    .expect_err("wrong network GID must be rejected");
    match err {
        AdmissionBootstrapError::WrongNetworkGid { expected, actual } => {
            assert_eq!(expected, NETWORK_GID);
            assert_eq!(actual, foreign_gid);
        }
        other => panic!("expected WrongNetworkGid, got {other:?}"),
    }
}

/// L27 negative: bootstrap envelope's signature bytes are corrupted →
/// EnvelopeSignature failure. Catches the case where an attacker replaces
/// the signed payload while leaving the (unverifiable) signer credential
/// intact.
#[tokio::test]
async fn rejects_stripped_signature() {
    let issuer = Party::from_seed(0x10, "issuer.example");
    let signer = Party::from_seed(0x26, "signer.example");
    let vc_id = [0x07u8; 16];

    let mesh_bootstrap = ScopeSet::from_strings(["mesh.bootstrap"]).unwrap();
    let mut signer_credential = mint_member_vc(&vc_id, &signer, &issuer, mesh_bootstrap, 10);
    let checkpoint = content_log::checkpoint(&mut [&mut signer_credential]);

    let payload = fixture_bootstrap_list(NETWORK_GID);
    let mut signed =
        sign_bootstrap_list(&payload, &signer.secrets, signer_credential, vec![], vec![])
            .expect("sign ok");

    // Corrupt the Ed25519 half of the hybrid signature.
    signed.envelope.signature.ed25519[0] ^= 0xFF;

    let verifier = build_verifier(&issuer, &checkpoint, &[]);
    let err = verify_signed_bootstrap_list(
        signed,
        &verifier,
        NETWORK_GID,
        prudent_core::clock::FixedClock::new(NOW_MS).decision(),
    )
    .expect_err("corrupted signature must be rejected");
    assert!(
        matches!(err, AdmissionBootstrapError::EnvelopeSignature(_)),
        "expected EnvelopeSignature, got {err:?}"
    );
}

/// L27 negative + L4 regression guard: only the ML-DSA half of the
/// hybrid signature is corrupted (Ed25519 still valid). Stripping a
/// single algorithm must fail per L4 / `verify_hybrid_44_bytes`.
#[tokio::test]
async fn rejects_mldsa_only_corruption() {
    let issuer = Party::from_seed(0x10, "issuer.example");
    let signer = Party::from_seed(0x27, "signer.example");
    let vc_id = [0x08u8; 16];

    let mesh_bootstrap = ScopeSet::from_strings(["mesh.bootstrap"]).unwrap();
    let mut signer_credential = mint_member_vc(&vc_id, &signer, &issuer, mesh_bootstrap, 10);
    let checkpoint = content_log::checkpoint(&mut [&mut signer_credential]);

    let payload = fixture_bootstrap_list(NETWORK_GID);
    let mut signed =
        sign_bootstrap_list(&payload, &signer.secrets, signer_credential, vec![], vec![])
            .expect("sign ok");

    // Corrupt the ML-DSA half only.
    signed.envelope.signature.mldsa[100] ^= 0xFF;

    let verifier = build_verifier(&issuer, &checkpoint, &[]);
    let err = verify_signed_bootstrap_list(
        signed,
        &verifier,
        NETWORK_GID,
        prudent_core::clock::FixedClock::new(NOW_MS).decision(),
    )
    .expect_err("ML-DSA-only corruption must be rejected per L4");
    assert!(
        matches!(err, AdmissionBootstrapError::EnvelopeSignature(_)),
        "expected EnvelopeSignature, got {err:?}"
    );
}

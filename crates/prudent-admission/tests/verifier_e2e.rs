//! End-to-end attack-scenario coverage for `prudent_admission::verifier`.
//!
//! Each test builds a fully-signed `MemberVC` envelope plus optional
//! X-Site TC chain, pre-warms the STH cache + status provider, and
//! exercises [`Verifier::verify`] against one specific attack class
//! from `ADMISSION.md §12.2`. Test naming: `accepts_*` for happy paths,
//! `rejects_*_with_<discriminator>` for negatives.
//!
//! The infrastructure is shared via the `world` helper module at the
//! bottom of this file — each test builds a `World` per attack class
//! so failures are isolated.

#[path = "support/content.rs"]
mod content_log;
use prudent_core::codec::CosePurpose;
use prudent_core::transparency::LoggedEnvelope44;
use std::sync::Arc;

use flate2::write::GzEncoder;
use flate2::Compression;
use prudent_admission::transparency::{LogId, MemorySTHCache, STHCache, SignedCheckpoint};
use prudent_admission::verifier::{
    ChainLink, InMemoryStatusProvider, TrustedRoot, VerifiedClaim, Verifier, VerifierError,
    VerifierInput,
};
use prudent_core::capability::{Scope, ScopeSet};
use prudent_core::codec::cose::HybridEnvelope44;
use prudent_core::credentials::{DidUri, MemberVC, StatusListRef, XSiteTC};
use prudent_core::crypto::hybrid::{sign_hybrid_44, HybridSignature44, HybridVerifyError};
use prudent_core::identity::{
    derive_keyset_from_seed, KeySetBytes, KeySetTyped, PubkeyThumbprint, SecretKeyBundle,
};
use prudent_core::status_list::StatusListBucket;

use std::io::Write;

// --- fixtures -----------------------------------------------------------

const LOG_BYTE: u8 = 0xAB;
const NOW_MS: u64 = 1_700_500_000_000;
const VALID_FROM: u64 = 1_700_000_000_000;
const VALID_UNTIL: u64 = 1_800_000_000_000;

fn log_id() -> LogId {
    LogId([LOG_BYTE; 32])
}

/// Build a gzip-encoded bitstring representing a bucket of `size`
/// bits with `revoked_indices` set to 1.
fn gzip_bitstring(size: u32, revoked_indices: &[u32]) -> Vec<u8> {
    let bytes_needed = (size as usize).div_ceil(8);
    let mut bits = vec![0u8; bytes_needed];
    for idx in revoked_indices {
        let byte = (*idx / 8) as usize;
        let bit_in_byte = 7 - (*idx % 8) as u8;
        bits[byte] |= 1 << bit_in_byte;
    }
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&bits).expect("encode");
    enc.finish().expect("gzip finalise")
}

/// Pre-warm the STH cache with the supplied root at tree_size = 1.
/// `observed_at_secs` defaults to `NOW_MS / 1000`.
fn warm_sth(cache: &MemorySTHCache, root: [u8; 32], observed_at_secs: u64) {
    cache
        .advance(
            &log_id(),
            SignedCheckpoint {
                origin: "test-log".into(),
                tree_size: 1,
                root_hash: root,
                note_bytes: vec![],
                observed_at: observed_at_secs,
            },
        )
        .expect("first-insert never rejected");
}

/// A test party — a Site or member with deterministic keys.
struct Party {
    did: DidUri,
    typed: KeySetTyped,
    secret: SecretKeyBundle,
    bytes: KeySetBytes,
}

impl Party {
    fn new(seed: u8, host: &str) -> Self {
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

    fn thumbprint(&self) -> PubkeyThumbprint {
        self.typed.thumbprint()
    }
}

/// Build a Member VC + envelope signed by `issuer` for `subject`,
/// pinned to the test log's `(root, proof)`.
fn build_vc(
    subject: &Party,
    issuer: &Party,
    capabilities: ScopeSet,
    bucket_url: &str,
    bucket_index: u32,
    valid_from: u64,
    valid_until: u64,
) -> (MemberVC, LoggedEnvelope44) {
    build_vc_with_id(
        &[1u8; 16],
        subject,
        issuer,
        capabilities,
        bucket_url,
        bucket_index,
        valid_from,
        valid_until,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_vc_with_id(
    vc_id: &[u8; 16],
    subject: &Party,
    issuer: &Party,
    capabilities: ScopeSet,
    bucket_url: &str,
    bucket_index: u32,
    valid_from: u64,
    valid_until: u64,
) -> (MemberVC, LoggedEnvelope44) {
    let vc = MemberVC {
        vc_id: *vc_id,
        issuer: issuer.did.clone(),
        subject_pubkey_thumbprint: subject.thumbprint(),
        subject_keys: subject.bytes.clone(),
        capabilities,
        valid_from,
        valid_until,
        status_list_ref: StatusListRef::new(bucket_url.to_string(), 0, bucket_index)
            .expect("URL within cap"),
    };
    let payload = vc.encode_payload();

    let sig = prudent_core::codec::cose::HybridEnvelope44::sign(
        payload.to_vec(),
        prudent_core::codec::CosePurpose::MemberVc,
        &issuer.secret.ed25519,
        &issuer.secret.mldsa,
    )
    .expect("COSE payload must fit the profile")
    .signature;
    let envelope = HybridEnvelope44 {
        payload,
        signature: sig,
    };
    (
        vc,
        content_log::logged(envelope, CosePurpose::MemberVc, &issuer.bytes, log_id()),
    )
}

/// Build an X-Site TC chain link signed by `issuer` recognising
/// `subject`'s keys for `caps`. The presentation helper refreshes its
/// detached receipt against the same model checkpoint as the member VC.
/// Each issuer has a separate TC status URL; the production engine checks it.
fn build_chain_link(
    issuer: &Party,
    subject: &Party,
    caps: ScopeSet,
    valid_from: u64,
    valid_until: u64,
) -> ChainLink {
    let tc = XSiteTC {
        tc_id: [0xAA; 16],
        issuer: issuer.did.clone(),
        subject: subject.did.clone(),
        subject_root_pubkeys: subject.bytes.clone(),
        recognised_capabilities: caps,
        valid_from,
        valid_until,
        status_list_ref: StatusListRef::new(chain_status_url(issuer), 0, 0).unwrap(),
    };
    let payload = tc.encode_payload();

    let sig = prudent_core::codec::cose::HybridEnvelope44::sign(
        payload.to_vec(),
        prudent_core::codec::CosePurpose::XSiteTrust,
        &issuer.secret.ed25519,
        &issuer.secret.mldsa,
    )
    .expect("COSE payload must fit the profile")
    .signature;
    let envelope = HybridEnvelope44 {
        payload,
        signature: sig,
    };
    ChainLink {
        envelope: content_log::logged(envelope, CosePurpose::XSiteTrust, &issuer.bytes, log_id()),
    }
}

fn chain_status_url(issuer: &Party) -> String {
    format!(
        "https://{}/tc-status/0.cbor",
        issuer.did.as_str().strip_prefix("did:web:").unwrap()
    )
}

/// One bucket at `url` whose bitstring marks each index in
/// `revoked_indices` as revoked.
fn make_bucket(url: &str, issuer: &Party, size: u32, revoked_indices: &[u32]) -> StatusListBucket {
    StatusListBucket {
        bucket: 0,
        bucket_url: url.to_string(),
        issuer_did: issuer.did.clone(),
        size,
        frozen: false,
        issued_at: NOW_MS,
        valid_until: NOW_MS + prudent_core::status_list::MAX_BUCKET_VALIDITY_MS,
        generation: 0,
        bitstring: gzip_bitstring(size, revoked_indices),
    }
}

/// Tied-together test world: parties, verifier, the canonical VC,
/// and the canonical envelope. Tests mutate copies of `envelope`
/// to simulate attacks without re-running the whole signing path.
#[allow(dead_code)]
struct World {
    issuer: Party,
    subject: Party,
    verifier: Verifier,
    sth_cache: Arc<MemorySTHCache>,
    status: Arc<InMemoryStatusProvider>,
    vc: MemberVC,
    envelope: LoggedEnvelope44,
    bucket_url: String,
}

impl World {
    fn happy() -> Self {
        let issuer = Party::new(0x10, "issuer.example");
        let subject = Party::new(0x20, "subject.example");
        let bucket_url = "https://issuer.example/status/0.cbor".to_string();
        let caps = ScopeSet::from_strings(["mesh.peer", "audit.read"]).unwrap();
        let (vc, envelope) = build_vc(
            &subject,
            &issuer,
            caps,
            &bucket_url,
            42,
            VALID_FROM,
            VALID_UNTIL,
        );
        let sth_cache = Arc::new(MemorySTHCache::new());
        warm_sth(
            &sth_cache,
            envelope.receipt.inclusion.checkpoint.root_hash,
            NOW_MS / 1000,
        );

        let status = Arc::new(InMemoryStatusProvider::new());
        // 128-bit bucket, nothing revoked.
        status.insert(
            bucket_url.clone(),
            make_bucket(&bucket_url, &issuer, 128, &[]),
        );

        let verifier = Verifier::new(
            vec![TrustedRoot {
                site: issuer.did.clone(),
                root_pubkeys: issuer.bytes.clone(),
            }],
            status.clone() as Arc<dyn prudent_admission::verifier::StatusBucketProvider>,
            sth_cache.clone() as Arc<dyn STHCache>,
            log_id(),
        );
        Self {
            issuer,
            subject,
            verifier,
            sth_cache,
            status,
            vc,
            envelope,
            bucket_url,
        }
    }

    fn verify(&self, required: Scope) -> Result<VerifiedClaim, VerifierError> {
        self.verifier.verify(VerifierInput {
            evidence: prudent_admission::verifier::MembershipEvidence {
                envelope: self.envelope.clone(),
                chain: vec![],
                active_deltas: vec![],
                federation_groups: vec![],
            },
            required_capability: required,
            time: prudent_core::clock::FixedClock::new(NOW_MS).decision(),
        })
    }
}

#[cfg(all(feature = "durable-status", not(madsim)))]
#[test]
fn existing_membership_receipt_uses_a_fresh_proven_head_without_renewing_prior_decision() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use prudent_admission::transparency::{
        cache::NOMINAL_TTL_SECS, CheckpointHistory, ContentLogError, PinnedContentLog, ProofError,
    };
    use prudent_core::clock::FixedClock;
    use sigstore_merkle::tree::{hash_children, hash_leaf};
    use sigstore_types::Sha256Hash;

    let w = World::happy();
    let origin = "checkpoint.example/receipt";
    let name = signed_note::KeyName::new(origin.to_owned()).unwrap();
    let key = ed25519_dalek::SigningKey::from_bytes(&[37; 32]);
    let vkey = signed_note::new_encoded_ed25519_verifier_key(&name, &key.verifying_key());
    let signer = signed_note::Ed25519NoteSigner::new(name, key);
    let pin = PinnedContentLog::new(origin.into(), vkey).unwrap();
    let envelope = content_log::logged(
        w.envelope.envelope,
        CosePurpose::MemberVc,
        &w.issuer.bytes,
        pin.id(),
    );
    let root = Sha256Hash::from_bytes(envelope.receipt.inclusion.checkpoint.root_hash);
    let note = |size, root: &Sha256Hash| {
        let body = format!("{origin}\n{size}\n{}\n", STANDARD.encode(root.as_bytes()));
        let mut note = signed_note::Note::new(body.as_bytes(), &[]).unwrap();
        note.add_sigs(&[&signer]).unwrap();
        note.to_bytes()
    };

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("checkpoint.sqlite");
    let initial_expiry = NOW_MS + 10_000;
    CheckpointHistory::initialize(
        &path,
        &pin,
        &note(1, &root),
        initial_expiry / 1_000 - NOMINAL_TTL_SECS,
    )
    .unwrap();
    let history = Arc::new(CheckpointHistory::open_existing(&path, pin.clone()).unwrap());
    let writer = CheckpointHistory::open_existing(&path, pin.clone()).unwrap();
    let verifier = Verifier::new(
        vec![TrustedRoot {
            site: w.issuer.did.clone(),
            root_pubkeys: w.issuer.bytes.clone(),
        }],
        w.status,
        history,
        pin.id(),
    );
    let clock = FixedClock::new(NOW_MS);
    let input = |envelope| {
        VerifierInput::new(
            envelope,
            Scope::admission("mesh.peer").unwrap(),
            clock.decision(),
        )
    };
    let previous = verifier.verify(input(envelope.clone())).unwrap();
    assert_eq!(previous.valid_until(), initial_expiry);

    let sibling = hash_leaf(b"another log entry");
    let next_root = hash_children(&root, &sibling);
    clock.advance(1_000);
    writer
        .observe(
            &note(2, &next_root),
            &[*sibling.as_bytes()],
            clock.decision(),
        )
        .unwrap();
    clock.set(initial_expiry);
    assert!(previous.check_time().is_err());
    let fresh_decision = verifier.verify(input(envelope.clone())).unwrap();
    assert_eq!(
        fresh_decision.valid_until(),
        NOW_MS + NOMINAL_TTL_SECS * 1_000
    );

    let mut wrong_root = envelope;
    wrong_root.receipt.inclusion.checkpoint.root_hash = [0; 32];
    assert!(matches!(
        verifier.verify(input(wrong_root)),
        Err(VerifierError::ContentLog(ContentLogError::Proof(
            ProofError::CheckpointRootMismatch { tree_size: 1 }
        )))
    ));
}

// --- happy paths --------------------------------------------------------

#[test]
fn accepts_happy_path_direct_trusted_root() {
    let w = World::happy();
    let req = Scope::admission("mesh.peer").unwrap();
    let verified = w.verify(req.clone()).expect("verify");
    assert_eq!(verified.issuer, w.issuer.did);
    assert!(verified.effective_capabilities.contains(&req));
}

#[test]
fn accepts_happy_path_one_hop_chain() {
    // Trusted root A, one chain link A→B (the issuer). One real
    // chain hop, plus the implicit direct-trust at the root.
    let root = Party::new(0x30, "root.example");
    let chain_b = Party::new(0x40, "chain-b.example");
    let subject = Party::new(0x50, "subject2.example");
    let caps_ab = ScopeSet::from_strings(["mesh.peer", "audit.read", "service.host"]).unwrap();
    let caps_vc = ScopeSet::from_strings(["mesh.peer", "audit.read"]).unwrap();
    let bucket_url = "https://chain-b.example/status/0.cbor";

    let (_vc, envelope) = build_vc(
        &subject,
        &chain_b,
        caps_vc.clone(),
        bucket_url,
        7,
        VALID_FROM,
        VALID_UNTIL,
    );
    let sth_cache = Arc::new(MemorySTHCache::new());
    warm_sth(
        &sth_cache,
        envelope.receipt.inclusion.checkpoint.root_hash,
        NOW_MS / 1000,
    );
    let status = Arc::new(InMemoryStatusProvider::new());
    status.insert(bucket_url, make_bucket(bucket_url, &chain_b, 128, &[]));
    status.insert(
        chain_status_url(&root),
        make_bucket(&chain_status_url(&root), &root, 128, &[]),
    );
    let verifier = Verifier::new(
        vec![TrustedRoot {
            site: root.did.clone(),
            root_pubkeys: root.bytes.clone(),
        }],
        status.clone() as Arc<dyn prudent_admission::verifier::StatusBucketProvider>,
        sth_cache.clone() as Arc<dyn STHCache>,
        log_id(),
    );
    let chain = vec![build_chain_link(
        &root,
        &chain_b,
        caps_ab,
        VALID_FROM,
        VALID_UNTIL,
    )];
    let req = Scope::admission("audit.read").unwrap();
    let verified = verifier
        .verify({
            let mut input = VerifierInput {
                evidence: prudent_admission::verifier::MembershipEvidence {
                    envelope,
                    chain,
                    active_deltas: vec![],
                    federation_groups: vec![],
                },
                required_capability: req.clone(),
                time: prudent_core::clock::FixedClock::new(NOW_MS).decision(),
            };
            content_log::refresh(&mut input, &sth_cache, NOW_MS / 1000);
            input
        })
        .expect("one-hop verify");
    assert_eq!(verified.issuer, chain_b.did);
    assert!(verified.effective_capabilities.contains(&req));
    // chain restricted to caps_vc ∩ caps_ab = caps_vc
    assert_eq!(verified.effective_capabilities, caps_vc);
}

#[test]
fn accepts_two_hop_chain_with_anchor_issued_group() {
    // Genuine A→B→C chain: A is the trusted root, B is a delegate
    // Site, C is the credential issuer. Exercises the prior-subject-
    // keys carry-forward inside the walker (B's keys flow from
    // hop-1 into hop-2's signature verification).
    let root_a = Party::new(0x31, "a.example");
    let site_b = Party::new(0x41, "b.example");
    let issuer_c = Party::new(0x51, "c.example");
    let subject = Party::new(0x61, "subj.example");

    let caps_ab = ScopeSet::from_strings(["mesh.peer", "audit.read", "service.host"]).unwrap();
    let caps_bc = ScopeSet::from_strings(["mesh.peer", "audit.read"]).unwrap();
    let caps_vc = ScopeSet::from_strings(["mesh.peer", "audit.read"]).unwrap();
    let bucket_url = "https://c.example/status/0.cbor";

    let (_vc, envelope) = build_vc(
        &subject,
        &issuer_c,
        caps_vc.clone(),
        bucket_url,
        11,
        VALID_FROM,
        VALID_UNTIL,
    );
    let sth_cache = Arc::new(MemorySTHCache::new());
    warm_sth(
        &sth_cache,
        envelope.receipt.inclusion.checkpoint.root_hash,
        NOW_MS / 1000,
    );
    let status = Arc::new(InMemoryStatusProvider::new());
    status.insert(bucket_url, make_bucket(bucket_url, &issuer_c, 128, &[]));
    status.insert(
        chain_status_url(&root_a),
        make_bucket(&chain_status_url(&root_a), &root_a, 128, &[]),
    );
    status.insert(
        chain_status_url(&site_b),
        make_bucket(&chain_status_url(&site_b), &site_b, 128, &[]),
    );
    status.insert(
        group_status_url(&root_a),
        make_bucket(&group_status_url(&root_a), &root_a, 128, &[]),
    );

    // Hop 1: A→B with caps_ab. Hop 2: B→C with caps_bc ⊆ caps_ab.
    let l_ab = build_chain_link(&root_a, &site_b, caps_ab, VALID_FROM, VALID_UNTIL);
    let l_bc = build_chain_link(&site_b, &issuer_c, caps_bc.clone(), VALID_FROM, VALID_UNTIL);
    let group = build_federation_group(
        [0x46; 16],
        &root_a,
        &[&root_a.did, &site_b.did, &issuer_c.did],
        caps_bc.clone(),
        VALID_FROM,
        VALID_UNTIL,
    );
    let verifier = Verifier::new(
        vec![TrustedRoot {
            site: root_a.did.clone(),
            root_pubkeys: root_a.bytes.clone(),
        }],
        status as Arc<dyn prudent_admission::verifier::StatusBucketProvider>,
        sth_cache.clone() as Arc<dyn STHCache>,
        log_id(),
    );
    let req = Scope::admission("audit.read").unwrap();
    let verified = verifier
        .verify({
            let mut input = VerifierInput {
                evidence: prudent_admission::verifier::MembershipEvidence {
                    envelope,
                    chain: vec![l_ab, l_bc],
                    active_deltas: vec![],
                    federation_groups: vec![group],
                },
                required_capability: req.clone(),
                time: prudent_core::clock::FixedClock::new(NOW_MS).decision(),
            };
            content_log::refresh(&mut input, &sth_cache, NOW_MS / 1000);
            input
        })
        .expect("A→B→C verify");
    assert_eq!(verified.issuer, issuer_c.did);
    assert!(verified.effective_capabilities.contains(&req));
    // Effective = (B→C tail caps) ∩ (vc caps) = caps_bc ∩ caps_vc = caps_vc.
    assert_eq!(verified.effective_capabilities, caps_vc);
}

// --- attack scenarios (negative paths) ----------------------------------

#[test]
fn rejects_expired_credential() {
    let w = World::happy();
    let req = Scope::admission("mesh.peer").unwrap();
    let res = w.verifier.verify(VerifierInput {
        evidence: prudent_admission::verifier::MembershipEvidence {
            envelope: w.envelope.clone(),
            chain: vec![],
            active_deltas: vec![],
            federation_groups: vec![],
        },
        required_capability: req,
        time: prudent_core::clock::FixedClock::new(VALID_UNTIL + 1).decision(),
    });
    assert!(matches!(res, Err(VerifierError::Expired { .. })));
}

#[test]
fn rejects_not_yet_valid_credential() {
    let w = World::happy();
    let req = Scope::admission("mesh.peer").unwrap();
    let res = w.verifier.verify(VerifierInput {
        evidence: prudent_admission::verifier::MembershipEvidence {
            envelope: w.envelope.clone(),
            chain: vec![],
            active_deltas: vec![],
            federation_groups: vec![],
        },
        required_capability: req,
        time: prudent_core::clock::FixedClock::new(VALID_FROM - 1).decision(),
    });
    assert!(matches!(res, Err(VerifierError::NotYetValid { .. })));
}

#[test]
fn rejects_tampered_signature() {
    let mut w = World::happy();
    // Flip a byte of the ed25519 sig.
    let mut bad_ed = w.envelope.envelope.signature.ed25519;
    bad_ed[0] ^= 0xFF;
    let mldsa_clone = w.envelope.envelope.signature.mldsa.clone();
    w.envelope.envelope.signature =
        HybridSignature44::new(bad_ed, mldsa_clone).expect("ml-dsa len");
    let req = Scope::admission("mesh.peer").unwrap();
    let res = w.verify(req);
    assert!(matches!(
        res,
        Err(VerifierError::HybridVerify(
            HybridVerifyError::Ed25519Failed | HybridVerifyError::BothFailed
        ))
    ));
}

#[test]
fn rejects_tampered_mldsa_signature() {
    let mut w = World::happy();
    let ed = w.envelope.envelope.signature.ed25519;
    let mut bad_mldsa = w.envelope.envelope.signature.mldsa.clone();
    bad_mldsa[0] ^= 0xFF;
    w.envelope.envelope.signature = HybridSignature44::new(ed, bad_mldsa).expect("ml-dsa len");
    let req = Scope::admission("mesh.peer").unwrap();
    let res = w.verify(req);
    assert!(matches!(
        res,
        Err(VerifierError::HybridVerify(
            HybridVerifyError::MlDsaFailed | HybridVerifyError::BothFailed
        ))
    ));
}

#[test]
fn rejects_revoked_credential() {
    let w = World::happy();
    // Revoke bucket index 42 (the index this VC points at).
    w.status.insert(
        w.bucket_url.clone(),
        make_bucket(&w.bucket_url, &w.issuer, 128, &[42]),
    );
    let req = Scope::admission("mesh.peer").unwrap();
    let res = w.verify(req);
    assert!(matches!(
        res,
        Err(VerifierError::Revoked {
            bucket_index: 42,
            ..
        })
    ));
}

#[test]
fn rejects_missing_status_bucket() {
    let w = World::happy();
    w.status.remove(&w.bucket_url);
    let req = Scope::admission("mesh.peer").unwrap();
    let res = w.verify(req);
    assert!(matches!(res, Err(VerifierError::StatusFetch(_))));
}

#[test]
fn rejects_log_id_mismatch() {
    // Build the world with a different Rekor log pin; the credential
    // points at LOG_BYTE; the verifier expects 0xCD.
    let w = World::happy();
    let status = w.status.clone();
    let other_log = LogId([0xCD; 32]);
    let sth_cache = Arc::new(MemorySTHCache::new());
    warm_sth(
        &sth_cache,
        w.envelope.receipt.inclusion.checkpoint.root_hash,
        NOW_MS / 1000,
    );
    let verifier = Verifier::new(
        vec![TrustedRoot {
            site: w.issuer.did.clone(),
            root_pubkeys: w.issuer.bytes.clone(),
        }],
        status as Arc<dyn prudent_admission::verifier::StatusBucketProvider>,
        sth_cache.clone() as Arc<dyn STHCache>,
        other_log,
    );
    let req = Scope::admission("mesh.peer").unwrap();
    let res = verifier.verify(VerifierInput {
        evidence: prudent_admission::verifier::MembershipEvidence {
            envelope: w.envelope.clone(),
            chain: vec![],
            active_deltas: vec![],
            federation_groups: vec![],
        },
        required_capability: req,
        time: prudent_core::clock::FixedClock::new(NOW_MS).decision(),
    });
    assert!(matches!(
        res,
        Err(VerifierError::TransparencyBundle(
            prudent_core::transparency::BundleError::LogMismatch
        ))
    ));
}

#[test]
fn rejects_missing_sth() {
    let w = World::happy();
    // Build a fresh verifier with EMPTY STH cache.
    let empty_cache = Arc::new(MemorySTHCache::new());
    let verifier = Verifier::new(
        vec![TrustedRoot {
            site: w.issuer.did.clone(),
            root_pubkeys: w.issuer.bytes.clone(),
        }],
        w.status.clone() as Arc<dyn prudent_admission::verifier::StatusBucketProvider>,
        empty_cache as Arc<dyn STHCache>,
        log_id(),
    );
    let req = Scope::admission("mesh.peer").unwrap();
    let res = verifier.verify(VerifierInput {
        evidence: prudent_admission::verifier::MembershipEvidence {
            envelope: w.envelope.clone(),
            chain: vec![],
            active_deltas: vec![],
            federation_groups: vec![],
        },
        required_capability: req,
        time: prudent_core::clock::FixedClock::new(NOW_MS).decision(),
    });
    assert!(matches!(
        res,
        Err(VerifierError::Rekor(
            prudent_admission::transparency::RekorError::NoCachedSTH
        ))
    ));
}

#[test]
fn rejects_stale_sth_distinct_from_missing() {
    let w = World::happy();
    let nominal_ttl: u64 = 24 * 60 * 60;
    // STH observed at a time more than 24h before NOW_MS — and
    // crucially still inside the credential's validity window so
    // the temporal step doesn't pre-empt.
    let stale_observed_at = (NOW_MS / 1000).saturating_sub(nominal_ttl + 100);
    let stale_cache = Arc::new(MemorySTHCache::new());
    warm_sth(
        &stale_cache,
        w.envelope.receipt.inclusion.checkpoint.root_hash,
        stale_observed_at,
    );
    let verifier = Verifier::new(
        vec![TrustedRoot {
            site: w.issuer.did.clone(),
            root_pubkeys: w.issuer.bytes.clone(),
        }],
        w.status.clone() as Arc<dyn prudent_admission::verifier::StatusBucketProvider>,
        stale_cache as Arc<dyn STHCache>,
        log_id(),
    );
    let req = Scope::admission("mesh.peer").unwrap();
    let res = verifier.verify(VerifierInput {
        evidence: prudent_admission::verifier::MembershipEvidence {
            envelope: w.envelope.clone(),
            chain: vec![],
            active_deltas: vec![],
            federation_groups: vec![],
        },
        required_capability: req,
        time: prudent_core::clock::FixedClock::new(NOW_MS).decision(),
    });
    assert!(matches!(
        res,
        Err(VerifierError::Rekor(
            prudent_admission::transparency::RekorError::STHStale
        ))
    ));
}

#[test]
fn rejects_capability_not_granted() {
    let w = World::happy();
    let req = Scope::admission("admin.site").unwrap(); // not in VC caps
    let res = w.verify(req);
    assert!(matches!(res, Err(VerifierError::CapabilityNotGranted(_))));
}

#[test]
fn rejects_untrusted_issuer_with_no_chain() {
    let w = World::happy();
    // Verifier with a DIFFERENT trusted root.
    let other_root = Party::new(0x99, "other-root.example");
    let verifier = Verifier::new(
        vec![TrustedRoot {
            site: other_root.did.clone(),
            root_pubkeys: other_root.bytes.clone(),
        }],
        w.status.clone() as Arc<dyn prudent_admission::verifier::StatusBucketProvider>,
        w.sth_cache.clone() as Arc<dyn STHCache>,
        log_id(),
    );
    let req = Scope::admission("mesh.peer").unwrap();
    let res = verifier.verify(VerifierInput {
        evidence: prudent_admission::verifier::MembershipEvidence {
            envelope: w.envelope.clone(),
            chain: vec![],
            active_deltas: vec![],
            federation_groups: vec![],
        },
        required_capability: req,
        time: prudent_core::clock::FixedClock::new(NOW_MS).decision(),
    });
    assert!(matches!(res, Err(VerifierError::ChainBreak(_))));
}

#[test]
fn rejects_chain_l8_subset_violation() {
    let root = Party::new(0xA1, "l8root.example");
    let chain_b = Party::new(0xB2, "l8b.example");
    let subject = Party::new(0xC3, "l8subject.example");
    let bucket_url = "https://l8b.example/status/0.cbor";
    // VC caps include "admin.site" which the chain WIDENS to grant —
    // a L8 violation if the chain hop's caps were narrower. We
    // construct a chain hop A→B with caps ⊊ VC caps.
    let chain_caps = ScopeSet::from_strings(["mesh.peer"]).unwrap();
    let vc_caps = ScopeSet::from_strings(["mesh.peer", "admin.site"]).unwrap();
    let (_vc, envelope) = build_vc(
        &subject,
        &chain_b,
        vc_caps,
        bucket_url,
        7,
        VALID_FROM,
        VALID_UNTIL,
    );
    // Construct a second chain link C → D that widens scope to
    // exercise L8 — we need a 2-link chain for this. Reuse chain_b
    // as the widening party.
    let chain_a = root;
    let chain_c = Party::new(0xD4, "l8c.example");
    // Hop 1: A → B with restrictive caps.
    let l1 = build_chain_link(&chain_a, &chain_b, chain_caps, VALID_FROM, VALID_UNTIL);
    // Hop 2: B → C widening scope (admin.site) — should L8-reject.
    let widened = ScopeSet::from_strings(["mesh.peer", "admin.site"]).unwrap();
    let l2 = build_chain_link(&chain_b, &chain_c, widened, VALID_FROM, VALID_UNTIL);

    let sth_cache = Arc::new(MemorySTHCache::new());
    warm_sth(
        &sth_cache,
        envelope.receipt.inclusion.checkpoint.root_hash,
        NOW_MS / 1000,
    );
    let status = Arc::new(InMemoryStatusProvider::new());
    status.insert(bucket_url, make_bucket(bucket_url, &chain_b, 128, &[]));
    let verifier = Verifier::new(
        vec![TrustedRoot {
            site: chain_a.did.clone(),
            root_pubkeys: chain_a.bytes.clone(),
        }],
        status as Arc<dyn prudent_admission::verifier::StatusBucketProvider>,
        sth_cache.clone() as Arc<dyn STHCache>,
        log_id(),
    );
    let req = Scope::admission("admin.site").unwrap();
    let res = verifier.verify(VerifierInput {
        evidence: prudent_admission::verifier::MembershipEvidence {
            envelope,
            chain: vec![l1, l2],
            active_deltas: vec![],
            federation_groups: vec![],
        },
        required_capability: req,
        time: prudent_core::clock::FixedClock::new(NOW_MS).decision(),
    });
    assert!(matches!(
        res,
        Err(VerifierError::L8SubsetViolation { hop: 1 })
    ));
}

#[test]
fn rejects_chain_tail_subject_mismatch() {
    let root = Party::new(0xE1, "tailroot.example");
    let chain_b = Party::new(0xE2, "tailb.example");
    let real_issuer = Party::new(0xE3, "tailrealissuer.example");
    let subject = Party::new(0xE4, "tailsubject.example");
    let bucket_url = "https://tailrealissuer.example/status/0.cbor";
    let caps = ScopeSet::from_strings(["mesh.peer"]).unwrap();
    // VC is issued by `real_issuer`, but the chain ends at `chain_b`.
    let (_vc, envelope) = build_vc(
        &subject,
        &real_issuer,
        caps.clone(),
        bucket_url,
        0,
        VALID_FROM,
        VALID_UNTIL,
    );
    let l1 = build_chain_link(&root, &chain_b, caps, VALID_FROM, VALID_UNTIL);
    let sth_cache = Arc::new(MemorySTHCache::new());
    warm_sth(
        &sth_cache,
        envelope.receipt.inclusion.checkpoint.root_hash,
        NOW_MS / 1000,
    );
    let status = Arc::new(InMemoryStatusProvider::new());
    status.insert(bucket_url, make_bucket(bucket_url, &real_issuer, 128, &[]));
    let verifier = Verifier::new(
        vec![TrustedRoot {
            site: root.did.clone(),
            root_pubkeys: root.bytes.clone(),
        }],
        status as Arc<dyn prudent_admission::verifier::StatusBucketProvider>,
        sth_cache.clone() as Arc<dyn STHCache>,
        log_id(),
    );
    let req = Scope::admission("mesh.peer").unwrap();
    let res = verifier.verify(VerifierInput {
        evidence: prudent_admission::verifier::MembershipEvidence {
            envelope,
            chain: vec![l1],
            active_deltas: vec![],
            federation_groups: vec![],
        },
        required_capability: req,
        time: prudent_core::clock::FixedClock::new(NOW_MS).decision(),
    });
    assert!(matches!(res, Err(VerifierError::ChainBreak(_))));
}

#[test]
fn rejects_envelope_bytes_corrupted_via_payload_mutation() {
    let w = World::happy();
    // Mutating the envelope payload after signing breaks the hybrid
    // sig. (Also breaks the Rekor leaf hash, but the hybrid-verify
    // step fires first per the engine's step order.)
    let mut bad = w.envelope.clone();
    bad.envelope.payload.push(0xFF);
    let req = Scope::admission("mesh.peer").unwrap();
    let res = w.verifier.verify(VerifierInput {
        evidence: prudent_admission::verifier::MembershipEvidence {
            envelope: bad,
            chain: vec![],
            active_deltas: vec![],
            federation_groups: vec![],
        },
        required_capability: req,
        time: prudent_core::clock::FixedClock::new(NOW_MS).decision(),
    });
    // Envelope decode may reject if the bytes are no longer valid
    // CBOR; if they are, hybrid verify will reject. Both are valid
    // L11 outcomes. Accept either.
    match res {
        Err(VerifierError::CredentialDecode(_))
        | Err(VerifierError::EnvelopeDecode(_))
        | Err(VerifierError::HybridVerify(_)) => {}
        other => panic!("expected decode or hybrid-verify rejection, got {other:?}"),
    }
}

// --- chain-walker coverage added by the post-d6b7bd5 review --------------

/// **Critical-review regression test.** With the prior typed-`tc`-
/// in-`ChainLink` API, a presenter could pair a real
/// `(envelope, sig)` from one hop with a fabricated typed TC and
/// have the walker authorise against the fabricated values. The
/// follow-up commit drops the typed `tc` field and re-decodes the
/// TC from the signed envelope — this test wires a chain hop whose
/// signature is by an attacker (not by the trusted root), so the
/// signature check (which now reads its caps / pubkeys from the
/// decoded signed bytes) must reject with `ChainSignature` rather
/// than authorise the attacker's claimed scope.
#[test]
fn rejects_chain_link_envelope_signed_under_unrelated_keys() {
    let root_a = Party::new(0x71, "ar.example");
    let site_b = Party::new(0x81, "br.example");
    let attacker = Party::new(0x91, "attacker.example");
    let subject = Party::new(0xA1, "subjr.example");
    let caps = ScopeSet::from_strings(["mesh.peer"]).unwrap();
    let bucket_url = "https://br.example/status/0.cbor";

    let (_vc, envelope) = build_vc(
        &subject,
        &site_b,
        caps.clone(),
        bucket_url,
        13,
        VALID_FROM,
        VALID_UNTIL,
    );
    let sth_cache = Arc::new(MemorySTHCache::new());
    warm_sth(
        &sth_cache,
        envelope.receipt.inclusion.checkpoint.root_hash,
        NOW_MS / 1000,
    );
    let status = Arc::new(InMemoryStatusProvider::new());
    status.insert(bucket_url, make_bucket(bucket_url, &site_b, 128, &[]));

    // The "spoof" chain link claims issuer = root_a (the trusted
    // root) and grants caps to site_b, but is signed by the
    // ATTACKER, not by root_a. The walker decodes the TC from the
    // signed bytes — issuer reads as root_a → trusted-root lookup
    // succeeds → then signature is verified against root_a's
    // pubkeys but was actually produced by the attacker → reject.
    let spoof_tc = XSiteTC {
        tc_id: [0xAA; 16],
        issuer: root_a.did.clone(),
        subject: site_b.did.clone(),
        subject_root_pubkeys: site_b.bytes.clone(),
        recognised_capabilities: caps,
        valid_from: VALID_FROM,
        valid_until: VALID_UNTIL,
        status_list_ref: StatusListRef::new("https://x.example/0.cbor", 0, 0).unwrap(),
    };
    let spoof_payload = spoof_tc.encode_payload();

    let spoof_sig = prudent_core::codec::cose::HybridEnvelope44::sign(
        spoof_payload.to_vec(),
        prudent_core::codec::CosePurpose::XSiteTrust,
        &attacker.secret.ed25519,
        &attacker.secret.mldsa,
    )
    .expect("COSE payload must fit the profile")
    .signature;
    let spoof_link = ChainLink {
        envelope: content_log::logged(
            HybridEnvelope44 {
                payload: spoof_payload,
                signature: spoof_sig,
            },
            CosePurpose::XSiteTrust,
            &attacker.bytes,
            log_id(),
        ),
    };

    let verifier = Verifier::new(
        vec![TrustedRoot {
            site: root_a.did.clone(),
            root_pubkeys: root_a.bytes.clone(),
        }],
        status as Arc<dyn prudent_admission::verifier::StatusBucketProvider>,
        sth_cache.clone() as Arc<dyn STHCache>,
        log_id(),
    );
    let req = Scope::admission("mesh.peer").unwrap();
    let res = verifier.verify(VerifierInput {
        evidence: prudent_admission::verifier::MembershipEvidence {
            envelope,
            chain: vec![spoof_link],
            active_deltas: vec![],
            federation_groups: vec![],
        },
        required_capability: req,
        time: prudent_core::clock::FixedClock::new(NOW_MS).decision(),
    });
    assert!(matches!(res, Err(VerifierError::ChainSignature { hop: 0 })));
}

#[test]
fn rejects_chain_link_outside_temporal_validity() {
    // A→B hop expired before NOW_MS — surfaces as ChainTemporal.
    let root_a = Party::new(0x72, "at.example");
    let site_b = Party::new(0x82, "bt.example");
    let subject = Party::new(0xA2, "subjt.example");
    let caps = ScopeSet::from_strings(["mesh.peer"]).unwrap();
    let bucket_url = "https://bt.example/status/0.cbor";

    let (_vc, envelope) = build_vc(
        &subject,
        &site_b,
        caps.clone(),
        bucket_url,
        14,
        VALID_FROM,
        VALID_UNTIL,
    );
    let sth_cache = Arc::new(MemorySTHCache::new());
    warm_sth(
        &sth_cache,
        envelope.receipt.inclusion.checkpoint.root_hash,
        NOW_MS / 1000,
    );
    let status = Arc::new(InMemoryStatusProvider::new());
    status.insert(bucket_url, make_bucket(bucket_url, &site_b, 128, &[]));

    // Expired chain hop: valid_until before NOW_MS.
    let link = build_chain_link(&root_a, &site_b, caps, VALID_FROM, NOW_MS - 1);
    let verifier = Verifier::new(
        vec![TrustedRoot {
            site: root_a.did.clone(),
            root_pubkeys: root_a.bytes.clone(),
        }],
        status as Arc<dyn prudent_admission::verifier::StatusBucketProvider>,
        sth_cache.clone() as Arc<dyn STHCache>,
        log_id(),
    );
    let req = Scope::admission("mesh.peer").unwrap();
    let res = verifier.verify(VerifierInput {
        evidence: prudent_admission::verifier::MembershipEvidence {
            envelope,
            chain: vec![link],
            active_deltas: vec![],
            federation_groups: vec![],
        },
        required_capability: req,
        time: prudent_core::clock::FixedClock::new(NOW_MS).decision(),
    });
    assert!(matches!(res, Err(VerifierError::ChainTemporal { hop: 0 })));
}

#[test]
fn rejects_chain_link_garbage_envelope_payload() {
    // A chain link whose envelope payload is not a decodable XSiteTC
    // surfaces as ChainDecode with the hop tagged.
    let root_a = Party::new(0x73, "ad.example");
    let subject = Party::new(0xA3, "subjd.example");
    let caps = ScopeSet::from_strings(["mesh.peer"]).unwrap();
    let bucket_url = "https://ad.example/status/0.cbor";

    let (_vc, envelope) = build_vc(
        &subject,
        &root_a,
        caps,
        bucket_url,
        15,
        VALID_FROM,
        VALID_UNTIL,
    );
    let sth_cache = Arc::new(MemorySTHCache::new());
    warm_sth(
        &sth_cache,
        envelope.receipt.inclusion.checkpoint.root_hash,
        NOW_MS / 1000,
    );
    let status = Arc::new(InMemoryStatusProvider::new());
    status.insert(bucket_url, make_bucket(bucket_url, &root_a, 128, &[]));

    // Build a "chain link" whose payload is garbage. Sign it with
    // root_a's keys so the failure is strictly the decode step,
    // not the signature step.
    let garbage_payload = b"this is not a TC".to_vec();
    let sig = sign_hybrid_44(
        &root_a.secret.ed25519,
        &root_a.secret.mldsa,
        &garbage_payload,
    );
    let garbage_link = ChainLink {
        envelope: content_log::logged(
            HybridEnvelope44 {
                payload: garbage_payload,
                signature: sig,
            },
            CosePurpose::XSiteTrust,
            &root_a.bytes,
            log_id(),
        ),
    };

    let other_root = Party::new(0xFF, "elsewhere.example");
    let verifier = Verifier::new(
        vec![TrustedRoot {
            site: other_root.did.clone(),
            root_pubkeys: other_root.bytes.clone(),
        }],
        status as Arc<dyn prudent_admission::verifier::StatusBucketProvider>,
        sth_cache.clone() as Arc<dyn STHCache>,
        log_id(),
    );
    let req = Scope::admission("mesh.peer").unwrap();
    let res = verifier.verify(VerifierInput {
        evidence: prudent_admission::verifier::MembershipEvidence {
            envelope,
            chain: vec![garbage_link],
            active_deltas: vec![],
            federation_groups: vec![],
        },
        required_capability: req,
        time: prudent_core::clock::FixedClock::new(NOW_MS).decision(),
    });
    assert!(matches!(
        res,
        Err(VerifierError::ChainDecode { hop: 0, .. })
    ));
}

#[test]
fn rejects_issuer_pubkeys_unauthenticated_when_trusted_root_pubkey_buffer_malformed() {
    // Construct a TrustedRoot whose ML-DSA pubkey buffer is the
    // wrong length. The credential decode + temporal + chain skip
    // all pass; engine step 5 tries to verify the hybrid sig against
    // the malformed pubkey, which fails at pubkey-buffer-decode —
    // surfaced as IssuerPubkeysUnauthenticated, not HybridVerify
    // (per L11: "we don't recognise these keys" ≠ "math didn't add
    // up").
    let w = World::happy();
    let bad_root_pubkeys = prudent_core::identity::KeySetBytes {
        ed25519: w.issuer.bytes.ed25519,
        mldsa: vec![0u8; 10], // wrong length
        x25519: w.issuer.bytes.x25519,
        mlkem: w.issuer.bytes.mlkem.clone(),
    };
    let verifier = Verifier::new(
        vec![TrustedRoot {
            site: w.issuer.did.clone(),
            root_pubkeys: bad_root_pubkeys,
        }],
        w.status.clone() as Arc<dyn prudent_admission::verifier::StatusBucketProvider>,
        w.sth_cache.clone() as Arc<dyn STHCache>,
        log_id(),
    );
    let req = Scope::admission("mesh.peer").unwrap();
    let res = verifier.verify(VerifierInput {
        evidence: prudent_admission::verifier::MembershipEvidence {
            envelope: w.envelope.clone(),
            chain: vec![],
            active_deltas: vec![],
            federation_groups: vec![],
        },
        required_capability: req,
        time: prudent_core::clock::FixedClock::new(NOW_MS).decision(),
    });
    assert!(matches!(
        res,
        Err(VerifierError::IssuerPubkeysUnauthenticated)
    ));
}

#[test]
fn rejects_chain_too_long() {
    // A chain longer than MAX_CHAIN_HOPS is bounded at the L7 cap.
    use prudent_admission::verifier::chain::MAX_CHAIN_HOPS;
    let root_a = Party::new(0x74, "ax.example");
    let site_b = Party::new(0x84, "bx.example");
    let subject = Party::new(0xA4, "subjx.example");
    let caps = ScopeSet::from_strings(["mesh.peer"]).unwrap();
    let bucket_url = "https://bx.example/status/0.cbor";

    let (_vc, envelope) = build_vc(
        &subject,
        &site_b,
        caps.clone(),
        bucket_url,
        16,
        VALID_FROM,
        VALID_UNTIL,
    );
    let sth_cache = Arc::new(MemorySTHCache::new());
    warm_sth(
        &sth_cache,
        envelope.receipt.inclusion.checkpoint.root_hash,
        NOW_MS / 1000,
    );
    let status = Arc::new(InMemoryStatusProvider::new());
    status.insert(bucket_url, make_bucket(bucket_url, &site_b, 128, &[]));

    let link = build_chain_link(&root_a, &site_b, caps, VALID_FROM, VALID_UNTIL);
    let oversize_chain: Vec<ChainLink> = std::iter::repeat_n(link, MAX_CHAIN_HOPS + 1).collect();
    let verifier = Verifier::new(
        vec![TrustedRoot {
            site: root_a.did.clone(),
            root_pubkeys: root_a.bytes.clone(),
        }],
        status as Arc<dyn prudent_admission::verifier::StatusBucketProvider>,
        sth_cache.clone() as Arc<dyn STHCache>,
        log_id(),
    );
    let req = Scope::admission("mesh.peer").unwrap();
    let res = verifier.verify(VerifierInput {
        evidence: prudent_admission::verifier::MembershipEvidence {
            envelope,
            chain: oversize_chain,
            active_deltas: vec![],
            federation_groups: vec![],
        },
        required_capability: req,
        time: prudent_core::clock::FixedClock::new(NOW_MS).decision(),
    });
    assert!(matches!(res, Err(VerifierError::ChainTooLong(_))));
}

// --- Phase 1B.0: Capability Delta + Federation Group + signed status -----

use prudent_core::credentials::{CapabilityDelta, FederationGroup};

#[allow(clippy::too_many_arguments)]
fn build_capability_delta(
    delta_id: [u8; 16],
    vc_id_ref: [u8; 16],
    issuer: &Party,
    added: ScopeSet,
    removed: ScopeSet,
    valid_from: u64,
    valid_until: u64,
) -> LoggedEnvelope44 {
    let delta = CapabilityDelta {
        delta_id,
        vc_id_ref,
        added_capabilities: added,
        removed_capabilities: removed,
        valid_from,
        valid_until,
        issuer: issuer.did.clone(),
        status_list_ref: StatusListRef::new(
            format!(
                "https://{}/status/0.cbor",
                issuer.did.as_str().strip_prefix("did:web:").unwrap()
            ),
            0,
            63,
        )
        .unwrap(),
    };
    let payload = delta.encode_payload();

    let sig = prudent_core::codec::cose::HybridEnvelope44::sign(
        payload.to_vec(),
        prudent_core::codec::CosePurpose::CapabilityDelta,
        &issuer.secret.ed25519,
        &issuer.secret.mldsa,
    )
    .expect("COSE payload must fit the profile")
    .signature;
    content_log::logged(
        HybridEnvelope44 {
            payload,
            signature: sig,
        },
        CosePurpose::CapabilityDelta,
        &issuer.bytes,
        log_id(),
    )
}

fn build_federation_group(
    group_id: [u8; 16],
    admin: &Party,
    members: &[&DidUri],
    unified: ScopeSet,
    valid_from: u64,
    valid_until: u64,
) -> LoggedEnvelope44 {
    let group = FederationGroup {
        group_id,
        member_sites: members.iter().map(|d| (*d).clone()).collect(),
        unified_capabilities: unified,
        valid_from,
        valid_until,
        issuer: admin.did.clone(),
        status_list_ref: StatusListRef::new(group_status_url(admin), 0, 7).unwrap(),
    };
    let payload = group.encode_payload();

    let sig = prudent_core::codec::cose::HybridEnvelope44::sign(
        payload.to_vec(),
        prudent_core::codec::CosePurpose::FederationGroup,
        &admin.secret.ed25519,
        &admin.secret.mldsa,
    )
    .expect("COSE payload must fit the profile")
    .signature;
    content_log::logged(
        HybridEnvelope44 {
            payload,
            signature: sig,
        },
        CosePurpose::FederationGroup,
        &admin.bytes,
        log_id(),
    )
}

fn group_status_url(admin: &Party) -> String {
    format!(
        "https://{}/group-status/0.cbor",
        admin.did.as_str().strip_prefix("did:web:").unwrap()
    )
}

#[test]
fn accepts_capability_delta_pure_add_grants_extra_scope() {
    // Base VC grants mesh.peer; a Delta from the same issuer adds
    // audit.read. The relying party demands audit.read — accepted.
    let w = World::happy();
    let delta = build_capability_delta(
        [0xD1; 16],
        w.vc.vc_id,
        &w.issuer,
        ScopeSet::from_strings(["audit.read"]).unwrap(),
        ScopeSet::new(),
        VALID_FROM,
        VALID_UNTIL,
    );
    let req = Scope::admission("audit.read").unwrap();
    let verified = w
        .verifier
        .verify({
            let mut input = VerifierInput {
                evidence: prudent_admission::verifier::MembershipEvidence {
                    envelope: w.envelope.clone(),
                    chain: vec![],
                    active_deltas: vec![delta],
                    federation_groups: vec![],
                },
                required_capability: req.clone(),
                time: prudent_core::clock::FixedClock::new(NOW_MS).decision(),
            };
            content_log::refresh(&mut input, &w.sth_cache, NOW_MS / 1000);
            input
        })
        .expect("delta-augmented verify");
    assert!(verified.effective_capabilities.contains(&req));
}

#[test]
fn rejects_capability_delta_removes_required_scope() {
    // Base VC grants mesh.peer; a Delta from the same issuer removes
    // mesh.peer. Relying party demands mesh.peer — capability not
    // granted.
    let w = World::happy();
    let delta = build_capability_delta(
        [0xD2; 16],
        w.vc.vc_id,
        &w.issuer,
        ScopeSet::new(),
        ScopeSet::from_strings(["mesh.peer"]).unwrap(),
        VALID_FROM,
        VALID_UNTIL,
    );
    let req = Scope::admission("mesh.peer").unwrap();
    let res = w.verifier.verify({
        let mut input = VerifierInput {
            evidence: prudent_admission::verifier::MembershipEvidence {
                envelope: w.envelope.clone(),
                chain: vec![],
                active_deltas: vec![delta],
                federation_groups: vec![],
            },
            required_capability: req,
            time: prudent_core::clock::FixedClock::new(NOW_MS).decision(),
        };
        content_log::refresh(&mut input, &w.sth_cache, NOW_MS / 1000);
        input
    });
    assert!(matches!(res, Err(VerifierError::CapabilityNotGranted(_))));
}

#[test]
fn rejects_capability_delta_wrong_vc_id() {
    let w = World::happy();
    let delta = build_capability_delta(
        [0xD3; 16],
        [0xFF; 16], // wrong vc_id_ref
        &w.issuer,
        ScopeSet::from_strings(["audit.read"]).unwrap(),
        ScopeSet::new(),
        VALID_FROM,
        VALID_UNTIL,
    );
    let req = Scope::admission("mesh.peer").unwrap();
    let res = w.verifier.verify(VerifierInput {
        evidence: prudent_admission::verifier::MembershipEvidence {
            envelope: w.envelope.clone(),
            chain: vec![],
            active_deltas: vec![delta],
            federation_groups: vec![],
        },
        required_capability: req,
        time: prudent_core::clock::FixedClock::new(NOW_MS).decision(),
    });
    assert!(matches!(res, Err(VerifierError::DeltaWrongVcId { .. })));
}

#[test]
fn rejects_capability_delta_issuer_mismatch() {
    // Delta signed by a different Site than the credential's issuer.
    let w = World::happy();
    let other = Party::new(0xCE, "other.example");
    let delta = build_capability_delta(
        [0xD4; 16],
        w.vc.vc_id,
        &other,
        ScopeSet::from_strings(["audit.read"]).unwrap(),
        ScopeSet::new(),
        VALID_FROM,
        VALID_UNTIL,
    );
    let req = Scope::admission("mesh.peer").unwrap();
    let res = w.verifier.verify(VerifierInput {
        evidence: prudent_admission::verifier::MembershipEvidence {
            envelope: w.envelope.clone(),
            chain: vec![],
            active_deltas: vec![delta],
            federation_groups: vec![],
        },
        required_capability: req,
        time: prudent_core::clock::FixedClock::new(NOW_MS).decision(),
    });
    assert!(matches!(
        res,
        Err(VerifierError::DeltaIssuerMismatch { .. })
    ));
}

#[test]
fn rejects_capability_delta_outside_temporal() {
    let w = World::happy();
    let delta = build_capability_delta(
        [0xD5; 16],
        w.vc.vc_id,
        &w.issuer,
        ScopeSet::from_strings(["audit.read"]).unwrap(),
        ScopeSet::new(),
        VALID_FROM,
        VALID_FROM + 100, // expires almost immediately
    );
    let req = Scope::admission("mesh.peer").unwrap();
    let res = w.verifier.verify(VerifierInput {
        evidence: prudent_admission::verifier::MembershipEvidence {
            envelope: w.envelope.clone(),
            chain: vec![], // now is well past valid_until
            active_deltas: vec![delta],
            federation_groups: vec![],
        },
        required_capability: req,
        time: prudent_core::clock::FixedClock::new(NOW_MS).decision(),
    });
    assert!(matches!(res, Err(VerifierError::DeltaTemporal { .. })));
}

#[test]
fn rejects_capability_delta_tampered_signature() {
    let w = World::happy();
    let mut delta = build_capability_delta(
        [0xD6; 16],
        w.vc.vc_id,
        &w.issuer,
        ScopeSet::from_strings(["audit.read"]).unwrap(),
        ScopeSet::new(),
        VALID_FROM,
        VALID_UNTIL,
    );
    // Flip a byte in the ed25519 sig.
    let mut ed = delta.envelope.signature.ed25519;
    ed[0] ^= 0xFF;
    delta.envelope.signature = HybridSignature44::new(ed, delta.envelope.signature.mldsa).unwrap();
    let req = Scope::admission("mesh.peer").unwrap();
    let res = w.verifier.verify(VerifierInput {
        evidence: prudent_admission::verifier::MembershipEvidence {
            envelope: w.envelope.clone(),
            chain: vec![],
            active_deltas: vec![delta],
            federation_groups: vec![],
        },
        required_capability: req,
        time: prudent_core::clock::FixedClock::new(NOW_MS).decision(),
    });
    assert!(matches!(res, Err(VerifierError::DeltaSignature { .. })));
}

#[test]
fn federation_group_with_trusted_admin_restricts_effective_scope() {
    // The issuer is itself a trusted root in this test setup. Build
    // a separate "group admin" trusted root that publishes a
    // FederationGroup including the issuer as a member, with a
    // unified scope that does NOT include audit.read. Even if we
    // add audit.read via a Delta, the group restricts it back out.
    let admin = Party::new(0xF0, "fed-admin.example");
    let mut w = World::happy();
    w.status.insert(
        group_status_url(&admin),
        make_bucket(&group_status_url(&admin), &admin, 128, &[]),
    );
    // Add `admin` to trusted roots by reconstructing the verifier.
    let trusted = vec![
        TrustedRoot {
            site: w.issuer.did.clone(),
            root_pubkeys: w.issuer.bytes.clone(),
        },
        TrustedRoot {
            site: admin.did.clone(),
            root_pubkeys: admin.bytes.clone(),
        },
    ];
    w.verifier = Verifier::new(
        trusted,
        w.status.clone() as Arc<dyn prudent_admission::verifier::StatusBucketProvider>,
        w.sth_cache.clone() as Arc<dyn STHCache>,
        log_id(),
    );

    let group = build_federation_group(
        [0x6F; 16],
        &admin,
        &[&w.issuer.did],
        ScopeSet::from_strings(["mesh.peer"]).unwrap(), // restricts to mesh.peer only
        VALID_FROM,
        VALID_UNTIL,
    );
    // Member VC's base caps include both mesh.peer and audit.read.
    // Group intersects to just mesh.peer.
    let req_mesh = Scope::admission("mesh.peer").unwrap();
    let res_mesh = w.verifier.verify({
        let mut input = VerifierInput {
            evidence: prudent_admission::verifier::MembershipEvidence {
                envelope: w.envelope.clone(),
                chain: vec![],
                active_deltas: vec![],
                federation_groups: vec![group.clone()],
            },
            required_capability: req_mesh.clone(),
            time: prudent_core::clock::FixedClock::new(NOW_MS).decision(),
        };
        content_log::refresh(&mut input, &w.sth_cache, NOW_MS / 1000);
        input
    });
    let verified = res_mesh.expect("group accepts mesh.peer");
    assert!(verified.effective_capabilities.contains(&req_mesh));

    let req_audit = Scope::admission("audit.read").unwrap();
    let res_audit = w.verifier.verify({
        let mut input = VerifierInput {
            evidence: prudent_admission::verifier::MembershipEvidence {
                envelope: w.envelope.clone(),
                chain: vec![],
                active_deltas: vec![],
                federation_groups: vec![group],
            },
            required_capability: req_audit,
            time: prudent_core::clock::FixedClock::new(NOW_MS).decision(),
        };
        content_log::refresh(&mut input, &w.sth_cache, NOW_MS / 1000);
        input
    });
    assert!(matches!(
        res_audit,
        Err(VerifierError::CapabilityNotGranted(_))
    ));
}

#[test]
fn rejects_presented_federation_group_with_untrusted_admin() {
    // Invalid presented evidence cannot silently disappear from composition.
    let untrusted_admin = Party::new(0xF1, "rogue-admin.example");
    let w = World::happy();
    let group = build_federation_group(
        [0x70; 16],
        &untrusted_admin,
        &[&w.issuer.did],
        ScopeSet::from_strings(["mesh.peer"]).unwrap(),
        VALID_FROM,
        VALID_UNTIL,
    );
    // The verifier was constructed with only `w.issuer` as a
    // trusted root, so the group cannot be authenticated.
    let req = Scope::admission("audit.read").unwrap();
    let res = w.verifier.verify(VerifierInput {
        evidence: prudent_admission::verifier::MembershipEvidence {
            envelope: w.envelope.clone(),
            chain: vec![],
            active_deltas: vec![],
            federation_groups: vec![group],
        },
        required_capability: req.clone(),
        time: prudent_core::clock::FixedClock::new(NOW_MS).decision(),
    });
    assert!(
        matches!(res, Err(VerifierError::FederationGroupUntrusted { group_id })
        if group_id == [0x70; 16])
    );
}

#[test]
fn rejects_federation_group_tampered_signature() {
    // A group from a TRUSTED admin but with a bad signature is
    // rejected explicitly (not silently skipped — discriminator).
    let admin = Party::new(0xF2, "fed-admin2.example");
    let mut w = World::happy();
    w.verifier = Verifier::new(
        vec![
            TrustedRoot {
                site: w.issuer.did.clone(),
                root_pubkeys: w.issuer.bytes.clone(),
            },
            TrustedRoot {
                site: admin.did.clone(),
                root_pubkeys: admin.bytes.clone(),
            },
        ],
        w.status.clone() as Arc<dyn prudent_admission::verifier::StatusBucketProvider>,
        w.sth_cache.clone() as Arc<dyn STHCache>,
        log_id(),
    );
    let mut group = build_federation_group(
        [0x71; 16],
        &admin,
        &[&w.issuer.did],
        ScopeSet::from_strings(["mesh.peer"]).unwrap(),
        VALID_FROM,
        VALID_UNTIL,
    );
    let mut ed = group.envelope.signature.ed25519;
    ed[0] ^= 0xFF;
    group.envelope.signature = HybridSignature44::new(ed, group.envelope.signature.mldsa).unwrap();

    let req = Scope::admission("mesh.peer").unwrap();
    let res = w.verifier.verify(VerifierInput {
        evidence: prudent_admission::verifier::MembershipEvidence {
            envelope: w.envelope.clone(),
            chain: vec![],
            active_deltas: vec![],
            federation_groups: vec![group],
        },
        required_capability: req,
        time: prudent_core::clock::FixedClock::new(NOW_MS).decision(),
    });
    assert!(matches!(
        res,
        Err(VerifierError::FederationGroupSignature { .. })
    ));
}

// --- review follow-up: Delta cannot widen past Federation Group ceiling ---

/// **Critical-review regression test.** With the prior Step 8a/8b
/// ordering (Group intersect → Delta apply), a Delta from the
/// credential's issuer could re-add a scope a Federation Group had
/// restricted, smuggling capability past the group's ceiling. The
/// follow-up commit reorders: Delta applies FIRST against the chain-
/// /issuer-bounded set, THEN Group intersects as the final ceiling.
/// This test exercises the regression path the prior design admitted.
#[test]
fn federation_group_ceiling_overrides_delta_added_scope() {
    // World has the issuer trusted as a root.
    let admin = Party::new(0xCA, "fed-admin-ceiling.example");
    let mut w = World::happy();
    w.status.insert(
        group_status_url(&admin),
        make_bucket(&group_status_url(&admin), &admin, 128, &[]),
    );
    w.verifier = Verifier::new(
        vec![
            TrustedRoot {
                site: w.issuer.did.clone(),
                root_pubkeys: w.issuer.bytes.clone(),
            },
            TrustedRoot {
                site: admin.did.clone(),
                root_pubkeys: admin.bytes.clone(),
            },
        ],
        w.status.clone() as Arc<dyn prudent_admission::verifier::StatusBucketProvider>,
        w.sth_cache.clone() as Arc<dyn STHCache>,
        log_id(),
    );
    // Issuer's Delta adds `admin.site` — a scope outside the group
    // ceiling.
    let delta = build_capability_delta(
        [0xDC; 16],
        w.vc.vc_id,
        &w.issuer,
        ScopeSet::from_strings(["admin.site"]).unwrap(),
        ScopeSet::new(),
        VALID_FROM,
        VALID_UNTIL,
    );
    // Group from a trusted admin including the issuer, restricting
    // to `{mesh.peer}` — `admin.site` is NOT in the unified set.
    let group = build_federation_group(
        [0x90; 16],
        &admin,
        &[&w.issuer.did],
        ScopeSet::from_strings(["mesh.peer"]).unwrap(),
        VALID_FROM,
        VALID_UNTIL,
    );
    // Relying party demands `admin.site`. The Delta would re-add it
    // (its `added_capabilities` includes it), but the Group ceiling
    // intersects it back out. Result: CapabilityNotGranted.
    let req = Scope::admission("admin.site").unwrap();
    let res = w.verifier.verify({
        let mut input = VerifierInput {
            evidence: prudent_admission::verifier::MembershipEvidence {
                envelope: w.envelope.clone(),
                chain: vec![],
                active_deltas: vec![delta],
                federation_groups: vec![group],
            },
            required_capability: req,
            time: prudent_core::clock::FixedClock::new(NOW_MS).decision(),
        };
        content_log::refresh(&mut input, &w.sth_cache, NOW_MS / 1000);
        input
    });
    assert!(matches!(res, Err(VerifierError::CapabilityNotGranted(_))));
}

#[test]
fn rejects_too_many_presented_deltas() {
    // L7 cap: VerifierInput::active_deltas > MAX_PRESENTED_DELTAS
    // is rejected before any decode work.
    use prudent_admission::verifier::MAX_PRESENTED_DELTAS;
    let w = World::happy();
    let delta = build_capability_delta(
        [0xDD; 16],
        w.vc.vc_id,
        &w.issuer,
        ScopeSet::from_strings(["audit.read"]).unwrap(),
        ScopeSet::new(),
        VALID_FROM,
        VALID_UNTIL,
    );
    let many: Vec<LoggedEnvelope44> =
        std::iter::repeat_n(delta, MAX_PRESENTED_DELTAS + 1).collect();
    let req = Scope::admission("mesh.peer").unwrap();
    let res = w.verifier.verify(VerifierInput {
        evidence: prudent_admission::verifier::MembershipEvidence {
            envelope: w.envelope.clone(),
            chain: vec![],
            active_deltas: many,
            federation_groups: vec![],
        },
        required_capability: req,
        time: prudent_core::clock::FixedClock::new(NOW_MS).decision(),
    });
    assert!(matches!(
        res,
        Err(VerifierError::TooManyPresented {
            kind: "active_deltas",
            ..
        })
    ));
}

#[test]
fn rejects_too_many_presented_groups() {
    use prudent_admission::verifier::MAX_PRESENTED_GROUPS;
    let admin = Party::new(0xCB, "fed-admin-many.example");
    let mut w = World::happy();
    w.verifier = Verifier::new(
        vec![
            TrustedRoot {
                site: w.issuer.did.clone(),
                root_pubkeys: w.issuer.bytes.clone(),
            },
            TrustedRoot {
                site: admin.did.clone(),
                root_pubkeys: admin.bytes.clone(),
            },
        ],
        w.status.clone() as Arc<dyn prudent_admission::verifier::StatusBucketProvider>,
        w.sth_cache.clone() as Arc<dyn STHCache>,
        log_id(),
    );
    let group = build_federation_group(
        [0x91; 16],
        &admin,
        &[&w.issuer.did],
        ScopeSet::from_strings(["mesh.peer"]).unwrap(),
        VALID_FROM,
        VALID_UNTIL,
    );
    let many: Vec<LoggedEnvelope44> =
        std::iter::repeat_n(group, MAX_PRESENTED_GROUPS + 1).collect();
    let req = Scope::admission("mesh.peer").unwrap();
    let res = w.verifier.verify(VerifierInput {
        evidence: prudent_admission::verifier::MembershipEvidence {
            envelope: w.envelope.clone(),
            chain: vec![],
            active_deltas: vec![],
            federation_groups: many,
        },
        required_capability: req,
        time: prudent_core::clock::FixedClock::new(NOW_MS).decision(),
    });
    assert!(matches!(
        res,
        Err(VerifierError::TooManyPresented {
            kind: "federation_groups",
            ..
        })
    ));
}

/// #66: every replacement is signed by the actual trusted issuer. This checks
/// audit content binding, independently of outsider signature forgery defenses.
#[test]
fn rejects_freshly_signed_changed_claims_with_original_log_receipt() {
    for change in 0..6 {
        let mut w = World::happy();
        let required = Scope::admission("mesh.peer").expect("scope");
        w.verify(required.clone())
            .expect("original receipt must be valid");
        match change {
            0 => {
                let replacement = Party::new(0x33, "replacement.example");
                w.vc.subject_keys = replacement.bytes;
                w.vc.subject_pubkey_thumbprint = replacement.typed.thumbprint();
            }
            1 => w.vc.capabilities = ScopeSet::from_strings(["mesh.peer"]).expect("caps"),
            2 => w.vc.valid_until -= 1,
            3 => w.vc.status_list_ref.bucket_index += 1,
            4 => {
                w.issuer.did = DidUri::new("did:web:issuer-alias.example").expect("alias");
                w.vc.issuer = w.issuer.did.clone();
                w.status.insert(
                    w.bucket_url.clone(),
                    make_bucket(&w.bucket_url, &w.issuer, 128, &[]),
                );
            }
            5 => {
                let replacement = Party::new(0x34, "replacement-kem.example");
                w.issuer.bytes.x25519 = replacement.bytes.x25519;
                w.issuer.bytes.mlkem = replacement.bytes.mlkem;
            }
            _ => unreachable!(),
        }
        if change >= 4 {
            w.verifier = Verifier::new(
                vec![TrustedRoot {
                    site: w.issuer.did.clone(),
                    root_pubkeys: w.issuer.bytes.clone(),
                }],
                w.status.clone(),
                w.sth_cache.clone(),
                log_id(),
            );
        }
        w.envelope.envelope = HybridEnvelope44::sign(
            w.vc.encode_payload(),
            prudent_core::codec::CosePurpose::MemberVc,
            &w.issuer.secret.ed25519,
            &w.issuer.secret.mldsa,
        )
        .expect("replacement is legitimately issuer signed");
        w.envelope
            .envelope
            .verify_bytes(
                CosePurpose::MemberVc,
                &w.issuer.bytes.ed25519,
                &w.issuer.bytes.mldsa,
            )
            .expect("replacement has both valid issuer signatures");
        let error = w
            .verify(required)
            .expect_err("old receipt cannot bind changed claims/context");
        assert!(
            matches!(
                error,
                VerifierError::TransparencyBundle(
                    prudent_core::transparency::BundleError::Commitment(_)
                )
            ),
            "changed claims/context ({change}) must fail content binding: {error:?}"
        );
    }
}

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
use prudent_core::credentials::{DidUri, InclusionProof, MemberVC, StatusListRef, SthRef, XSiteTC};
use prudent_core::crypto::hybrid::{sign_hybrid_44, HybridSignature44, HybridVerifyError};
use prudent_core::identity::{
    derive_keyset_from_seed, KeySetBytes, KeySetTyped, PubkeyThumbprint, SecretKeyBundle,
};
use prudent_core::status_list::StatusListBucket;
use sha2::{Digest, Sha256};
use std::io::Write;

// --- fixtures -----------------------------------------------------------

const LOG_BYTE: u8 = 0xAB;
const NOW_MS: u64 = 1_700_500_000_000;
const VALID_FROM: u64 = 1_700_000_000_000;
const VALID_UNTIL: u64 = 1_800_000_000_000;

fn log_id() -> LogId {
    LogId([LOG_BYTE; 32])
}

fn rfc6962_leaf(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0u8]);
    h.update(data);
    let out = h.finalize();
    let mut a = [0u8; 32];
    a.copy_from_slice(&out);
    a
}

fn empty_path_root(leaf: [u8; 32]) -> [u8; 32] {
    // For a 1-leaf tree, the root equals the leaf hash directly.
    leaf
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

/// One-leaf tree: a fixed `vc_id` is the only entry; the leaf hash is
/// the SHA-256 of the `vc_id` with RFC 6962 prefix, and the root
/// equals the leaf. Matches the engine's leaf-hashing convention
/// (hash the credential's `vc_id`, not the envelope).
fn one_leaf_proof_for_vc_id(vc_id: &[u8; 16]) -> ([u8; 32], InclusionProof) {
    let leaf = rfc6962_leaf(vc_id);
    let root = empty_path_root(leaf);
    let proof = InclusionProof {
        log_id: [LOG_BYTE; 32],
        log_index: 0,
        merkle_path: vec![],
        sth_ref: SthRef {
            tree_size: 1,
            root_hash: root,
            timestamp: NOW_MS,
            sig: vec![],
        },
    };
    (root, proof)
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
) -> (MemberVC, HybridEnvelope44) {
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
) -> (MemberVC, HybridEnvelope44) {
    // The engine's leaf-hashing convention is over the VC's `vc_id`,
    // not the envelope bytes — see engine.rs Phase 1A note. So we
    // can stamp the credential's embedded `sth_ref.root_hash` =
    // leaf_hash(vc_id) directly, sign once, done. No fixed-point.
    let (_root, proof) = one_leaf_proof_for_vc_id(vc_id);
    let vc = MemberVC {
        vc_id: *vc_id,
        issuer: issuer.did.clone(),
        subject_pubkey_thumbprint: subject.thumbprint(),
        subject_keys: subject.bytes.clone(),
        capabilities,
        valid_from,
        valid_until,
        status_list_ref: StatusListRef::new(bucket_url.to_string(), bucket_index)
            .expect("URL within cap"),
        transparency_proof: proof,
    };
    let payload = vc.encode_payload();
    let sig = sign_hybrid_44(&issuer.secret.ed25519, &issuer.secret.mldsa, &payload);
    let envelope = HybridEnvelope44 {
        payload,
        signature: sig,
    };
    (vc, envelope)
}

/// Build an X-Site TC chain link signed by `issuer` recognising
/// `subject`'s keys for `caps`. Embeds a single-leaf transparency
/// proof, same fixed-point trick as `build_vc` for self-consistency
/// (though chain hops don't strictly need a valid Rekor proof at
/// the chain-walk layer — the chain walker doesn't verify
/// transparency proofs; the proof is preserved for credential-level
/// chain audit, Phase 1D).
fn build_chain_link(
    issuer: &Party,
    subject: &Party,
    caps: ScopeSet,
    valid_from: u64,
    valid_until: u64,
) -> ChainLink {
    let proof = InclusionProof {
        log_id: [LOG_BYTE; 32],
        log_index: 0,
        merkle_path: vec![],
        sth_ref: SthRef {
            tree_size: 1,
            root_hash: [0u8; 32],
            timestamp: NOW_MS,
            sig: vec![],
        },
    };
    let tc = XSiteTC {
        tc_id: [0xAA; 16],
        issuer: issuer.did.clone(),
        subject: subject.did.clone(),
        subject_root_pubkeys: subject.bytes.clone(),
        recognised_capabilities: caps,
        valid_from,
        valid_until,
        status_list_ref: StatusListRef::new("https://x.example/0.cbor", 0).unwrap(),
        transparency_proof: proof,
    };
    let payload = tc.encode_payload();
    let sig = sign_hybrid_44(&issuer.secret.ed25519, &issuer.secret.mldsa, &payload);
    let envelope = HybridEnvelope44 {
        payload,
        signature: sig,
    };
    ChainLink { tc, envelope }
}

/// One bucket at `url` whose bitstring marks each index in
/// `revoked_indices` as revoked.
fn make_bucket(issuer: &Party, size: u32, revoked_indices: &[u32]) -> StatusListBucket {
    StatusListBucket {
        bucket: 0,
        issuer_did: issuer.did.clone(),
        size,
        frozen: false,
        issued_at: VALID_FROM,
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
    envelope: HybridEnvelope44,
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
            vc.transparency_proof.sth_ref.root_hash,
            NOW_MS / 1000,
        );

        let status = Arc::new(InMemoryStatusProvider::new());
        // 128-bit bucket, nothing revoked.
        status.insert(bucket_url.clone(), make_bucket(&issuer, 128, &[]));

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
            envelope: self.envelope.clone(),
            chain: vec![],
            required_capability: required,
            now_ms: NOW_MS,
        })
    }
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
fn accepts_happy_path_two_hop_chain() {
    // Root A trusts B (chain hop 1); B issued the credential.
    let root = Party::new(0x30, "root.example");
    let chain_b = Party::new(0x40, "chain-b.example");
    let subject = Party::new(0x50, "subject2.example");
    let caps_ab = ScopeSet::from_strings(["mesh.peer", "audit.read", "service.host"]).unwrap();
    let caps_vc = ScopeSet::from_strings(["mesh.peer", "audit.read"]).unwrap();
    let bucket_url = "https://chain-b.example/status/0.cbor";

    let (vc, envelope) = build_vc(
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
        vc.transparency_proof.sth_ref.root_hash,
        NOW_MS / 1000,
    );
    let status = Arc::new(InMemoryStatusProvider::new());
    status.insert(bucket_url, make_bucket(&chain_b, 128, &[]));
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
    let _ = envelope.clone(); // exercised below
    let verified = verifier
        .verify(VerifierInput {
            envelope,
            chain,
            required_capability: req.clone(),
            now_ms: NOW_MS,
        })
        .expect("two-hop verify");
    assert_eq!(verified.issuer, chain_b.did);
    assert!(verified.effective_capabilities.contains(&req));
    // chain restricted to caps_vc ∩ caps_ab = caps_vc
    assert_eq!(verified.effective_capabilities, caps_vc);
    let _ = vc;
}

// --- attack scenarios (negative paths) ----------------------------------

#[test]
fn rejects_expired_credential() {
    let w = World::happy();
    let req = Scope::admission("mesh.peer").unwrap();
    let res = w.verifier.verify(VerifierInput {
        envelope: w.envelope.clone(),
        chain: vec![],
        required_capability: req,
        now_ms: VALID_UNTIL + 1,
    });
    assert!(matches!(res, Err(VerifierError::Expired { .. })));
}

#[test]
fn rejects_not_yet_valid_credential() {
    let w = World::happy();
    let req = Scope::admission("mesh.peer").unwrap();
    let res = w.verifier.verify(VerifierInput {
        envelope: w.envelope.clone(),
        chain: vec![],
        required_capability: req,
        now_ms: VALID_FROM - 1,
    });
    assert!(matches!(res, Err(VerifierError::NotYetValid { .. })));
}

#[test]
fn rejects_tampered_signature() {
    let mut w = World::happy();
    // Flip a byte of the ed25519 sig.
    let mut bad_ed = w.envelope.signature.ed25519;
    bad_ed[0] ^= 0xFF;
    let mldsa_clone = w.envelope.signature.mldsa.clone();
    w.envelope.signature = HybridSignature44::new(bad_ed, mldsa_clone).expect("ml-dsa len");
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
    let ed = w.envelope.signature.ed25519;
    let mut bad_mldsa = w.envelope.signature.mldsa.clone();
    bad_mldsa[0] ^= 0xFF;
    w.envelope.signature = HybridSignature44::new(ed, bad_mldsa).expect("ml-dsa len");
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
    w.status
        .insert(w.bucket_url.clone(), make_bucket(&w.issuer, 128, &[42]));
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
        w.vc.transparency_proof.sth_ref.root_hash,
        NOW_MS / 1000,
    );
    let verifier = Verifier::new(
        vec![TrustedRoot {
            site: w.issuer.did.clone(),
            root_pubkeys: w.issuer.bytes.clone(),
        }],
        status as Arc<dyn prudent_admission::verifier::StatusBucketProvider>,
        sth_cache as Arc<dyn STHCache>,
        other_log,
    );
    let req = Scope::admission("mesh.peer").unwrap();
    let res = verifier.verify(VerifierInput {
        envelope: w.envelope.clone(),
        chain: vec![],
        required_capability: req,
        now_ms: NOW_MS,
    });
    assert!(matches!(
        res,
        Err(VerifierError::Rekor(
            prudent_admission::transparency::RekorError::LogIdMismatch { .. }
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
        envelope: w.envelope.clone(),
        chain: vec![],
        required_capability: req,
        now_ms: NOW_MS,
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
        w.vc.transparency_proof.sth_ref.root_hash,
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
        envelope: w.envelope.clone(),
        chain: vec![],
        required_capability: req,
        now_ms: NOW_MS,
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
        envelope: w.envelope.clone(),
        chain: vec![],
        required_capability: req,
        now_ms: NOW_MS,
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
    let (vc, envelope) = build_vc(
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
        vc.transparency_proof.sth_ref.root_hash,
        NOW_MS / 1000,
    );
    let status = Arc::new(InMemoryStatusProvider::new());
    status.insert(bucket_url, make_bucket(&chain_b, 128, &[]));
    let verifier = Verifier::new(
        vec![TrustedRoot {
            site: chain_a.did.clone(),
            root_pubkeys: chain_a.bytes.clone(),
        }],
        status as Arc<dyn prudent_admission::verifier::StatusBucketProvider>,
        sth_cache as Arc<dyn STHCache>,
        log_id(),
    );
    let req = Scope::admission("admin.site").unwrap();
    let res = verifier.verify(VerifierInput {
        envelope,
        chain: vec![l1, l2],
        required_capability: req,
        now_ms: NOW_MS,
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
    let (vc, envelope) = build_vc(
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
        vc.transparency_proof.sth_ref.root_hash,
        NOW_MS / 1000,
    );
    let status = Arc::new(InMemoryStatusProvider::new());
    status.insert(bucket_url, make_bucket(&real_issuer, 128, &[]));
    let verifier = Verifier::new(
        vec![TrustedRoot {
            site: root.did.clone(),
            root_pubkeys: root.bytes.clone(),
        }],
        status as Arc<dyn prudent_admission::verifier::StatusBucketProvider>,
        sth_cache as Arc<dyn STHCache>,
        log_id(),
    );
    let req = Scope::admission("mesh.peer").unwrap();
    let res = verifier.verify(VerifierInput {
        envelope,
        chain: vec![l1],
        required_capability: req,
        now_ms: NOW_MS,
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
    bad.payload.push(0xFF);
    let req = Scope::admission("mesh.peer").unwrap();
    let res = w.verifier.verify(VerifierInput {
        envelope: bad,
        chain: vec![],
        required_capability: req,
        now_ms: NOW_MS,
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

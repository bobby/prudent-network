//! Shared synthetic admission fixtures. Production COSE/content-log APIs are
//! used; memory status and checkpoint anchors are explicit test injection points.
#![allow(dead_code)]
use super::content_log;
use flate2::{write::GzEncoder, Compression};
use prudent_admission::{
    transparency::{LogId, MemorySTHCache, STHCache, SignedCheckpoint},
    verifier::{InMemoryStatusProvider, TrustedRoot, Verifier},
};
use prudent_core::{
    capability::ScopeSet,
    codec::cose::HybridEnvelope44,
    credentials::{DidUri, MemberVC, StatusListRef},
    identity::{derive_keyset_from_seed, KeySetBytes, KeySetTyped, SecretKeyBundle},
    status_list::StatusListBucket,
    transparency::{CheckpointRef, LoggedEnvelope44},
};
use std::{io::Write as _, sync::Arc};
pub(crate) const NOW_MS: u64 = 1_750_000_000_000;
pub(crate) const VALID_FROM: u64 = 1_700_000_000_000;
pub(crate) const VALID_UNTIL: u64 = 1_900_000_000_000;
pub(crate) const LOG_BYTE: u8 = 0xCC;
pub(crate) const BUCKET_URL: &str = "https://issuer.example/status/0.cbor";
pub(crate) fn log_id() -> LogId {
    LogId([LOG_BYTE; 32])
}

pub(crate) struct Party {
    pub(crate) did: DidUri,
    pub(crate) typed: KeySetTyped,
    pub(crate) secret: SecretKeyBundle,
    pub(crate) bytes: KeySetBytes,
}

impl Party {
    pub(crate) fn from_seed(seed: u8, host: &str) -> Self {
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

pub(crate) fn gzip_bitstring(size: u32, revoked: &[u32]) -> Vec<u8> {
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

pub(crate) fn make_bucket(issuer: &Party, revoked: &[u32]) -> StatusListBucket {
    StatusListBucket {
        bucket: 0,
        bucket_url: BUCKET_URL.to_string(),
        issuer_did: issuer.did.clone(),
        size: 1024,
        frozen: false,
        issued_at: NOW_MS,
        valid_until: NOW_MS + prudent_core::status_list::MAX_BUCKET_VALIDITY_MS,
        generation: u64::from(!revoked.is_empty()),
        bitstring: gzip_bitstring(1024, revoked),
    }
}

pub(crate) fn build_vc(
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

    let sig = prudent_core::codec::cose::HybridEnvelope44::sign(
        payload.to_vec(),
        prudent_core::codec::CosePurpose::MemberVc,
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
        prudent_core::codec::CosePurpose::MemberVc,
        &issuer.bytes,
        log_id(),
    )
}

pub(crate) fn checkpoint_cache(checkpoint: &CheckpointRef) -> Arc<MemorySTHCache> {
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
    sth_cache
}

pub(crate) fn build_verifier(
    issuer: &Party,
    checkpoint: &CheckpointRef,
    revoked_indices: &[u32],
) -> Arc<Verifier> {
    let sth_cache = checkpoint_cache(checkpoint);
    let status = Arc::new(InMemoryStatusProvider::new());
    status.insert(BUCKET_URL.to_string(), make_bucket(issuer, revoked_indices));

    Arc::new(Verifier::new(
        vec![TrustedRoot {
            site: issuer.did.clone(),
            root_pubkeys: issuer.bytes.clone(),
        }],
        status as Arc<dyn prudent_admission::verifier::StatusBucketProvider>,
        sth_cache as Arc<dyn STHCache>,
        log_id(),
    ))
}

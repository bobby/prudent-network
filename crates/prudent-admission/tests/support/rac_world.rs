#![allow(dead_code)]
//! Synthetic full-membership RAC fixture. Production signatures, status
//! provider, content submitter and inclusion proofs; the model checkpoint
//! is an explicit test trust anchor, not a production log authentication claim.
use flate2::{write::GzEncoder, Compression};
use futures_util::FutureExt;
use prudent_admission::{
    issuer::rac::{ChallengeStore, NonceMaterial, RacServer},
    transparency::{
        ContentLogSubmitter, LogId, MemoryContentLog, MemorySTHCache, STHCache, SignedCheckpoint,
    },
    verifier::{
        InMemoryRawStatusProvider, MembershipEvidence, RawStatusBucketProvider,
        SignedStatusProvider, StatusBucketProvider, StatusError, TrustedRoot, Verifier,
    },
};
use prudent_core::{
    capability::ScopeSet,
    codec::{cose::HybridEnvelope44, cose_sign1::Ed25519Envelope, CoseContext, CosePurpose},
    credentials::{
        AdmissionAudience, CapabilityDelta, DidUri, FederationGroup, MemberCredentialDigest,
        MemberVC, StatusListRef, XSiteTC,
    },
    identity::{derive_keyset_from_seed, KeySetBytes, SecretKeyBundle},
    reaffirmation::{ReAffirmChallenge, ReAffirmProof, ReAffirmRequest},
    status_list::StatusListBucket,
    transparency::{AnchorEntropy, AnchorRequest, CommitmentOpening, LogBinding, LoggedEnvelope44},
};
use std::{
    collections::HashMap,
    io::Write,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};
pub const NOW: u64 = 1_700_500_000_000;
pub const ID: [u8; 16] = [0x22; 16];
pub const NONCE: [u8; 16] = [0x33; 16];
pub const LOG: LogId = LogId([0xA9; 32]);

pub struct Party {
    pub did: DidUri,
    pub keys: KeySetBytes,
    pub secret: SecretKeyBundle,
}
impl Party {
    pub fn new(seed: u8, name: &str) -> Self {
        let (keys, secret) = derive_keyset_from_seed([seed; 32]);
        Self {
            did: DidUri::new(format!("did:web:{name}.example")).unwrap(),
            keys: KeySetBytes::from(&keys),
            secret,
        }
    }
    pub fn root(&self) -> TrustedRoot {
        TrustedRoot {
            site: self.did.clone(),
            root_pubkeys: self.keys.clone(),
        }
    }
}
pub struct Source {
    pub signed: SignedStatusProvider<InMemoryRawStatusProvider>,
    pub fail: AtomicBool,
}
impl StatusBucketProvider for Source {
    fn check_known(
        &self,
        references: &prudent_admission::verifier::KnownStatusReferences,
        now: u64,
    ) -> Result<prudent_admission::verifier::KnownStatusCeiling, StatusError> {
        self.signed.check_known(references, now)
    }

    fn fetch(
        &self,
        issuer: &DidUri,
        reference: &StatusListRef,
        now_ms: u64,
    ) -> Result<StatusListBucket, StatusError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(StatusError::Transport("injected source failure".into()));
        }
        self.signed.fetch(issuer, reference, now_ms)
    }
}
pub struct World {
    audience: Option<AdmissionAudience>,
    pub sites: Vec<Party>,
    pub member: Party,
    pub vc: MemberVC,
    pub tcs: Vec<XSiteTC>,
    pub groups: Vec<FederationGroup>,
    pub deltas: Vec<CapabilityDelta>,
    pub evidence: MembershipEvidence,
    pub raw: InMemoryRawStatusProvider,
    pub source: Arc<Source>,
    pub cache: Arc<MemorySTHCache>,
    pub verifier: Verifier,
    pub log: MemoryContentLog,
}
impl World {
    pub fn new(hops: usize) -> Self {
        Self::at(hops, NOW)
    }
    pub fn scoped(hops: usize) -> Self {
        Self::scoped_at(hops, NOW)
    }

    pub fn scoped_at(hops: usize, now: u64) -> Self {
        Self::with_scoped_root(hops, now, 0x11)
    }

    pub fn with_scoped_root(hops: usize, now: u64, root_seed: u8) -> Self {
        Self::with_root_policy(hops, now, root_seed, Some(rac_audience()))
    }

    pub fn at(hops: usize, now: u64) -> Self {
        Self::with_root_seed(hops, now, 0x11)
    }
    pub fn with_root_seed(hops: usize, now: u64, root_seed: u8) -> Self {
        Self::with_root_policy(hops, now, root_seed, None)
    }

    fn with_root_policy(
        hops: usize,
        now: u64,
        root_seed: u8,
        audience: Option<AdmissionAudience>,
    ) -> Self {
        assert!(hops <= 2);
        let sites: Vec<_> = (0..=hops)
            .map(|i| {
                Party::new(
                    if i == 0 { root_seed } else { 0x11 + i as u8 },
                    &format!("site{i}"),
                )
            })
            .collect();
        let member = Party::new(0x44, "member");
        let caps = ScopeSet::from_strings(["mesh.peer", "audit.read"]).unwrap();
        let deadline = now.saturating_add(86_400_000);
        let start = now.saturating_sub(1000);
        let vc = MemberVC {
            vc_id: [0x11; 16],
            issuer: sites[hops].did.clone(),
            subject_pubkey_thumbprint: member.keys.thumbprint().unwrap(),
            subject_keys: member.keys.clone(),
            capabilities: caps.clone(),
            valid_from: start,
            valid_until: deadline,
            status_list_ref: StatusListRef::new(
                format!("https://site{hops}.example/member-status"),
                0,
                9,
            )
            .unwrap(),
        };
        let tcs = (0..hops)
            .map(|i| XSiteTC {
                tc_id: [i as u8 + 1; 16],
                issuer: sites[i].did.clone(),
                subject: sites[i + 1].did.clone(),
                subject_root_pubkeys: sites[i + 1].keys.clone(),
                recognised_capabilities: caps.clone(),
                valid_from: start,
                valid_until: deadline,
                status_list_ref: StatusListRef::new(
                    format!("https://site{i}.example/tc-status"),
                    0,
                    5,
                )
                .unwrap(),
            })
            .collect();
        let groups = if hops > 1 {
            vec![FederationGroup {
                group_id: [0x55; 16],
                issuer: sites[0].did.clone(),
                member_sites: sites.iter().map(|s| s.did.clone()).collect(),
                unified_capabilities: caps,
                valid_from: start,
                valid_until: deadline,
                status_list_ref: StatusListRef::new("https://site0.example/group-status", 0, 7)
                    .unwrap(),
            }]
        } else {
            vec![]
        };
        let raw = InMemoryRawStatusProvider::new();
        let keys: HashMap<_, _> = sites
            .iter()
            .map(|s| (s.did.clone(), s.secret.ed25519.verifying_key()))
            .collect();
        let source = Arc::new(Source {
            signed: SignedStatusProvider::new(
                raw.clone(),
                prudent_admission::verifier::StatusHistory::in_memory(keys),
            ),
            fail: AtomicBool::new(false),
        });
        let cache = Arc::new(MemorySTHCache::new());
        let verifier = Verifier::new(vec![sites[0].root()], source.clone(), cache.clone(), LOG);
        let verifier = match audience {
            Some(audience) => verifier.with_admission_audience(audience),
            None => verifier,
        };
        let log = MemoryContentLog::new(LOG);
        let envelope = Self::anchor(
            &log,
            &sites[hops],
            vc.encode_payload(),
            audience
                .as_ref()
                .map_or(CoseContext::new(CosePurpose::MemberVc), |value| {
                    value.context(CosePurpose::MemberVc)
                }),
        );
        let mut world = Self {
            audience,
            sites,
            member,
            vc,
            tcs,
            groups,
            deltas: vec![],
            evidence: MembershipEvidence::new(envelope),
            raw,
            source,
            cache,
            verifier,
            log,
        };
        world.publish_status(&world.vc.status_list_ref.clone(), hops, None, now);
        for i in 0..world.tcs.len() {
            world.publish_status(&world.tcs[i].status_list_ref.clone(), i, None, now);
        }
        if !world.groups.is_empty() {
            world.publish_status(&world.groups[0].status_list_ref.clone(), 0, None, now);
        }
        world.publish(now);
        world
    }
    fn anchor<'a>(
        log: &MemoryContentLog,
        site: &Party,
        payload: Vec<u8>,
        context: impl Into<CoseContext<'a>>,
    ) -> LoggedEnvelope44 {
        let context = context.into();
        let envelope =
            HybridEnvelope44::sign(payload, context, &site.secret.ed25519, &site.secret.mldsa)
                .unwrap();
        let opening = CommitmentOpening::new([0x71; 32]);
        let encoded = envelope.encode().unwrap();
        let binding = LogBinding::new(&encoded, context, &site.keys, &LOG.0, &opening).unwrap();
        let req = AnchorRequest::prepare(&binding, AnchorEntropy::new([0x72; 32])).unwrap();
        let receipt = log.submit(&req, 0).now_or_never().unwrap().unwrap();
        LoggedEnvelope44 {
            envelope,
            opening,
            receipt,
        }
    }
    pub fn publish(&mut self, now: u64) {
        let audience = self.audience;
        self.publish_for_audience(now, audience.as_ref());
    }

    pub fn publish_for_audience(&mut self, now: u64, audience: Option<&AdmissionAudience>) {
        self.audience = audience.copied();
        let context =
            |purpose| audience.map_or(CoseContext::new(purpose), |value| value.context(purpose));
        let home = self.sites.len() - 1;
        self.evidence = MembershipEvidence::new(Self::anchor(
            &self.log,
            &self.sites[home],
            self.vc.encode_payload(),
            context(CosePurpose::MemberVc),
        ));
        self.evidence.chain = self
            .tcs
            .iter()
            .enumerate()
            .map(|(i, tc)| {
                prudent_admission::verifier::ChainLink::new(Self::anchor(
                    &self.log,
                    &self.sites[i],
                    tc.encode_payload(),
                    context(CosePurpose::XSiteTrust),
                ))
            })
            .collect();
        self.evidence.federation_groups = self
            .groups
            .iter()
            .map(|g| {
                Self::anchor(
                    &self.log,
                    &self.sites[0],
                    g.encode_payload(),
                    context(CosePurpose::FederationGroup),
                )
            })
            .collect();
        self.evidence.active_deltas = self
            .deltas
            .iter()
            .map(|d| {
                Self::anchor(
                    &self.log,
                    &self.sites[home],
                    d.encode_payload(),
                    context(CosePurpose::CapabilityDelta),
                )
            })
            .collect();
        self.refresh_receipts(now);
    }
    /// Seed a separate verifier/cache with a fixture observation time.
    pub fn seed_checkpoint_observation(&mut self, observed_at: u64) {
        let cp = &self.evidence.envelope.receipt.inclusion.checkpoint;
        let cache = Arc::new(MemorySTHCache::new());
        cache
            .advance(
                &LOG,
                SignedCheckpoint {
                    origin: "test-model".into(),
                    tree_size: cp.tree_size,
                    root_hash: cp.root_hash,
                    note_bytes: vec![],
                    observed_at,
                },
            )
            .unwrap();
        self.verifier = Verifier::new(
            vec![self.sites[0].root()],
            self.source.clone(),
            cache.clone(),
            LOG,
        );
        if let Some(audience) = self.audience {
            self.verifier = self.verifier.with_admission_audience(audience);
        }
        self.cache = cache;
    }

    pub fn grow_log_and_refresh_receipts(&mut self, now: u64) {
        let mut unrelated = self.vc.clone();
        unrelated.vc_id[0] ^= 1;
        Self::anchor(
            &self.log,
            &self.sites[self.sites.len() - 1],
            unrelated.encode_payload(),
            CosePurpose::MemberVc,
        );
        self.refresh_receipts(now);
    }

    pub fn refresh_receipts(&mut self, now: u64) {
        for e in core::iter::once(&mut self.evidence.envelope)
            .chain(self.evidence.chain.iter_mut().map(|l| &mut l.envelope))
            .chain(self.evidence.federation_groups.iter_mut())
            .chain(self.evidence.active_deltas.iter_mut())
        {
            e.receipt = self
                .log
                .proof_at_latest(e.receipt.inclusion.log_index)
                .unwrap();
        }
        let cp = &self.evidence.envelope.receipt.inclusion.checkpoint;
        self.cache
            .advance(
                &LOG,
                SignedCheckpoint {
                    origin: "test-model".into(),
                    tree_size: cp.tree_size,
                    root_hash: cp.root_hash,
                    note_bytes: vec![],
                    observed_at: now / 1000,
                },
            )
            .unwrap();
    }
    pub fn publish_status(
        &self,
        reference: &StatusListRef,
        issuer: usize,
        revoked: Option<u32>,
        now: u64,
    ) {
        let mut bits = vec![0; 4];
        if let Some(i) = revoked {
            bits[i as usize / 8] |= 1 << (7 - i % 8);
        }
        let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
        gzip.write_all(&bits).unwrap();
        let bucket = StatusListBucket {
            issuer_did: self.sites[issuer].did.clone(),
            bucket: reference.bucket,
            bucket_url: reference.bucket_url.clone(),
            size: 32,
            frozen: false,
            issued_at: now,
            valid_until: now.saturating_add(prudent_core::status_list::MAX_BUCKET_VALIDITY_MS),
            generation: self
                .raw
                .fetch_envelope(&reference.bucket_url)
                .ok()
                .and_then(|env| StatusListBucket::decode_payload(&env.payload).ok())
                .map_or(0, |previous| previous.generation + 1),
            bitstring: gzip.finish().unwrap(),
        };
        let envelope = Ed25519Envelope::sign(
            bucket.encode_payload(),
            CosePurpose::StatusBucket,
            &self.sites[issuer].secret.ed25519,
        )
        .unwrap();
        self.raw.insert(&reference.bucket_url, envelope);
    }
    pub fn request(&self, now: u64) -> ReAffirmRequest {
        ReAffirmRequest {
            vc_id: self.vc.vc_id,
            credential_digest: MemberCredentialDigest::from_envelope(
                &self.evidence.envelope.envelope,
            )
            .unwrap(),
            subject_pubkey_thumbprint: self.vc.subject_pubkey_thumbprint,
            member_timestamp: now,
            target_site_did: self.sites[0].did.clone(),
        }
    }
    pub fn server(&self, store: Arc<dyn ChallengeStore>) -> RacServer {
        RacServer::new(
            self.verifier.clone(),
            self.sites[0].secret.ed25519.clone(),
            store,
        )
        .unwrap()
    }
    pub fn challenge(&self, server: &RacServer, now: u64) -> Ed25519Envelope {
        server
            .handle_request(
                &self.request(now).encode(),
                &self.evidence,
                NonceMaterial {
                    nonce: NONCE,
                    challenge_id: ID,
                },
                prudent_core::clock::FixedClock::new(now).decision(),
            )
            .unwrap()
    }
    pub fn proof(&self, envelope: &Ed25519Envelope, now: u64) -> ReAffirmProof {
        ReAffirmProof::from_challenge_for_audience(
            envelope,
            &self.sites[0].did,
            &self.sites[0].secret.ed25519.verifying_key(),
            &self.evidence.envelope.envelope,
            &self.member.secret.ed25519,
            now,
            self.audience.as_ref().unwrap(),
        )
        .unwrap()
    }
    pub fn decode_challenge(envelope: &Ed25519Envelope) -> ReAffirmChallenge {
        ReAffirmChallenge::decode_from_envelope(envelope).unwrap()
    }
}

pub fn rac_audience() -> AdmissionAudience {
    AdmissionAudience::new([0x31; 32]).unwrap()
}

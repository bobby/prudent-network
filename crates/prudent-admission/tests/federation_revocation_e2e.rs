//! Per-link revocation through the production verifier and signed provider.
//! Transitivity authorization and existing-session withdrawal remain #67 gates.

#[path = "support/content.rs"]
mod content_log;
#[cfg(all(feature = "enrollment-service", not(madsim)))]
#[path = "support/local_tls.rs"]
mod local_tls;

use std::{collections::HashMap, io::Write, sync::Arc};

use flate2::{write::GzEncoder, Compression};
use prudent_admission::{
    discovery::InMemoryBundleFetcher,
    issuer::{
        capability_delta::prepare_capability_delta,
        federation_group::{
            build_federation_group, prepare_federation_group, FederationGroupIssuanceInput,
        },
        x_site_tc::{
            encode_x_site_publication, prepare_x_site_tc, XSitePublicationError,
            XSiteTCIssuanceInput,
        },
    },
    transparency::{LogId, MemorySTHCache, STHCache},
    verifier::{
        walk_chain, ChainLink, InMemoryRawStatusProvider, RawStatusBucketProvider,
        SignedStatusProvider, StatusBucketProvider, StatusError, TrustedRoot, Verifier,
        VerifierError, VerifierInput,
    },
};
use prudent_core::{
    capability::{Scope, ScopeSet},
    codec::{cose::HybridEnvelope44, cose_sign1::Ed25519Envelope, CoseContext, CosePurpose},
    credentials::{
        AdmissionAudience, CapabilityDelta, DidUri, MemberVC, StatusListRef, XSiteTC,
        XSiteTrustBundle,
    },
    identity::{derive_keyset_from_seed, KeySetBytes, SecretKeyBundle},
    status_list::{StatusListBucket, StatusListBucketError},
    transparency::{AnchorEntropy, CommitmentOpening, LoggedEnvelope44},
};

const NOW: u64 = 1_700_500_000_000;
const LOG: LogId = LogId([0xA7; 32]);
const LINK_URLS: [&str; 3] = [
    "https://a.example/tc-status/0.cbor",
    "https://b.example/tc-status/0.cbor",
    "https://c.example/tc-status/0.cbor",
];
const MEMBER_URL: &str = "https://d.example/member-status/0.cbor";
const GROUP_URL: &str = "https://a.example/group-status/0.cbor";
const LINK_BITS: [u32; 3] = [9, 17, 25];

struct Party {
    did: DidUri,
    keys: KeySetBytes,
    secret: SecretKeyBundle,
}

impl Party {
    fn new(seed: u8, name: &str) -> Self {
        let (keys, secret) = derive_keyset_from_seed([seed; 32]);
        Self {
            did: DidUri::new(format!("did:web:{name}.example")).unwrap(),
            keys: KeySetBytes::from(&keys),
            secret,
        }
    }

    fn logged(&self, payload: Vec<u8>, purpose: CosePurpose) -> LoggedEnvelope44 {
        self.logged_to(payload, purpose, LOG)
    }

    fn logged_to<'a>(
        &self,
        payload: Vec<u8>,
        context: impl Into<CoseContext<'a>>,
        log: LogId,
    ) -> LoggedEnvelope44 {
        let context = context.into();
        let envelope =
            HybridEnvelope44::sign(payload, context, &self.secret.ed25519, &self.secret.mldsa)
                .unwrap();
        content_log::logged(envelope, context, &self.keys, log)
    }
}

fn bucket(issuer: &Party, size: u32, revoked: Option<u32>) -> StatusListBucket {
    let mut bits = vec![0u8; (size as usize).div_ceil(8)];
    if let Some(index) = revoked {
        bits[index as usize / 8] |= 1 << (7 - index % 8);
    }
    let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
    gzip.write_all(&bits).unwrap();
    StatusListBucket {
        bucket: 0,
        bucket_url: "https://fixture.invalid/unpublished".to_string(),
        issuer_did: issuer.did.clone(),
        size,
        frozen: false,
        issued_at: NOW,
        valid_until: (NOW) + prudent_core::status_list::MAX_BUCKET_VALIDITY_MS,
        generation: 0,
        bitstring: gzip.finish().unwrap(),
    }
}

struct World {
    log: LogId,
    sites: [Party; 4],
    raw: InMemoryRawStatusProvider,
    provider: Arc<SignedStatusProvider<InMemoryRawStatusProvider>>,
    verifier: Verifier,
    cache: Arc<MemorySTHCache>,
    member: LoggedEnvelope44,
    chain: Vec<ChainLink>,
    groups: Vec<LoggedEnvelope44>,
}

impl World {
    fn new() -> Self {
        Self::with_link_urls(LINK_URLS)
    }

    fn with_link_urls(link_urls: [&str; 3]) -> Self {
        Self::with_log(link_urls, LOG)
    }

    fn with_log(link_urls: [&str; 3], log: LogId) -> Self {
        let sites = [
            Party::new(0x31, "a"),
            Party::new(0x32, "b"),
            Party::new(0x33, "c"),
            Party::new(0x34, "d"),
        ];
        let member = Party::new(0x35, "member");
        let caps = ScopeSet::from_strings(["mesh.peer"]).unwrap();
        let vc = MemberVC {
            vc_id: [0x11; 16],
            issuer: sites[3].did.clone(),
            subject_pubkey_thumbprint: member.keys.thumbprint().unwrap(),
            subject_keys: member.keys,
            capabilities: caps.clone(),
            valid_from: NOW - 1_000,
            valid_until: NOW + 86_400_000,
            status_list_ref: StatusListRef::new(MEMBER_URL, 0, 5).unwrap(),
        };
        let member = sites[3].logged_to(vc.encode_payload(), CosePurpose::MemberVc, log);
        let chain = (0..3)
            .map(|hop| {
                let tc = XSiteTC {
                    tc_id: [hop as u8 + 1; 16],
                    issuer: sites[hop].did.clone(),
                    subject: sites[hop + 1].did.clone(),
                    subject_root_pubkeys: sites[hop + 1].keys.clone(),
                    recognised_capabilities: caps.clone(),
                    valid_from: NOW - 1_000,
                    valid_until: NOW + 86_400_000,
                    status_list_ref: StatusListRef::new(link_urls[hop], 0, LINK_BITS[hop]).unwrap(),
                };
                ChainLink::new(sites[hop].logged_to(
                    tc.encode_payload(),
                    CosePurpose::XSiteTrust,
                    log,
                ))
            })
            .collect();
        let raw = InMemoryRawStatusProvider::new();
        let keys: HashMap<_, _> = sites
            .iter()
            .map(|site| (site.did.clone(), site.secret.ed25519.verifying_key()))
            .collect();
        let provider = Arc::new(SignedStatusProvider::new(
            raw.clone(),
            prudent_admission::verifier::StatusHistory::in_memory(keys),
        ));
        let cache = Arc::new(MemorySTHCache::new());
        let verifier = Verifier::new(
            vec![TrustedRoot {
                site: sites[0].did.clone(),
                root_pubkeys: sites[0].keys.clone(),
            }],
            provider.clone(),
            cache.clone(),
            log,
        );
        let mut world = Self {
            log,
            sites,
            raw,
            provider,
            verifier,
            cache,
            member,
            chain,
            groups: Vec::new(),
        };
        for (hop, url) in LINK_URLS.iter().enumerate() {
            world.replace_bucket(url, bucket(&world.sites[hop], 32, None), hop);
        }
        world.replace_bucket(MEMBER_URL, bucket(&world.sites[3], 32, None), 3);
        world.replace_bucket(GROUP_URL, bucket(&world.sites[0], 32, None), 0);
        let group = world.log_group(world.group_input(0x45, &[0, 1, 2, 3]));
        world.groups.push(group);
        world
    }

    fn group_input(&self, id: u8, members: &[usize]) -> FederationGroupIssuanceInput {
        FederationGroupIssuanceInput {
            group_id: [id; 16],
            admin_did: self.sites[0].did.clone(),
            member_sites: members.iter().map(|i| self.sites[*i].did.clone()).collect(),
            unified_capabilities: ScopeSet::from_strings(["mesh.peer"]).unwrap(),
            valid_from: NOW - 1_000,
            valid_until: NOW + 86_400_000,
            status_list_ref: StatusListRef::new(GROUP_URL, 0, 7).unwrap(),
        }
    }

    fn log_group(&self, input: FederationGroupIssuanceInput) -> LoggedEnvelope44 {
        let draft = build_federation_group(input, &self.sites[0].secret).unwrap();
        content_log::logged(
            draft.envelope,
            CosePurpose::FederationGroup,
            &self.sites[0].keys,
            self.log,
        )
    }

    fn replace_bucket(&self, url: &str, bucket: StatusListBucket, signer: usize) {
        self.replace_bucket_as(url, url, bucket, signer);
    }

    fn replace_bucket_as(
        &self,
        url: &str,
        canonical_url: &str,
        mut bucket: StatusListBucket,
        signer: usize,
    ) {
        // This fixture publisher chooses the canonical resource before signing;
        // transport/provider code never rewrites authenticated metadata.
        bucket.bucket_url = canonical_url.to_string();
        bucket.generation = self
            .raw
            .fetch_envelope(url)
            .ok()
            .and_then(|env| StatusListBucket::decode_payload(&env.payload).ok())
            .map_or(0, |previous| previous.generation + 1);
        let env = Ed25519Envelope::sign(
            bucket.encode_payload(),
            CosePurpose::StatusBucket,
            &self.sites[signer].secret.ed25519,
        )
        .unwrap();
        self.raw.insert(url, env);
    }

    fn input(&self) -> VerifierInput {
        let mut input = VerifierInput::new(
            self.member.clone(),
            Scope::admission("mesh.peer").unwrap(),
            prudent_core::clock::FixedClock::new(NOW).decision(),
        );
        input.evidence.chain = self.chain.clone();
        input.evidence.federation_groups = self.groups.clone();
        content_log::refresh(&mut input, &self.cache, NOW / 1_000);
        input
    }

    fn assert_accepted(&self) {
        let accepted = self.verifier.verify(self.input()).unwrap();
        assert_eq!(accepted.claim.issuer, self.sites[3].did);
        assert!(accepted.claim.valid_until > NOW);
    }

    fn verifier_with_roots(&self, roots: &[usize]) -> Verifier {
        Verifier::new(
            roots
                .iter()
                .map(|i| TrustedRoot {
                    site: self.sites[*i].did.clone(),
                    root_pubkeys: self.sites[*i].keys.clone(),
                })
                .collect(),
            self.provider.clone(),
            self.cache.clone(),
            self.log,
        )
    }
}

#[tokio::test]
async fn shared_issuer_keys_do_not_allow_admission_authority_to_cross_audiences() {
    let world = World::new();
    let a = AdmissionAudience::new([0x31; 32]).unwrap();
    let mut other = [0x31; 32];
    other[31] ^= 1;
    let b = AdmissionAudience::new(other).unwrap();
    assert!(AdmissionAudience::new([0; 32]).is_err());

    let check = |mut input: VerifierInput, audience| {
        let cache = Arc::new(MemorySTHCache::new());
        content_log::refresh(&mut input, &cache, NOW / 1_000);
        Verifier::new(
            world.verifier.trusted_roots().to_vec(),
            world.provider.clone(),
            cache,
            world.log,
        )
        .with_admission_audience(audience)
        .verify(input)
    };
    let bind = |wire: &LoggedEnvelope44, purpose, signer: usize, audience: &AdmissionAudience| {
        world.sites[signer].logged_to(
            wire.envelope.payload.clone(),
            audience.context(purpose),
            world.log,
        )
    };

    let unscoped = world.input();
    assert!(matches!(
        check(unscoped.clone(), a),
        Err(VerifierError::ChainSignature { hop: 0 })
    ));
    let mut scoped = unscoped.clone();
    scoped.evidence.envelope = bind(&world.member, CosePurpose::MemberVc, 3, &a);
    for (hop, link) in scoped.evidence.chain.iter_mut().enumerate() {
        let claim = XSiteTC::decode_from_envelope(&link.envelope.envelope).unwrap();
        let pending = prepare_x_site_tc(
            XSiteTCIssuanceInput {
                tc_id: claim.tc_id,
                issuer_did: claim.issuer,
                subject_did: claim.subject,
                subject_root_pubkeys: claim.subject_root_pubkeys,
                issuer_parent_caps: claim.recognised_capabilities.clone(),
                recognised_capabilities: claim.recognised_capabilities,
                valid_from: claim.valid_from,
                valid_until: claim.valid_until,
                status_list_ref: claim.status_list_ref,
            },
            &world.sites[hop].secret,
            &a,
            world.log,
            CommitmentOpening::new([0x73; 32]),
            AnchorEntropy::new([0x74; 32]),
        )
        .unwrap();
        *link = ChainLink::new(content_log::submit_prepared(pending, world.log));
    }
    let group = prepare_federation_group(
        world.group_input(0x45, &[0, 1, 2, 3]),
        &world.sites[0].secret,
        &a,
        world.log,
        CommitmentOpening::new([0x75; 32]),
        AnchorEntropy::new([0x76; 32]),
    )
    .unwrap();
    scoped.evidence.federation_groups[0] = content_log::submit_prepared(group, world.log);
    let claim = MemberVC::decode_from_envelope(&world.member.envelope).unwrap();
    let delta = CapabilityDelta {
        delta_id: [0x17; 16],
        vc_id_ref: claim.vc_id,
        issuer: claim.issuer,
        added_capabilities: ScopeSet::from_strings(["mesh.peer"]).unwrap(),
        removed_capabilities: ScopeSet::from_strings(["audit.read"]).unwrap(),
        valid_from: NOW - 1_000,
        valid_until: NOW + 86_400_000,
        status_list_ref: StatusListRef::new(MEMBER_URL, 0, 6).unwrap(),
    };
    let prepared_delta = prepare_capability_delta(
        &delta,
        &world.sites[3].secret,
        &a,
        world.log,
        CommitmentOpening::new([0x77; 32]),
        AnchorEntropy::new([0x78; 32]),
    )
    .unwrap();
    scoped.evidence.active_deltas = vec![content_log::submit_prepared(prepared_delta, world.log)];
    assert!(check(scoped.clone(), a).is_ok());
    assert!(matches!(
        check(scoped.clone(), b),
        Err(VerifierError::ChainSignature { hop: 0 })
    ));

    let mut presentation = scoped.clone();
    let checkpoints = Arc::new(MemorySTHCache::new());
    content_log::refresh(&mut presentation, &checkpoints, NOW / 1_000);
    let fetcher = InMemoryBundleFetcher::new();
    for (site, link) in world.sites.iter().zip(&presentation.evidence.chain) {
        let carriers = [link.envelope.encode().unwrap()];
        let encode = |audience| {
            encode_x_site_publication(
                &site.did,
                &site.keys,
                audience,
                world.log,
                checkpoints.as_ref(),
                NOW,
                &carriers,
            )
        };
        assert!(matches!(
            encode(&b),
            Err(XSitePublicationError::Authority(_))
        ));
        assert!(matches!(
            encode_x_site_publication(
                &site.did,
                &site.keys,
                &a,
                world.log,
                &MemorySTHCache::new(),
                NOW,
                &carriers,
            ),
            Err(XSitePublicationError::Authority(_))
        ));
        assert!(matches!(
            encode_x_site_publication(
                &world.sites[3].did,
                &site.keys,
                &a,
                world.log,
                checkpoints.as_ref(),
                NOW,
                &carriers,
            ),
            Err(XSitePublicationError::IssuerMismatch)
        ));
        let published = XSiteTrustBundle::decode_payload(&encode(&a).unwrap()).unwrap();
        assert_eq!(published.tcs, carriers);
        fetcher.insert(site.did.clone(), published);
    }
    let verifier = Verifier::new(
        world.verifier.trusted_roots().to_vec(),
        world.provider.clone(),
        checkpoints,
        world.log,
    );
    verifier
        .with_admission_audience(a)
        .verify_with_live_publication(presentation.clone(), &fetcher)
        .await
        .unwrap();
    let count = fetcher.fetch_count();
    assert_eq!(count, 3);
    assert!(matches!(
        verifier
            .with_admission_audience(b)
            .verify_with_live_publication(presentation, &fetcher)
            .await,
        Err(VerifierError::ChainSignature { hop: 0 })
    ));
    assert_eq!(fetcher.fetch_count(), count);

    let mut wrong_member = scoped.clone();
    wrong_member.evidence.envelope = bind(&world.member, CosePurpose::MemberVc, 3, &b);
    assert!(matches!(
        check(wrong_member, a),
        Err(VerifierError::HybridVerify(_))
    ));
    let mut wrong_group = scoped.clone();
    wrong_group.evidence.federation_groups[0] =
        bind(&world.groups[0], CosePurpose::FederationGroup, 0, &b);
    assert!(matches!(
        check(wrong_group, a),
        Err(VerifierError::FederationGroupSignature { .. })
    ));
    let mut wrong_delta = scoped.clone();
    wrong_delta.evidence.active_deltas[0] = bind(
        &scoped.evidence.active_deltas[0],
        CosePurpose::CapabilityDelta,
        3,
        &b,
    );
    assert!(matches!(
        check(wrong_delta, a),
        Err(VerifierError::DeltaSignature { .. })
    ));

    let member = &mut scoped.evidence.envelope;
    *member = content_log::logged(
        member.envelope.clone(),
        b.context(CosePurpose::MemberVc),
        &world.sites[3].keys,
        world.log,
    );
    assert!(
        check(scoped, a).is_err(),
        "the receipt must bind the signature's audience"
    );
}

fn signed_negative(name: &str, purpose: CosePurpose, signer: &Party) -> LoggedEnvelope44 {
    let wire = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../spec/vectors/credentials/negative")
            .join(name),
    )
    .unwrap();
    let envelope = HybridEnvelope44::decode(&wire).unwrap();
    assert_eq!(envelope.encode().unwrap(), wire);
    envelope
        .verify_bytes(purpose, &signer.keys.ed25519, &signer.keys.mldsa)
        .unwrap();
    content_log::logged(envelope, purpose, &signer.keys, LOG)
}

#[test]
fn locked_expired_member_is_rejected_by_admission() {
    const CREDENTIAL_VECTORS_NOW: u64 = 1_700_000_000_000;
    let issuer = Party::new(0x70, "site-a");
    let member = signed_negative(
        "expired-temporal-member-001.cbor",
        CosePurpose::MemberVc,
        &issuer,
    );
    let verifier = Verifier::new(
        vec![TrustedRoot {
            site: issuer.did,
            root_pubkeys: issuer.keys,
        }],
        Arc::new(SignedStatusProvider::new(
            InMemoryRawStatusProvider::new(),
            prudent_admission::verifier::StatusHistory::in_memory(HashMap::new()),
        )),
        Arc::new(MemorySTHCache::new()),
        LOG,
    );
    let input = VerifierInput::new(
        member,
        Scope::admission("mesh.peer").unwrap(),
        prudent_core::clock::FixedClock::new(CREDENTIAL_VECTORS_NOW).decision(),
    );
    assert!(matches!(
        verifier.verify(input),
        Err(VerifierError::Expired { now: CREDENTIAL_VECTORS_NOW, valid_until })
            if valid_until == CREDENTIAL_VECTORS_NOW - 1
    ));
}

#[test]
fn locked_scope_escalation_is_rejected_by_the_chain_walker() {
    let anchor = Party::new(0x31, "a");
    let issuer = Party::new(0x70, "site-a");
    let roots = [TrustedRoot {
        site: anchor.did.clone(),
        root_pubkeys: anchor.keys.clone(),
    }];
    let parent = XSiteTC {
        tc_id: [1; 16],
        issuer: anchor.did.clone(),
        subject: issuer.did.clone(),
        subject_root_pubkeys: issuer.keys.clone(),
        recognised_capabilities: ScopeSet::from_strings(["mesh.peer"]).unwrap(),
        valid_from: NOW - 1,
        valid_until: NOW + 1,
        status_list_ref: StatusListRef::new(LINK_URLS[0], 0, LINK_BITS[0]).unwrap(),
    };
    let chain = [
        ChainLink::new(anchor.logged(parent.encode_payload(), CosePurpose::XSiteTrust)),
        ChainLink::new(signed_negative(
            "chain-break-xsite-001.cbor",
            CosePurpose::XSiteTrust,
            &issuer,
        )),
    ];
    assert!(walk_chain(&chain[..1], &roots, NOW).is_ok());
    assert!(matches!(
        walk_chain(&chain, &roots, NOW),
        Err(VerifierError::L8SubsetViolation { hop: 1 })
    ));
}

#[test]
fn locked_expired_group_is_rejected_by_admission() {
    let mut world = World::new();
    let admin = Party::new(0x70, "admin-a");
    let verifier = Verifier::new(
        vec![
            TrustedRoot {
                site: world.sites[0].did.clone(),
                root_pubkeys: world.sites[0].keys.clone(),
            },
            TrustedRoot {
                site: admin.did.clone(),
                root_pubkeys: admin.keys.clone(),
            },
        ],
        world.provider.clone(),
        world.cache.clone(),
        LOG,
    );
    world.groups.push(signed_negative(
        "expired-temporal-fg-001.cbor",
        CosePurpose::FederationGroup,
        &admin,
    ));
    assert!(matches!(
        verifier.verify(world.input()),
        Err(VerifierError::FederationGroupTemporal { group_id }) if group_id == [0xF0; 16]
    ));
}

#[cfg(all(feature = "enrollment-service", not(madsim)))]
#[tokio::test]
async fn enrollment_recovers_multiple_federation_receipts_from_one_pinned_head() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use base64::{engine::general_purpose::STANDARD, Engine};
    use prudent_admission::transparency::{
        CheckpointHistory, CheckpointTileSource, PinnedContentLog,
    };

    let name = signed_note::KeyName::new("test.example/federation".into()).unwrap();
    let signer = ed25519_dalek::SigningKey::from_bytes(&[0x78; 32]);
    let key = signed_note::new_encoded_ed25519_verifier_key(&name, &signer.verifying_key());
    let pin = PinnedContentLog::new(name.to_string(), key).unwrap();
    let world = World::with_log(LINK_URLS, pin.id());
    let mut input = world.input();
    let head = input.evidence.envelope.receipt.inclusion.checkpoint.clone();

    let artifacts = [
        (&input.evidence.envelope, CosePurpose::MemberVc, 3),
        (
            &input.evidence.chain[0].envelope,
            CosePurpose::XSiteTrust,
            0,
        ),
        (
            &input.evidence.chain[1].envelope,
            CosePurpose::XSiteTrust,
            1,
        ),
        (
            &input.evidence.chain[2].envelope,
            CosePurpose::XSiteTrust,
            2,
        ),
        (
            &input.evidence.federation_groups[0],
            CosePurpose::FederationGroup,
            0,
        ),
    ];
    let tile: Vec<u8> = artifacts
        .iter()
        .flat_map(|(entry, purpose, issuer)| {
            entry
                .expected_leaf(*purpose, &world.sites[*issuer].keys, &pin.id().0)
                .unwrap()
        })
        .collect();

    // Issue receipts at different prefixes of the same append-only tree.
    // Keep only the signed head in the recipient's independent history.
    let mut prefix = vec![world.member.clone()];
    input.evidence.envelope = prefix[0].clone();
    for (hop, link) in world.chain.iter().enumerate() {
        prefix.push(link.envelope.clone());
        content_log::checkpoint(&mut prefix.iter_mut().collect::<Vec<_>>());
        input.evidence.chain[hop] = ChainLink::new(prefix.last().unwrap().clone());
    }

    let signer = signed_note::Ed25519NoteSigner::new(name, signer);
    let body = format!(
        "{}\n{}\n{}\n",
        pin.origin(),
        head.tree_size,
        STANDARD.encode(head.root_hash)
    );
    let mut note = signed_note::Note::new(body.as_bytes(), &[]).unwrap();
    note.add_sigs(&[&signer]).unwrap();
    let note = note.to_bytes();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("history.sqlite");
    CheckpointHistory::initialize(&path, &pin, &note, NOW / 1_000).unwrap();
    let history = Arc::new(CheckpointHistory::open_existing(&path, pin.clone()).unwrap());
    let original = history.durable_fingerprint().unwrap();
    let verifier = Verifier::new(
        vec![TrustedRoot {
            site: world.sites[0].did.clone(),
            root_pubkeys: world.sites[0].keys.clone(),
        }],
        world.provider.clone(),
        history.clone(),
        pin.id(),
    );
    assert!(verifier.verify(input.clone()).is_err());

    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = tcp.local_addr().unwrap();
    let cert = rcgen::generate_simple_self_signed(vec![address.ip().to_string()]).unwrap();
    let root = reqwest::Certificate::from_der(cert.cert.der()).unwrap();
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.cert.der().clone()],
        rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
    )
    .unwrap();
    let listener = local_tls::LocalTls {
        tcp,
        acceptor: tokio_rustls::TlsAcceptor::from(Arc::new(tls)),
    };
    let head_reads = Arc::new(AtomicUsize::new(0));
    let tile_reads = Arc::new(AtomicUsize::new(0));
    let original_deadline = NOW + 100;
    let mut initial = bucket(&world.sites[1], 32, None);
    initial.valid_until = original_deadline;
    world.replace_bucket(LINK_URLS[1], initial, 1);
    let mut renewed = bucket(&world.sites[1], 32, None);
    renewed.bucket_url = LINK_URLS[1].to_owned();
    renewed.generation = 2;
    let renewed = Ed25519Envelope::sign(
        renewed.encode_payload(),
        CosePurpose::StatusBucket,
        &world.sites[1].secret.ed25519,
    )
    .unwrap();
    let mut revoked = bucket(&world.sites[1], 32, Some(LINK_BITS[1]));
    revoked.bucket_url = LINK_URLS[1].to_owned();
    revoked.generation = 3;
    let revoked = Ed25519Envelope::sign(
        revoked.encode_payload(),
        CosePurpose::StatusBucket,
        &world.sites[1].secret.ed25519,
    )
    .unwrap();
    let status_source = world.raw.clone();
    let server = axum::Router::new()
        .route(
            "/log/checkpoint",
            axum::routing::get({
                let reads = head_reads.clone();
                move || async move {
                    match reads.fetch_add(1, Ordering::Relaxed) {
                        0 => status_source.insert(LINK_URLS[1], renewed),
                        2 => status_source.insert(LINK_URLS[1], revoked),
                        _ => {}
                    }
                    note
                }
            }),
        )
        .route(
            "/log/tile/0/000.p/5",
            axum::routing::get({
                let reads = tile_reads.clone();
                move || async move {
                    reads.fetch_add(1, Ordering::Relaxed);
                    tile
                }
            }),
        );
    let server = tokio::spawn(async move { axum::serve(listener, server).await.unwrap() });
    let source = CheckpointTileSource::new_with_tls_root(
        &format!("https://{address}/log/"),
        pin.clone(),
        history.clone(),
        root,
    )
    .unwrap();
    let publications = published_federation(&world, &input);
    let mut invalid = input.clone();
    invalid.evidence.federation_groups[0]
        .receipt
        .inclusion
        .merkle_path[0][0] ^= 1;
    assert!(verifier
        .verify_enrollment_with_sources(invalid, None, Some(&source), &publications)
        .await
        .is_err());
    assert_eq!(head_reads.load(Ordering::Relaxed), 0);
    assert_eq!(tile_reads.load(Ordering::Relaxed), 0);
    assert_eq!(publications.fetch_count(), 0);

    let subject = verifier
        .verify_enrollment_with_sources(input.clone(), None, Some(&source), &publications)
        .await
        .unwrap();
    assert_eq!(subject.issuer, world.sites[3].did);
    assert_eq!(subject.valid_until(), original_deadline);
    assert_eq!(head_reads.load(Ordering::Relaxed), 1);
    assert_eq!(tile_reads.load(Ordering::Relaxed), 1);
    assert_eq!(publications.fetch_count(), 3);
    assert_eq!(history.durable_fingerprint().unwrap(), original);
    assert!(verifier.verify(input.clone()).is_err());

    let unpublished = published_federation(&world, &input);
    let final_issuer = world.sites[2].did.clone();
    unpublished.insert(
        final_issuer.clone(),
        XSiteTrustBundle {
            issuer: final_issuer,
            published_at: NOW,
            tcs: vec![],
        },
    );
    assert!(matches!(
        verifier
            .verify_enrollment_with_sources(input.clone(), None, Some(&source), &unpublished)
            .await,
        Err(VerifierError::ChainPublicationMismatch { hop: 2 })
    ));

    // The third head response makes a signed link withdrawal available.
    // The post-fetch verification must observe it before granting authority.
    assert!(matches!(
        verifier
            .verify_enrollment_with_sources(input, None, Some(&source), &publications)
            .await,
        Err(VerifierError::ChainRevoked { hop: 1, .. })
    ));
    assert_eq!(head_reads.load(Ordering::Relaxed), 3);
    assert_eq!(tile_reads.load(Ordering::Relaxed), 3);
    assert_eq!(publications.fetch_count(), 3);
    server.abort();
}

#[test]
fn a_federated_decision_uses_the_oldest_required_signed_status_age() {
    use std::num::NonZeroU64;

    let max_age = NonZeroU64::new(1_000).unwrap();
    for (hop, url) in LINK_URLS.into_iter().enumerate() {
        let world = World::new();
        let verifier = world.verifier.with_status_max_age(max_age);
        let mut older = bucket(&world.sites[hop], 32, None);
        older.issued_at = NOW - 100;
        older.valid_until = older.issued_at + prudent_core::status_list::MAX_BUCKET_VALIDITY_MS;
        world.replace_bucket(url, older, hop);

        let decision = verifier.verify(world.input()).unwrap();
        assert_eq!(decision.valid_until(), NOW + 900);

        let mut boundary = world.input();
        boundary.time = prudent_core::clock::FixedClock::new(NOW + 900).decision();
        assert!(matches!(
            verifier.verify(boundary),
            Err(VerifierError::DecisionTime(_))
        ));
    }
}

#[test]
fn revoked_first_intermediate_or_tail_link_denies_an_unchanged_unexpired_member() {
    for hop in 0..3 {
        let world = World::new();
        world.assert_accepted();
        let original_member = world.member.encode().unwrap();
        world.replace_bucket(
            LINK_URLS[hop],
            bucket(&world.sites[hop], 32, Some(LINK_BITS[hop])),
            hop,
        );
        let error = world.verifier.verify(world.input()).unwrap_err();
        assert!(matches!(error, VerifierError::ChainRevoked {
            hop: actual_hop, bucket_url, bucket_index,
        } if actual_hop == hop && bucket_url == LINK_URLS[hop] && bucket_index == LINK_BITS[hop]));
        assert_eq!(world.member.encode().unwrap(), original_member);
    }
}

#[test]
fn every_link_requires_its_own_available_bucket() {
    for (hop, url) in LINK_URLS.iter().enumerate() {
        let world = World::new();
        world.assert_accepted();
        world.raw.remove(url);
        assert!(matches!(world.verifier.verify(world.input()),
            Err(VerifierError::ChainStatusFetch { hop: actual, source: StatusError::NotFound(_) })
                if actual == hop));
    }
}

#[test]
fn a_foreign_correctly_signed_bucket_cannot_replace_any_links_status() {
    for (hop, url) in LINK_URLS.iter().enumerate() {
        let world = World::new();
        world.assert_accepted();
        world.replace_bucket(url, bucket(&world.sites[3], 32, None), 3);
        // Signature validation succeeds; issuer/reference consumption must fail.
        assert!(world
            .provider
            .fetch(
                &world.sites[3].did,
                &StatusListRef::new(*url, 0, 0).unwrap(),
                NOW
            )
            .is_ok());
        assert!(matches!(world.verifier.verify(world.input()),
            Err(VerifierError::ChainStatusFetch { hop: actual, source: StatusError::IssuerMismatch { expected, actual: foreign } })
                if actual == hop && expected == world.sites[hop].did && foreign == world.sites[3].did));
    }
}

#[test]
fn rejected_status_signatures_stop_each_link() {
    for (hop, url) in LINK_URLS.iter().enumerate() {
        let world = World::new();
        world.assert_accepted();
        world.replace_bucket(url, bucket(&world.sites[hop], 32, None), 3);
        assert!(matches!(world.verifier.verify(world.input()),
            Err(VerifierError::ChainStatusFetch { hop: actual, source: StatusError::SignatureRejected(_) })
                if actual == hop));
    }
}

#[test]
fn malformed_or_out_of_range_link_status_is_not_treated_as_active() {
    for (hop, url) in LINK_URLS.iter().enumerate() {
        for corrupt_gzip in [true, false] {
            let world = World::new();
            // Range failure is a first observation. A changed-size update to
            // an already observed list is rejected earlier by ADR-0101.
            if corrupt_gzip {
                world.assert_accepted();
            }
            let mut replacement = bucket(&world.sites[hop], 8, None);
            if corrupt_gzip {
                replacement.bitstring = vec![0xFF];
            }
            world.replace_bucket(url, replacement, hop);
            let error = world.verifier.verify(world.input()).unwrap_err();
            if corrupt_gzip {
                assert!(matches!(error, VerifierError::ChainStatusBucket {
                    hop: actual, source: StatusListBucketError::GzipDecode(_),
                } if actual == hop));
            } else {
                assert!(matches!(error, VerifierError::ChainStatusBucket {
                    hop: actual, source: StatusListBucketError::IndexOutOfRange { index, size: 8 },
                } if actual == hop && index == LINK_BITS[hop]));
            }
        }
    }
}

#[test]
fn sharing_the_member_status_url_cannot_bypass_link_issuer_binding() {
    let world = World::with_link_urls([MEMBER_URL, LINK_URLS[1], LINK_URLS[2]]);
    assert!(matches!(
        world.verifier.verify(world.input()),
        Err(VerifierError::ChainStatusFetch {
            hop: 0,
            source: StatusError::IssuerMismatch { .. }
        })
    ));
}

#[test]
fn sharing_a_prior_links_status_url_cannot_bypass_issuer_binding() {
    let world = World::with_link_urls([LINK_URLS[0], LINK_URLS[0], LINK_URLS[2]]);
    assert!(matches!(
        world.verifier.verify(world.input()),
        Err(VerifierError::ChainStatusFetch {
            hop: 1,
            source: StatusError::IssuerMismatch { .. }
        })
    ));
}

#[test]
fn a_foreign_signed_member_bucket_is_rejected_for_direct_and_chained_issuers() {
    let world = World::new();
    world.assert_accepted();
    world.replace_bucket(MEMBER_URL, bucket(&world.sites[0], 32, None), 0);
    assert!(world
        .provider
        .fetch(
            &world.sites[0].did,
            &StatusListRef::new(MEMBER_URL, 0, 0).unwrap(),
            NOW
        )
        .is_ok());
    assert!(matches!(
        world.verifier.verify(world.input()),
        Err(VerifierError::StatusFetch(
            StatusError::IssuerMismatch { .. }
        ))
    ));
    let direct = Verifier::new(
        vec![TrustedRoot {
            site: world.sites[3].did.clone(),
            root_pubkeys: world.sites[3].keys.clone(),
        }],
        world.provider.clone(),
        world.cache.clone() as Arc<dyn STHCache>,
        LOG,
    );
    let mut input = world.input();
    input.evidence.chain.clear();
    assert!(matches!(
        direct.verify(input),
        Err(VerifierError::StatusFetch(
            StatusError::IssuerMismatch { .. }
        ))
    ));
}

#[test]
fn a_signature_valid_multi_hop_chain_requires_explicit_group_authorization() {
    let world = World::new();
    world.assert_accepted();
    let mut input = world.input();
    input.evidence.federation_groups.clear();
    assert!(matches!(world.verifier.verify(input),
        Err(VerifierError::TransitivityNotAuthorized { anchor, issuer })
            if anchor == world.sites[0].did && issuer == world.sites[3].did));
}

#[test]
fn direct_trust_and_one_hop_recognition_do_not_require_a_group() {
    let world = World::new();
    for (root, links_to_remove) in [(3, 3), (2, 2)] {
        let mut input = world.input();
        drop(input.evidence.chain.drain(..links_to_remove));
        input.evidence.federation_groups.clear();
        world.verifier_with_roots(&[root]).verify(input).unwrap();
    }
}

#[test]
fn one_group_must_name_every_site_including_the_anchor_and_tail() {
    for omitted in 0..4 {
        let mut world = World::new();
        let members: Vec<_> = (0..4).filter(|i| *i != omitted).collect();
        world.groups = vec![world.log_group(world.group_input(0x50, &members))];
        assert!(
            matches!(
                world.verifier.verify(world.input()),
                Err(VerifierError::TransitivityNotAuthorized { .. })
            ),
            "omitted site {omitted}"
        );
    }
}

#[test]
fn partial_groups_cannot_be_unioned_to_authorize_the_path() {
    let mut world = World::new();
    world.groups = vec![
        world.log_group(world.group_input(0x51, &[0, 1, 3])),
        world.log_group(world.group_input(0x52, &[0, 2, 3])),
    ];
    assert!(matches!(
        world.verifier.verify(world.input()),
        Err(VerifierError::TransitivityNotAuthorized { .. })
    ));
}

#[test]
fn another_trusted_administrator_cannot_authorize_this_anchor() {
    let world = World::new();
    // A's group is valid and A remains trusted, but this presented path is
    // B→C→D. It requires B's explicit group authorization, not A's declaration.
    let mut input = world.input();
    input.evidence.chain.remove(0);
    assert!(matches!(world.verifier_with_roots(&[0, 1]).verify(input),
        Err(VerifierError::TransitivityNotAuthorized { anchor, .. }) if anchor == world.sites[1].did));
}

#[test]
fn an_untrusted_presented_group_is_rejected_explicitly() {
    let world = World::new();
    let mut input = world.input();
    input.evidence.chain.remove(0);
    assert!(matches!(
        world.verifier_with_roots(&[1]).verify(input),
        Err(VerifierError::FederationGroupUntrusted { .. })
    ));
}

#[test]
fn group_scope_is_an_additional_ceiling_not_an_authority_grant() {
    let mut world = World::new();
    let mut group = world.group_input(0x53, &[0, 1, 2, 3]);
    group.unified_capabilities = ScopeSet::from_strings(["audit.read"]).unwrap();
    world.groups = vec![world.log_group(group)];
    assert!(matches!(
        world.verifier.verify(world.input()),
        Err(VerifierError::CapabilityNotGranted(_))
    ));
}

#[test]
fn expired_or_future_groups_cannot_disappear_from_authorization() {
    for future in [false, true] {
        let mut world = World::new();
        let mut group = world.group_input(0x54, &[0, 1, 2, 3]);
        if future {
            group.valid_from = NOW + 1;
        } else {
            group.valid_from = NOW - 2_000;
            group.valid_until = NOW - 1;
        }
        world.groups = vec![world.log_group(group)];
        assert!(matches!(
            world.verifier.verify(world.input()),
            Err(VerifierError::FederationGroupTemporal { .. })
        ));
    }
}

#[test]
fn revoking_a_group_denies_the_unchanged_unexpired_member() {
    let world = World::new();
    world.assert_accepted();
    let member = world.member.encode().unwrap();
    let group = world.groups[0].encode().unwrap();
    world.replace_bucket(GROUP_URL, bucket(&world.sites[0], 32, Some(7)), 0);
    assert!(matches!(world.verifier.verify(world.input()),
        Err(VerifierError::FederationGroupRevoked { group_id }) if group_id == [0x45; 16]));
    assert_eq!(world.member.encode().unwrap(), member);
    assert_eq!(world.groups[0].encode().unwrap(), group);
}

#[test]
fn group_status_is_required_and_issuer_bound_even_when_signed() {
    for failure in ["missing", "foreign", "signature"] {
        let world = World::new();
        world.assert_accepted();
        match failure {
            "missing" => {
                world.raw.remove(GROUP_URL);
            }
            "foreign" => world.replace_bucket(GROUP_URL, bucket(&world.sites[3], 32, None), 3),
            "signature" => world.replace_bucket(GROUP_URL, bucket(&world.sites[0], 32, None), 3),
            _ => unreachable!(),
        }
        let Err(VerifierError::FederationGroupStatusFetch { source, .. }) =
            world.verifier.verify(world.input())
        else {
            panic!("expected explicit group status failure: {failure}");
        };
        assert!(match failure {
            "missing" => matches!(source, StatusError::NotFound(_)),
            "foreign" => matches!(source, StatusError::IssuerMismatch { .. }),
            "signature" => matches!(source, StatusError::SignatureRejected(_)),
            _ => false,
        });
    }
}

#[test]
fn group_status_cannot_reuse_a_foreign_member_bucket_from_the_same_call() {
    let mut world = World::new();
    let mut group = world.group_input(0x55, &[0, 1, 2, 3]);
    group.status_list_ref = StatusListRef::new(MEMBER_URL, 0, 7).unwrap();
    world.groups = vec![world.log_group(group)];
    assert!(matches!(
        world.verifier.verify(world.input()),
        Err(VerifierError::FederationGroupStatusFetch {
            source: StatusError::IssuerMismatch { .. },
            ..
        })
    ));
}

#[test]
fn malformed_and_out_of_range_group_status_have_explicit_failures() {
    for corrupt_gzip in [false, true] {
        let world = World::new();
        // First observation isolates index bounds from size-rollback checks.
        if corrupt_gzip {
            world.assert_accepted();
        }
        let mut replacement = bucket(&world.sites[0], 4, None);
        if corrupt_gzip {
            replacement.bitstring = vec![0xFF];
        }
        world.replace_bucket(GROUP_URL, replacement, 0);
        let Err(VerifierError::FederationGroupStatusBucket { source, .. }) =
            world.verifier.verify(world.input())
        else {
            panic!("expected rejected group bit lookup");
        };
        if corrupt_gzip {
            assert!(matches!(source, StatusListBucketError::GzipDecode(_)));
        } else {
            assert!(matches!(
                source,
                StatusListBucketError::IndexOutOfRange { index: 7, size: 4 }
            ));
        }
    }
}

#[test]
fn a_group_cannot_reuse_a_receipt_for_different_signed_content() {
    let mut world = World::new();
    let replacement = world.log_group(world.group_input(0x56, &[0, 1, 2, 3]));
    // Keep the original receipt/opening, but substitute another valid signature.
    world.groups[0].envelope = replacement.envelope;
    assert!(matches!(
        world.verifier.verify(world.input()),
        Err(VerifierError::TransparencyBundle(_)) | Err(VerifierError::ContentLog(_))
    ));
}

#[test]
fn a_signed_bucket_from_the_same_issuer_must_match_the_members_reference_number() {
    let world = World::new();
    world.assert_accepted();
    let mut replacement = bucket(&world.sites[3], 32, None);
    replacement.bucket = 1;
    world.replace_bucket(MEMBER_URL, replacement, 3);
    assert!(matches!(
        world.verifier.verify(world.input()),
        Err(VerifierError::StatusFetch(StatusError::BucketMismatch {
            expected: 0,
            actual: 1
        }))
    ));
}
#[test]
fn every_chain_hop_binds_its_signed_bucket_number() {
    for (hop, url) in LINK_URLS.iter().enumerate() {
        let world = World::new();
        world.assert_accepted();
        let mut replacement = bucket(&world.sites[hop], 32, None);
        replacement.bucket = 1;
        world.replace_bucket(url, replacement, hop);
        assert!(
            matches!(world.verifier.verify(world.input()),Err(VerifierError::ChainStatusFetch {hop:actual,source:StatusError::BucketMismatch {expected:0,actual:1}}) if actual==hop)
        );
    }
}
#[test]
fn a_group_binds_its_signed_bucket_number() {
    let world = World::new();
    world.assert_accepted();
    let mut replacement = bucket(&world.sites[0], 32, None);
    replacement.bucket = 1;
    world.replace_bucket(GROUP_URL, replacement, 0);
    assert!(matches!(
        world.verifier.verify(world.input()),
        Err(VerifierError::FederationGroupStatusFetch {
            source: StatusError::BucketMismatch {
                expected: 0,
                actual: 1
            },
            ..
        })
    ));
}
#[test]
fn cached_chain_status_is_rebound_to_the_groups_expected_number() {
    let mut world = World::new();
    let mut input = world.group_input(0x61, &[0, 1, 2, 3]);
    // Link 0 authenticates A's bucket 0 at this URL before the Group uses it.
    input.status_list_ref = StatusListRef::new(LINK_URLS[0], 7, 7).unwrap();
    world.groups = vec![world.log_group(input)];
    assert!(matches!(
        world.verifier.verify(world.input()),
        Err(VerifierError::FederationGroupStatusFetch {
            source: StatusError::BucketMismatch {
                expected: 7,
                actual: 0
            },
            ..
        })
    ));
}

#[test]
fn same_issuer_and_number_cannot_substitute_another_status_list_namespace() {
    let foreign_url = "https://a.example/another-list/0.cbor";
    for target in ["member", "first", "intermediate", "tail", "group"] {
        let world = World::new();
        world.assert_accepted();
        let (url, site) = match target {
            "member" => (MEMBER_URL, 3),
            "first" => (LINK_URLS[0], 0),
            "intermediate" => (LINK_URLS[1], 1),
            "tail" => (LINK_URLS[2], 2),
            "group" => (GROUP_URL, 0),
            _ => unreachable!(),
        };
        world.replace_bucket_as(url, foreign_url, bucket(&world.sites[site], 32, None), site);
        let error = world.verifier.verify(world.input()).unwrap_err();
        let source = match error {
            VerifierError::StatusFetch(source) => {
                assert_eq!(target, "member");
                source
            }
            VerifierError::ChainStatusFetch { hop, source } => {
                assert_eq!(hop, site);
                assert_ne!(target, "member");
                source
            }
            VerifierError::FederationGroupStatusFetch { source, .. } => {
                assert_eq!(target, "group");
                source
            }
            other => panic!("wrong failure for {target}: {other}"),
        };
        assert!(
            matches!(source,StatusError::BucketUrlMismatch {expected,actual} if expected==url && actual==foreign_url)
        );
    }
}

fn published_federation(world: &World, input: &VerifierInput) -> InMemoryBundleFetcher {
    let fetcher = InMemoryBundleFetcher::new();
    for (site, link) in world.sites.iter().zip(&input.evidence.chain) {
        fetcher.insert(
            site.did.clone(),
            XSiteTrustBundle {
                issuer: site.did.clone(),
                published_at: NOW,
                tcs: vec![link.envelope.encode().unwrap()],
            },
        );
    }
    fetcher
}

#[tokio::test]
async fn live_publication_is_required_alongside_status_and_transparency() {
    use prudent_admission::discovery::{BundleFetcher, DiscoveryError};

    let world = World::new();
    let input = world.input();
    let fetcher = published_federation(&world, &input);
    let accepted = world
        .verifier
        .verify_with_live_publication(input.clone(), &fetcher)
        .await
        .unwrap();
    assert_eq!(accepted.claim.issuer, world.sites[3].did);
    assert_eq!(fetcher.fetch_count(), 3);

    let final_link_issuer = &world.sites[2].did;
    fetcher.insert(
        final_link_issuer.clone(),
        XSiteTrustBundle {
            issuer: final_link_issuer.clone(),
            published_at: NOW,
            tcs: vec![],
        },
    );
    assert!(matches!(
        world
            .verifier
            .verify_with_live_publication(input.clone(), &fetcher)
            .await,
        Err(VerifierError::ChainPublicationMismatch { hop: 2 })
    ));
    fetcher.insert(
        final_link_issuer.clone(),
        XSiteTrustBundle {
            issuer: final_link_issuer.clone(),
            published_at: NOW,
            tcs: vec![input.evidence.chain[2].envelope.encode().unwrap()],
        },
    );

    let before = fetcher.fetch_count();
    let mut changed = input.clone();
    let opening = &mut changed.evidence.chain[2].envelope.opening;
    let mut bytes = *opening.as_bytes();
    bytes[0] ^= 1;
    *opening = prudent_core::transparency::CommitmentOpening::new(bytes);
    assert!(matches!(
        world
            .verifier
            .verify_with_live_publication(changed, &fetcher)
            .await,
        Err(VerifierError::TransparencyBundle(_) | VerifierError::ContentLog(_))
    ));
    assert_eq!(fetcher.fetch_count(), before);

    struct UpdatingPublisher<'a> {
        world: &'a World,
        fetcher: &'a InMemoryBundleFetcher,
        revoked: Option<u32>,
    }
    impl BundleFetcher for UpdatingPublisher<'_> {
        async fn fetch(&self, did: &DidUri) -> Result<XSiteTrustBundle, DiscoveryError> {
            let bundle = self.fetcher.fetch(did).await?;
            if did == &self.world.sites[2].did {
                self.world.replace_bucket(
                    LINK_URLS[2],
                    bucket(&self.world.sites[2], 32, self.revoked),
                    2,
                );
            }
            Ok(bundle)
        }
    }
    let mut short_status = bucket(&world.sites[2], 32, None);
    short_status.valid_until = NOW + 100;
    world.replace_bucket(LINK_URLS[2], short_status, 2);
    let publisher = UpdatingPublisher {
        world: &world,
        fetcher: &fetcher,
        revoked: None,
    };
    let renewed = world
        .verifier
        .verify_with_live_publication(input.clone(), &publisher)
        .await
        .unwrap();
    assert_eq!(renewed.valid_until(), NOW + 100);
    let source = UpdatingPublisher {
        revoked: Some(LINK_BITS[2]),
        ..publisher
    };
    assert!(matches!(
        world
            .verifier
            .verify_with_live_publication(input, &source)
            .await,
        Err(VerifierError::ChainRevoked { hop: 2, .. })
    ));
}

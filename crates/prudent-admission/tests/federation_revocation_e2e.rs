//! Per-link revocation through the production verifier and signed provider.
//! Transitivity authorization and existing-session withdrawal remain #67 gates.

#[path = "support/content.rs"]
mod content_log;

use std::{collections::HashMap, io::Write, sync::Arc};

use flate2::{write::GzEncoder, Compression};
use prudent_admission::{
    issuer::federation_group::{build_federation_group, FederationGroupIssuanceInput},
    transparency::{LogId, MemorySTHCache, STHCache},
    verifier::{
        ChainLink, InMemoryRawStatusProvider, RawStatusBucketProvider, SignedStatusProvider,
        StatusBucketProvider, StatusError, TrustedRoot, Verifier, VerifierError, VerifierInput,
    },
};
use prudent_core::{
    capability::{Scope, ScopeSet},
    codec::{cose::HybridEnvelope44, cose_sign1::Ed25519Envelope, CosePurpose},
    credentials::{DidUri, MemberVC, StatusListRef, XSiteTC},
    identity::{derive_keyset_from_seed, KeySetBytes, SecretKeyBundle},
    status_list::{StatusListBucket, StatusListBucketError},
    transparency::LoggedEnvelope44,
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
        let envelope =
            HybridEnvelope44::sign(payload, purpose, &self.secret.ed25519, &self.secret.mldsa)
                .unwrap();
        content_log::logged(envelope, purpose, &self.keys, LOG)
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
        let member = sites[3].logged(vc.encode_payload(), CosePurpose::MemberVc);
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
                ChainLink::new(sites[hop].logged(tc.encode_payload(), CosePurpose::XSiteTrust))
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
            LOG,
        );
        let mut world = Self {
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
            LOG,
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
            LOG,
        )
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

#[tokio::test]
async fn live_publication_is_required_alongside_status_and_transparency() {
    use prudent_admission::discovery::{BundleFetcher, DiscoveryError, InMemoryBundleFetcher};
    use prudent_core::credentials::XSiteTrustBundle;

    let world = World::new();
    let input = world.input();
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

    struct RevokingPublisher<'a> {
        world: &'a World,
        fetcher: &'a InMemoryBundleFetcher,
    }
    impl BundleFetcher for RevokingPublisher<'_> {
        async fn fetch(&self, did: &DidUri) -> Result<XSiteTrustBundle, DiscoveryError> {
            let bundle = self.fetcher.fetch(did).await?;
            if did == &self.world.sites[2].did {
                self.world.replace_bucket(
                    LINK_URLS[2],
                    bucket(&self.world.sites[2], 32, Some(LINK_BITS[2])),
                    2,
                );
            }
            Ok(bundle)
        }
    }
    let source = RevokingPublisher {
        world: &world,
        fetcher: &fetcher,
    };
    assert!(matches!(
        world
            .verifier
            .verify_with_live_publication(input, &source)
            .await,
        Err(VerifierError::ChainRevoked { hop: 2, .. })
    ));
}

#[tokio::test]
async fn cached_publications_require_one_live_link_and_cannot_restore_removed_links() {
    use prudent_admission::discovery::{
        BundleFetcher, DiscoveryError, InMemoryBundleFetcher, PublicationCache,
    };
    use prudent_core::credentials::XSiteTrustBundle;
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Mutex,
    };

    struct Publisher {
        source: Arc<InMemoryBundleFetcher>,
        unavailable_through: Arc<AtomicUsize>,
        sites: Vec<DidUri>,
        requests: Arc<Mutex<Vec<DidUri>>>,
    }

    impl BundleFetcher for Publisher {
        async fn fetch(&self, did: &DidUri) -> Result<XSiteTrustBundle, DiscoveryError> {
            self.requests.lock().unwrap().push(did.clone());
            if self.sites.iter().position(|site| site == did).unwrap()
                < self.unavailable_through.load(Ordering::Relaxed)
            {
                return Err(DiscoveryError::PublicationUnavailable { did: did.clone() });
            }
            self.source.fetch(did).await
        }
    }

    let world = World::new();
    let input = world.input();
    let source = Arc::new(InMemoryBundleFetcher::new());
    for (site, link) in world.sites.iter().zip(&input.evidence.chain) {
        source.insert(
            site.did.clone(),
            XSiteTrustBundle {
                issuer: site.did.clone(),
                published_at: NOW,
                tcs: vec![link.envelope.encode().unwrap()],
            },
        );
    }
    let sites: Vec<_> = world
        .sites
        .iter()
        .take(3)
        .map(|site| site.did.clone())
        .collect();
    let unavailable_through = Arc::new(AtomicUsize::new(0));
    let requests = Arc::new(Mutex::new(Vec::new()));
    let cache = PublicationCache::new(
        Publisher {
            source: source.clone(),
            unavailable_through: unavailable_through.clone(),
            sites: sites.clone(),
            requests: requests.clone(),
        },
        100,
    )
    .unwrap();

    world
        .verifier
        .verify_with_cached_publication(input.clone(), &cache)
        .await
        .unwrap();
    assert_eq!(*requests.lock().unwrap(), sites);
    requests.lock().unwrap().clear();
    unavailable_through.store(1, Ordering::Relaxed);
    world
        .verifier
        .verify_with_cached_publication(input.clone(), &cache)
        .await
        .unwrap();
    assert_eq!(*requests.lock().unwrap(), sites[..2]);

    unavailable_through.store(3, Ordering::Relaxed);
    assert!(matches!(
        world
            .verifier
            .verify_with_cached_publication(input.clone(), &cache)
            .await,
        Err(VerifierError::NoLiveChainPublication)
    ));

    unavailable_through.store(0, Ordering::Relaxed);
    source.insert(
        sites[0].clone(),
        XSiteTrustBundle {
            issuer: sites[0].clone(),
            published_at: NOW,
            tcs: vec![],
        },
    );
    assert!(matches!(
        world
            .verifier
            .verify_with_cached_publication(input.clone(), &cache)
            .await,
        Err(VerifierError::ChainPublicationMismatch { hop: 0 })
    ));

    unavailable_through.store(1, Ordering::Relaxed);
    assert!(matches!(
        world
            .verifier
            .verify_with_cached_publication(input.clone(), &cache)
            .await,
        Err(VerifierError::ChainPublicationFetch { hop: 0, .. })
    ));
    source.insert(
        sites[0].clone(),
        XSiteTrustBundle {
            issuer: sites[0].clone(),
            published_at: NOW,
            tcs: vec![input.evidence.chain[0].envelope.encode().unwrap()],
        },
    );
    unavailable_through.store(0, Ordering::Relaxed);
    world
        .verifier
        .verify_with_cached_publication(input.clone(), &cache)
        .await
        .unwrap();

    unavailable_through.store(1, Ordering::Relaxed);
    let mut expired = input.clone();
    expired.time = prudent_core::clock::FixedClock::new(NOW + 100).decision();
    assert!(matches!(
        world
            .verifier
            .verify_with_cached_publication(expired, &cache)
            .await,
        Err(VerifierError::ChainPublicationFetch { hop: 0, .. })
    ));
}

use std::{
    collections::HashMap,
    path::Path,
    sync::{Arc, Mutex},
};

use ed25519_dalek::VerifyingKey;
use prudent_admission::{
    discovery::{BundleFetcher, DiscoveryError, PublicationCache},
    transparency::{verify_signed_checkpoint, MemorySTHCache, PinnedContentLog, STHCache},
    verifier::{
        ChainLink, InMemoryRawStatusProvider, SignedStatusProvider, StatusError, StatusHistory,
        TrustedRoot, Verifier, VerifierError, VerifierInput,
    },
};
use prudent_core::{
    capability::Scope,
    clock::FixedClock,
    codec::cose_sign1::Ed25519Envelope,
    credentials::{DidUri, XSiteTrustBundle},
    identity::{derive_keyset_from_seed, KeySetBytes},
    status_list::{StatusListBucket, StatusListBucketError},
    transparency::LoggedEnvelope44,
};
use serde::Deserialize;

const CORPUS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../spec/vectors/federation-publication"
);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Corpus {
    now_ms: u64,
    publication_age_ms: u64,
    status_validity_ms: u64,
    issuer: String,
    granted_scopes: Vec<String>,
    decisions: Vec<Decision>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    name: String,
    offset_ms: u64,
    unavailable: Vec<usize>,
    omitted: Vec<usize>,
    want: String,
    pulls: Vec<usize>,
    #[serde(default)]
    reset: bool,
    #[serde(default)]
    delta: bool,
    #[serde(default)]
    renewed: bool,
    #[serde(default)]
    revoked: Vec<usize>,
    #[serde(default)]
    clear: Vec<usize>,
    #[serde(default)]
    replacement_published: bool,
    #[serde(default)]
    replacement: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckpointFloor {
    origin: String,
    log_id: String,
    root_hash: String,
    tree_size: u64,
    observed_at: u64,
}

#[derive(Default)]
struct NetworkStep {
    unavailable: Vec<usize>,
    omitted: Vec<usize>,
    pulls: Vec<usize>,
    replacement_published: bool,
}

struct FixturePublicationSource {
    issuers: [DidUri; 3],
    published: [XSiteTrustBundle; 3],
    empty: [XSiteTrustBundle; 3],
    replacement: XSiteTrustBundle,
    step: Arc<Mutex<NetworkStep>>,
}

impl BundleFetcher for FixturePublicationSource {
    async fn fetch(&self, did: &DidUri) -> Result<XSiteTrustBundle, DiscoveryError> {
        let site = self
            .issuers
            .iter()
            .position(|issuer| issuer == did)
            .ok_or_else(|| DiscoveryError::BundleSiteUnconfigured { did: did.clone() })?;
        let mut step = self.step.lock().unwrap();
        step.pulls.push(site);
        if step.unavailable.contains(&site) {
            return Err(DiscoveryError::PublicationUnavailable { did: did.clone() });
        }
        let bundle = if step.omitted.contains(&site) {
            &self.empty[site]
        } else if site == 1 && step.replacement_published {
            &self.replacement
        } else {
            &self.published[site]
        };
        Ok(bundle.clone())
    }
}

fn read(name: &str) -> Vec<u8> {
    std::fs::read(Path::new(CORPUS).join(name)).unwrap()
}

fn bundle(name: &str) -> XSiteTrustBundle {
    let wire = read(name);
    let bundle = XSiteTrustBundle::decode_payload(&wire).unwrap();
    assert_eq!(bundle.encode_payload(), wire);
    bundle
}

fn logged(name: &str) -> LoggedEnvelope44 {
    let wire = read(name);
    let envelope = LoggedEnvelope44::decode(&wire).unwrap();
    assert_eq!(envelope.encode().unwrap(), wire);
    envelope
}

fn select_status(source: &InMemoryRawStatusProvider, variant: &str, indices: &[usize]) {
    for index in indices {
        let wire = read(&format!("{variant}-{index}.cose"));
        let envelope = Ed25519Envelope::decode(&wire).unwrap();
        let bucket = StatusListBucket::decode_payload(&envelope.payload).unwrap();
        assert_eq!(bucket.encode_payload(), envelope.payload);
        assert_eq!(envelope.encode().unwrap(), wire);
        source.insert(bucket.bucket_url, envelope);
    }
}

fn digest_hex(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[tokio::test]
async fn rust_matches_the_shared_federation_publication_corpus() {
    let corpus: Corpus = serde_json::from_slice(&read("decisions.json")).unwrap();
    assert!(!corpus.decisions.is_empty());
    let floor: CheckpointFloor = serde_json::from_slice(&read("checkpoint-floor.json")).unwrap();
    let verifier_key = String::from_utf8(read("checkpoint-verifier-key.txt")).unwrap();
    let pin = PinnedContentLog::new(floor.origin, verifier_key.trim().to_owned()).unwrap();
    let checkpoint = verify_signed_checkpoint(
        &read("checkpoint.note"),
        pin.verifier_key(),
        Some(pin.origin()),
        floor.observed_at,
    )
    .unwrap();
    assert_eq!(digest_hex(&pin.id().0), floor.log_id);
    assert_eq!(digest_hex(&checkpoint.root_hash), floor.root_hash);
    assert_eq!(checkpoint.tree_size, floor.tree_size);
    let checkpoints = Arc::new(MemorySTHCache::new());
    checkpoints.advance(&pin.id(), checkpoint).unwrap();

    let keys: HashMap<_, _> = [
        ("did:web:a.example", 0x91),
        ("did:web:b.example", 0x92),
        ("did:web:c.example", 0x93),
        ("did:web:d.example", 0x96),
    ]
    .into_iter()
    .map(|(did, seed)| {
        let (keys, _) = derive_keyset_from_seed([seed; 32]);
        (DidUri::new(did).unwrap(), KeySetBytes::from(&keys))
    })
    .collect();
    let anchor = DidUri::new("did:web:a.example").unwrap();
    let pins: HashMap<_, _> = keys
        .iter()
        .map(|(did, keys)| {
            (
                did.clone(),
                VerifyingKey::from_bytes(&keys.ed25519).unwrap(),
            )
        })
        .collect();
    let all_statuses = [0, 1, 2, 3, 4, 5];
    let build_verifier = || {
        let source = InMemoryRawStatusProvider::new();
        select_status(&source, "status", &all_statuses);
        let verifier = Verifier::new(
            vec![TrustedRoot {
                site: anchor.clone(),
                root_pubkeys: keys[&anchor].clone(),
            }],
            Arc::new(SignedStatusProvider::new(
                source.clone(),
                StatusHistory::in_memory(pins.clone()),
            )),
            checkpoints.clone(),
            pin.id(),
        );
        (source, verifier)
    };
    let (mut source, mut verifier) = build_verifier();
    let mut input = VerifierInput::new(
        logged("member.cbor"),
        Scope::admission("mesh.peer").unwrap(),
        FixedClock::new(corpus.now_ms).decision(),
    );
    input.evidence.chain = (0..3)
        .map(|i| ChainLink::new(logged(&format!("link-{i}.cbor"))))
        .collect();
    input.evidence.federation_groups = vec![logged("group.cbor")];

    let step = Arc::new(Mutex::new(NetworkStep::default()));
    let build_cache = || {
        let fetcher = FixturePublicationSource {
            issuers: [
                anchor.clone(),
                DidUri::new("did:web:b.example").unwrap(),
                DidUri::new("did:web:c.example").unwrap(),
            ],
            published: std::array::from_fn(|i| bundle(&format!("published-{i}.cbor"))),
            empty: std::array::from_fn(|i| bundle(&format!("empty-{i}.cbor"))),
            replacement: bundle("replacement-publication.cbor"),
            step: step.clone(),
        };
        PublicationCache::new(fetcher, corpus.publication_age_ms).unwrap()
    };
    let mut cache = build_cache();
    let mut deadline = corpus.now_ms + corpus.status_validity_ms;
    let delta = logged("delta.cbor");
    let replacement_link = ChainLink::new(logged("replacement-link.cbor"));
    for decision in corpus.decisions {
        if decision.reset {
            (source, verifier) = build_verifier();
            cache = build_cache();
            deadline = corpus.now_ms + corpus.status_validity_ms;
        }
        if decision.renewed {
            select_status(&source, "renewed", &all_statuses);
            deadline += corpus.status_validity_ms;
        }
        select_status(&source, "revoked", &decision.revoked);
        select_status(&source, "status", &decision.clear);
        *step.lock().unwrap() = NetworkStep {
            unavailable: decision.unavailable,
            omitted: decision.omitted,
            pulls: Vec::new(),
            replacement_published: decision.replacement_published,
        };
        let mut input = input.clone();
        input.time = FixedClock::new(corpus.now_ms + decision.offset_ms).decision();
        if decision.delta {
            input.evidence.active_deltas.push(delta.clone());
        }
        if decision.replacement {
            input.evidence.chain[1] = replacement_link.clone();
        }
        let actual = verifier.verify_with_cached_publication(input, &cache).await;
        match (&actual, decision.want.as_str()) {
            (Ok(member), "allow") => {
                assert_eq!(member.claim.issuer.as_str(), corpus.issuer);
                assert_eq!(member.valid_until(), deadline, "{}", decision.name);
                let mut scopes: Vec<_> = member
                    .effective_capabilities
                    .as_slice()
                    .iter()
                    .map(Scope::as_string)
                    .collect();
                scopes.sort();
                let expected = if decision.delta {
                    &["mesh.peer".to_owned()][..]
                } else {
                    &corpus.granted_scopes
                };
                assert_eq!(scopes, expected, "{}", decision.name);
            }
            (Err(VerifierError::NoLiveChainPublication), "no-live-publication")
            | (Err(VerifierError::ChainPublicationMismatch { .. }), "publication-mismatch")
            | (
                Err(VerifierError::ChainPublicationFetch {
                    source: DiscoveryError::PublicationUnavailable { .. },
                    ..
                }),
                "publication-unavailable",
            )
            | (
                Err(VerifierError::StatusBucket(StatusListBucketError::Expired { .. })),
                "status-expired",
            )
            | (Err(VerifierError::Revoked { .. }), "revoked-member")
            | (Err(VerifierError::ChainRevoked { hop: 0, .. }), "revoked-link-0")
            | (Err(VerifierError::ChainRevoked { hop: 1, .. }), "revoked-link-1")
            | (Err(VerifierError::ChainRevoked { hop: 2, .. }), "revoked-link-2")
            | (Err(VerifierError::FederationGroupRevoked { .. }), "revoked-group")
            | (Err(VerifierError::DeltaRevoked { .. }), "revoked-delta")
            | (
                Err(
                    VerifierError::StatusFetch(StatusError::Rollback(_))
                    | VerifierError::ChainStatusFetch {
                        source: StatusError::Rollback(_),
                        ..
                    }
                    | VerifierError::FederationGroupStatusFetch {
                        source: StatusError::Rollback(_),
                        ..
                    }
                    | VerifierError::DeltaStatusFetch {
                        source: StatusError::Rollback(_),
                        ..
                    },
                ),
                "status-rollback",
            ) => {}
            _ => panic!("{} expected {}: {actual:?}", decision.name, decision.want),
        }
        assert_eq!(
            step.lock().unwrap().pulls,
            decision.pulls,
            "{}",
            decision.name
        );
    }
}

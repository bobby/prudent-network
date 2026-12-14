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
        ChainLink, InMemoryRawStatusProvider, SignedStatusProvider, StatusHistory, TrustedRoot,
        Verifier, VerifierError, VerifierInput,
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
}

struct FixturePublicationSource {
    issuers: [DidUri; 3],
    published: [XSiteTrustBundle; 3],
    empty: [XSiteTrustBundle; 3],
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
    let pins = keys
        .iter()
        .map(|(did, keys)| {
            (
                did.clone(),
                VerifyingKey::from_bytes(&keys.ed25519).unwrap(),
            )
        })
        .collect();
    let source = InMemoryRawStatusProvider::new();
    for i in 0..5 {
        let wire = read(&format!("status-{i}.cose"));
        let envelope = Ed25519Envelope::decode(&wire).unwrap();
        let bucket = StatusListBucket::decode_payload(&envelope.payload).unwrap();
        assert_eq!(bucket.encode_payload(), envelope.payload);
        assert_eq!(envelope.encode().unwrap(), wire);
        source.insert(bucket.bucket_url, envelope);
    }
    let verifier = Verifier::new(
        vec![TrustedRoot {
            site: anchor.clone(),
            root_pubkeys: keys[&anchor].clone(),
        }],
        Arc::new(SignedStatusProvider::new(
            source,
            StatusHistory::in_memory(pins),
        )),
        checkpoints,
        pin.id(),
    );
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
    let fetcher = FixturePublicationSource {
        issuers: [
            anchor,
            DidUri::new("did:web:b.example").unwrap(),
            DidUri::new("did:web:c.example").unwrap(),
        ],
        published: std::array::from_fn(|i| bundle(&format!("published-{i}.cbor"))),
        empty: std::array::from_fn(|i| bundle(&format!("empty-{i}.cbor"))),
        step: step.clone(),
    };
    let cache = PublicationCache::new(fetcher, corpus.publication_age_ms).unwrap();
    for decision in corpus.decisions {
        *step.lock().unwrap() = NetworkStep {
            unavailable: decision.unavailable,
            omitted: decision.omitted,
            pulls: Vec::new(),
        };
        let mut input = input.clone();
        input.time = FixedClock::new(corpus.now_ms + decision.offset_ms).decision();
        let actual = verifier.verify_with_cached_publication(input, &cache).await;
        match (&actual, decision.want.as_str()) {
            (Ok(member), "allow") => {
                assert_eq!(member.claim.issuer.as_str(), corpus.issuer);
                assert_eq!(
                    member.valid_until(),
                    corpus.now_ms + corpus.status_validity_ms
                );
                let mut scopes: Vec<_> = member
                    .effective_capabilities
                    .as_slice()
                    .iter()
                    .map(Scope::as_string)
                    .collect();
                scopes.sort();
                assert_eq!(scopes, corpus.granted_scopes, "{}", decision.name);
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

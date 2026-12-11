//! Synthetic federation fixture shared by carrier integration tests and vectors.
//! Uses production issuance, signed status verification and content-log model.
#![allow(dead_code)]
#[path = "../../../prudent-admission/tests/support/content.rs"]
mod content_log;
use prudent_admission::{
    issuer::federation_group::{build_federation_group, FederationGroupIssuanceInput},
    transparency::{LogId, MemorySTHCache, STHCache, SignedCheckpoint},
    verifier::{InMemoryRawStatusProvider, SignedStatusProvider, TrustedRoot, Verifier},
};
use prudent_core::{
    capability::ScopeSet,
    codec::{cose::HybridEnvelope44, cose_sign1::Ed25519Envelope, CosePurpose},
    credentials::{DidUri, MemberVC, StatusListRef, XSiteTC},
    identity::{derive_keyset_from_seed, KeySetBytes, SecretKeyBundle},
    status_list::StatusListBucket,
    transparency::LoggedEnvelope44,
};
use std::{collections::HashMap, io::Write as _, sync::Arc};
pub const NOW: u64 = 1_750_000_000_000;
const LOG: LogId = LogId([0x97; 32]);
const GROUP_URL: &str = "https://a.example/group-status/0.cbor";
pub struct Party {
    pub did: DidUri,
    pub keys: KeySetBytes,
    pub secrets: SecretKeyBundle,
}
impl Party {
    fn new(seed: u8, name: &str) -> Self {
        let (keys, secrets) = derive_keyset_from_seed([seed; 32]);
        Self {
            did: DidUri::new(format!("did:web:{name}.example")).unwrap(),
            keys: (&keys).into(),
            secrets,
        }
    }
    pub fn logged(&self, payload: Vec<u8>, purpose: CosePurpose) -> LoggedEnvelope44 {
        let env =
            HybridEnvelope44::sign(payload, purpose, &self.secrets.ed25519, &self.secrets.mldsa)
                .unwrap();
        content_log::logged(env, purpose, &self.keys, LOG)
    }
}
pub struct World {
    pub sites: [Party; 4],
    pub remote: Party,
    pub local: Party,
    pub member: LoggedEnvelope44,
    pub local_member: LoggedEnvelope44,
    pub chain: Vec<LoggedEnvelope44>,
    pub groups: Vec<LoggedEnvelope44>,
    pub verifier: Arc<Verifier>,
    pub provider: Arc<SignedStatusProvider<InMemoryRawStatusProvider>>,
    raw: InMemoryRawStatusProvider,
}
impl World {
    pub fn new() -> Self {
        let sites = [
            Party::new(0x91, "a"),
            Party::new(0x92, "b"),
            Party::new(0x93, "c"),
            Party::new(0x96, "d"),
        ];
        let remote = Party::new(0x94, "remote");
        let local = Party::new(0x95, "local");
        let caps = ScopeSet::from_strings(["mesh.peer", "mesh.bootstrap"]).unwrap();
        let member = |issuer: &Party, subject: &Party, id: u8| {
            issuer.logged(
                MemberVC {
                    vc_id: [id; 16],
                    issuer: issuer.did.clone(),
                    subject_pubkey_thumbprint: subject.keys.thumbprint().unwrap(),
                    subject_keys: subject.keys.clone(),
                    capabilities: caps.clone(),
                    valid_from: NOW - 1000,
                    valid_until: NOW + 86_400_000,
                    status_list_ref: StatusListRef::new(
                        format!(
                            "https://{}.example/status/0.cbor",
                            if id == 1 { "d" } else { "a" }
                        ),
                        0,
                        1,
                    )
                    .unwrap(),
                }
                .encode_payload(),
                CosePurpose::MemberVc,
            )
        };
        let mut remote_member = member(&sites[3], &remote, 1);
        let mut local_member = member(&sites[0], &local, 2);
        let mut chain: Vec<_> = (0..3)
            .map(|hop| {
                sites[hop].logged(
                    XSiteTC {
                        tc_id: [hop as u8 + 3; 16],
                        issuer: sites[hop].did.clone(),
                        subject: sites[hop + 1].did.clone(),
                        subject_root_pubkeys: sites[hop + 1].keys.clone(),
                        recognised_capabilities: caps.clone(),
                        valid_from: NOW - 1000,
                        valid_until: NOW + 86_400_000,
                        status_list_ref: StatusListRef::new(
                            format!("https://{}.example/status/0.cbor", ["a", "b", "c"][hop]),
                            0,
                            2,
                        )
                        .unwrap(),
                    }
                    .encode_payload(),
                    CosePurpose::XSiteTrust,
                )
            })
            .collect();
        let group = build_federation_group(
            FederationGroupIssuanceInput {
                group_id: [0x97; 16],
                admin_did: sites[0].did.clone(),
                member_sites: sites.iter().map(|s| s.did.clone()).collect(),
                unified_capabilities: caps,
                valid_from: NOW - 1000,
                valid_until: NOW + 86_400_000,
                status_list_ref: StatusListRef::new(GROUP_URL, 0, 7).unwrap(),
            },
            &sites[0].secrets,
        )
        .unwrap();
        let mut groups = vec![content_log::logged(
            group.envelope,
            CosePurpose::FederationGroup,
            &sites[0].keys,
            LOG,
        )];
        let mut entries = vec![&mut remote_member, &mut local_member];
        entries.extend(chain.iter_mut());
        entries.extend(groups.iter_mut());
        let checkpoint = content_log::checkpoint(&mut entries);
        let cache = Arc::new(MemorySTHCache::new());
        cache
            .advance(
                &LOG,
                SignedCheckpoint {
                    origin: "test-model".into(),
                    tree_size: checkpoint.tree_size,
                    root_hash: checkpoint.root_hash,
                    note_bytes: vec![],
                    observed_at: NOW / 1000,
                },
            )
            .unwrap();
        let raw = InMemoryRawStatusProvider::new();
        let keys: HashMap<_, _> = sites
            .iter()
            .map(|s| (s.did.clone(), s.secrets.ed25519.verifying_key()))
            .collect();
        let provider = Arc::new(SignedStatusProvider::new(
            raw.clone(),
            prudent_admission::verifier::StatusHistory::in_memory(keys),
        ));
        let verifier = Arc::new(Verifier::new(
            vec![TrustedRoot {
                site: sites[0].did.clone(),
                root_pubkeys: sites[0].keys.clone(),
            }],
            provider.clone(),
            cache,
            LOG,
        ));
        let world = Self {
            sites,
            remote,
            local,
            member: remote_member,
            local_member,
            chain,
            groups,
            verifier,
            provider,
            raw,
        };
        for (i, name) in ["a", "b", "c", "d"].iter().enumerate() {
            world.status(&format!("https://{name}.example/status/0.cbor"), i, None);
        }
        world.status(GROUP_URL, 0, None);
        world
    }
    fn status(&self, url: &str, site: usize, revoked: Option<usize>) {
        let mut bits = [0u8; 4];
        if let Some(i) = revoked {
            bits[i / 8] |= 1 << (7 - i % 8);
        }
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&bits).unwrap();
        let bucket = StatusListBucket {
            bucket: 0,
            bucket_url: url.to_string(),
            issuer_did: self.sites[site].did.clone(),
            size: 32,
            frozen: false,
            issued_at: NOW,
            valid_until: (NOW) + prudent_core::status_list::MAX_BUCKET_VALIDITY_MS,
            generation: u64::from(revoked.is_some()),
            bitstring: gz.finish().unwrap(),
        };
        let envelope = Ed25519Envelope::sign(
            bucket.encode_payload(),
            CosePurpose::StatusBucket,
            &self.sites[site].secrets.ed25519,
        )
        .unwrap();
        self.raw.insert(url, envelope);
    }
    pub fn revoke_link(&self, hop: usize) {
        let link = XSiteTC::decode_payload(&self.chain[hop].envelope.payload).unwrap();
        self.status(&link.status_list_ref.bucket_url, hop, Some(2));
    }

    pub fn remove_remote_member_status(&self) {
        self.raw.remove("https://d.example/status/0.cbor").unwrap();
    }

    pub fn revoke_group(&self) {
        self.status(GROUP_URL, 0, Some(7));
    }
}

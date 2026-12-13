//! Synthetic, deterministic issuer for the isolated Nebula receiver drill.
//! The signed membership and status decisions run through production APIs.
//! The checkpoint is an explicit test-model trust anchor, never a deployed log.
#![cfg_attr(not(unix), allow(dead_code, unused_imports))]

#[path = "../tests/support/content.rs"]
mod content_log;

use std::{collections::HashMap, fs, io::Write as _, path::Path, sync::Arc};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use flate2::{write::GzEncoder, Compression};
use prudent_admission::{
    agents::{
        nebula::{NebulaAgent, NebulaAgentConfig},
        Agent, PollerConfig, RevocationPoller,
    },
    transparency::{LogId, MemorySTHCache, STHCache, SignedCheckpoint},
    verifier::{
        ChainLink, InMemoryRawStatusProvider, SignedStatusProvider, StatusHistory, TrustedRoot,
        Verifier, VerifierError, VerifierInput,
    },
};
use prudent_core::{
    capability::{Scope, ScopeSet},
    clock::FixedClock,
    codec::{cose::HybridEnvelope44, cose_sign1::Ed25519Envelope, CosePurpose},
    credentials::{DidUri, MemberVC, StatusListRef, XSiteTC},
    identity::{derive_keyset_from_seed, KeySetBytes, KeySetTyped, SecretKeyBundle},
    status_list::StatusListBucket,
    transparency::LoggedEnvelope44,
};
use zeroize::Zeroizing;

const LOG_ID: LogId = LogId([0x61; 32]);
const FIXTURE_VALIDITY_MS: u64 = 3_600_000;
const SHORT_STATUS_VALIDITY_MS: u64 = 25_000;

#[cfg(unix)]
enum Scenario {
    Initial,
    Withdraw(u64),
    StatusExpiry,
    Replacement,
}

struct Site {
    did: DidUri,
    public: KeySetTyped,
    keys: SecretKeyBundle,
    bucket_url: String,
}

impl Site {
    fn new(name: &str, seed: u8) -> Self {
        let (public, keys) = derive_keyset_from_seed([seed; 32]);
        Self {
            did: DidUri::new(format!("did:web:{name}.example")).expect("fixture issuer"),
            public,
            keys,
            bucket_url: format!("https://{name}.example/status/0.cbor"),
        }
    }

    fn root(&self) -> TrustedRoot {
        TrustedRoot {
            site: self.did.clone(),
            root_pubkeys: KeySetBytes::from(&self.public),
        }
    }

    fn sign(&self, purpose: CosePurpose, payload: Vec<u8>) -> LoggedEnvelope44 {
        let envelope =
            HybridEnvelope44::sign(payload, purpose, &self.keys.ed25519, &self.keys.mldsa)
                .expect("sign fixture claim");
        content_log::logged(envelope, purpose, &KeySetBytes::from(&self.public), LOG_ID)
    }

    fn trusts_peer_scope(&self, partner: &Site, id: u8, now: u64) -> ChainLink {
        let claim = XSiteTC {
            tc_id: [id; 16],
            issuer: self.did.clone(),
            subject: partner.did.clone(),
            subject_root_pubkeys: KeySetBytes::from(&partner.public),
            recognised_capabilities: ScopeSet::from_strings(["mesh.peer"]).expect("fixture scope"),
            valid_from: now,
            valid_until: now + FIXTURE_VALIDITY_MS,
            status_list_ref: StatusListRef::new(self.bucket_url.clone(), 0, 1)
                .expect("fixture delegation bucket reference"),
        };
        ChainLink::new(self.sign(CosePurpose::XSiteTrust, claim.encode_payload()))
    }
}

fn publish(
    raw: &InMemoryRawStatusProvider,
    issuer: &Site,
    now: u64,
    valid_until: u64,
    generation: u64,
    bits: u8,
) {
    let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
    gzip.write_all(&[bits]).expect("fixture gzip input");
    let bucket = StatusListBucket {
        bucket: 0,
        bucket_url: issuer.bucket_url.clone(),
        issuer_did: issuer.did.clone(),
        size: 8,
        frozen: false,
        issued_at: now,
        valid_until,
        generation,
        bitstring: gzip.finish().expect("fixture gzip output"),
    };
    let signed = Ed25519Envelope::sign(
        bucket.encode_payload(),
        CosePurpose::StatusBucket,
        &issuer.keys.ed25519,
    )
    .expect("sign fixture status");
    raw.insert(&issuer.bucket_url, signed);
}

#[cfg(unix)]
fn write_host_key(path: &Path, keys: &SecretKeyBundle) {
    use std::os::unix::fs::OpenOptionsExt;
    let encoded = Zeroizing::new(STANDARD.encode(keys.x25519.as_bytes()));
    let mut key_file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .expect("create fixture host key");
    writeln!(
        key_file,
        "-----BEGIN NEBULA X25519 PRIVATE KEY-----\n{}\n-----END NEBULA X25519 PRIVATE KEY-----",
        *encoded
    )
    .expect("write fixture key");
}

#[cfg(unix)]
fn run(directory: &Path, now: u64, scenario: Scenario) {
    let home = Site::new("nebula-home", 0x41);
    let partner = Site::new("nebula-partner", 0x44);
    let outside = Site::new("nebula-outside", 0x45);
    let issuers = [&partner, &home, &outside];
    let expiry_trial = matches!(scenario, Scenario::StatusExpiry);
    let partner_member_seed = if expiry_trial { 0x48 } else { 0x42 };
    let replacement_trial = matches!(scenario, Scenario::Replacement);
    let mut members = vec![
        derive_keyset_from_seed([partner_member_seed; 32]),
        derive_keyset_from_seed([0x43; 32]),
        derive_keyset_from_seed([0x46; 32]),
    ];
    if replacement_trial {
        members.push(derive_keyset_from_seed([0x49; 32]));
    }
    let raw = InMemoryRawStatusProvider::new();
    let claim_deadline = now + FIXTURE_VALIDITY_MS;
    let partner_status_deadline = if expiry_trial {
        now + SHORT_STATUS_VALIDITY_MS
    } else {
        claim_deadline
    };
    for issuer in issuers {
        let deadline = if issuer.did == partner.did {
            partner_status_deadline
        } else {
            claim_deadline
        };
        let (generation, revocations) = if replacement_trial && issuer.did == partner.did {
            (2, 0x80)
        } else {
            (1, 0)
        };
        publish(&raw, issuer, now, deadline, generation, revocations);
    }
    let status = Arc::new(SignedStatusProvider::new(
        raw.clone(),
        StatusHistory::in_memory(
            issuers
                .iter()
                .map(|issuer| (issuer.did.clone(), issuer.public.ed25519))
                .collect::<HashMap<_, _>>(),
        ),
    ));
    let mut evidence = Vec::new();
    for (index, (member, _)) in members.iter().enumerate() {
        let issuer = issuers.get(index).copied().unwrap_or(&partner);
        let status_index = if index == issuers.len() { 2 } else { 0 };
        let claim = MemberVC {
            vc_id: [index as u8 + 1; 16],
            issuer: issuer.did.clone(),
            subject_pubkey_thumbprint: member.thumbprint(),
            subject_keys: KeySetBytes::from(member),
            capabilities: ScopeSet::from_strings(["mesh.peer", "audit.read"])
                .expect("fixture scopes"),
            valid_from: now,
            valid_until: now + FIXTURE_VALIDITY_MS,
            status_list_ref: StatusListRef::new(issuer.bucket_url.clone(), 0, status_index)
                .expect("fixture bucket reference"),
        };
        evidence.push(issuer.sign(CosePurpose::MemberVc, claim.encode_payload()));
    }
    let mut links = [
        home.trusts_peer_scope(&partner, 10, now),
        partner.trusts_peer_scope(&home, 11, now),
    ];
    let checkpoint = content_log::checkpoint(
        &mut evidence
            .iter_mut()
            .chain(links.iter_mut().map(|link| &mut link.envelope))
            .collect::<Vec<_>>(),
    );
    let isolated_status_failure;
    let history = Arc::new(MemorySTHCache::new());
    history
        .advance(
            &LOG_ID,
            SignedCheckpoint {
                origin: "nebula-fixture-model".to_owned(),
                tree_size: checkpoint.tree_size,
                root_hash: checkpoint.root_hash,
                note_bytes: vec![],
                observed_at: now / 1000,
            },
        )
        .expect("warm model checkpoint");
    let home_verifier = Verifier::new(vec![home.root()], status.clone(), history.clone(), LOG_ID);
    let partner_verifier = Verifier::new(
        vec![partner.root()],
        status.clone(),
        history.clone(),
        LOG_ID,
    );
    let outside_verifier = Verifier::new(vec![outside.root()], status.clone(), history, LOG_ID);
    let clock = FixedClock::new(now);
    let input = |index: usize, scope: &str, link: Option<&ChainLink>| {
        let mut input = VerifierInput::new(
            evidence[index].clone(),
            Scope::admission(scope).expect("fixture scope"),
            clock.decision(),
        );
        input.evidence.chain.extend(link.cloned());
        input
    };
    assert!(matches!(
        home_verifier.verify(input(0, "mesh.peer", None)),
        Err(VerifierError::ChainBreak(_))
    ));
    assert!(matches!(
        home_verifier.verify(input(2, "mesh.peer", None)),
        Err(VerifierError::ChainBreak(_))
    ));
    assert!(matches!(
        home_verifier.verify(input(2, "mesh.peer", Some(&links[0]))),
        Err(VerifierError::ChainBreak(_))
    ));
    outside_verifier
        .verify(input(2, "mesh.peer", None))
        .expect("third-Site member is valid at its own Site");
    partner_verifier
        .verify(input(1, "mesh.peer", Some(&links[1])))
        .expect("reverse Site delegation admits the home member");
    let (poller, _receiver) =
        RevocationPoller::new(status, PollerConfig::default(), Arc::new(clock.clone()));
    let verify = |index: usize| {
        let link = (index == 0 || index == issuers.len()).then_some(&links[0]);
        home_verifier.verify(input(index, "mesh.peer", link))
    };
    let admitted_partner = if replacement_trial {
        assert!(matches!(verify(0), Err(VerifierError::Revoked { .. })));
        issuers.len()
    } else {
        0
    };
    assert!(matches!(
        home_verifier.verify(input(admitted_partner, "audit.read", Some(&links[0]))),
        Err(VerifierError::CapabilityNotGranted(_))
    ));
    for index in [admitted_partner, 1] {
        let verified = verify(index).expect("fixture member admitted");
        poller
            .register_verified_member(&verified)
            .expect("register verified fixture member");
    }
    let output_dir = directory.join("markers");
    let agent = NebulaAgent::new(NebulaAgentConfig::new(&output_dir));
    let output = agent
        .apply_state(
            &poller
                .tick(clock.decision())
                .expect("current signed status"),
        )
        .expect("project active fixtures");
    assert_eq!(output.manifests.len(), 2);
    if expiry_trial {
        let subject =
            prudent_admission::agents::nebula::thumbprint_to_hex(&members[0].0.thumbprint());
        let projected = output
            .manifests
            .iter()
            .find(|manifest| manifest.name == subject)
            .expect("projected member with short status deadline");
        assert_eq!(projected.not_after_ms, partner_status_deadline);
        let retained = output
            .manifests
            .iter()
            .find(|manifest| manifest.name != subject)
            .expect("unaffected home member");
        assert!(retained.not_after_ms > partner_status_deadline);
        write_host_key(&directory.join("expiry.key"), &members[0].1);
        println!(
            "{}",
            serde_json::json!({
                "subject": subject,
                "status_deadline_ms": partner_status_deadline,
                "credential_deadline_ms": claim_deadline,
            })
        );
        return;
    }
    if replacement_trial {
        let (keys, secret) = &members[admitted_partner];
        let subject = prudent_admission::agents::nebula::thumbprint_to_hex(&keys.thumbprint());
        let old_subject =
            prudent_admission::agents::nebula::thumbprint_to_hex(&members[0].0.thumbprint());
        assert!(output
            .manifests
            .iter()
            .any(|manifest| manifest.name == subject));
        assert!(output
            .manifests
            .iter()
            .all(|manifest| manifest.name != old_subject));
        write_host_key(&directory.join("replacement.key"), secret);
        println!(
            "{}",
            serde_json::json!({
                "subject": subject,
                "revoked_subject": old_subject,
            })
        );
        return;
    }
    if let Scenario::Withdraw(updated) = scenario {
        assert!(updated > now && updated < claim_deadline);
        clock.set(updated);
        publish(
            &raw,
            &partner,
            updated,
            updated + FIXTURE_VALIDITY_MS,
            2,
            0x80,
        );
        assert!(matches!(verify(0), Err(VerifierError::Revoked { .. })));
        verify(1).expect("retained member still admitted");
        let retained_name =
            prudent_admission::agents::nebula::thumbprint_to_hex(&members[1].0.thumbprint());
        let retained_manifest = output_dir.join(format!("{retained_name}.yaml"));
        let last_good = fs::read(&retained_manifest).expect("prior issuance artifact");
        assert!(raw.remove(&home.bucket_url).is_some());
        assert!(poller.tick(clock.decision()).is_err());
        let withdrawals = poller
            .confirmed_withdrawals(clock.decision())
            .expect("confirmed revocations remain available during partial source loss");
        assert_eq!(withdrawals.unavailable_buckets, 1);
        assert_eq!(withdrawals.invalid_references, 0);
        let removals = agent
            .apply_confirmed_withdrawals(&withdrawals)
            .expect("project confirmed withdrawals");
        assert_eq!(removals.len(), 1);
        assert_eq!(
            removals[0].name,
            prudent_admission::agents::nebula::thumbprint_to_hex(&members[0].0.thumbprint())
        );
        assert_eq!(fs::read(&retained_manifest).unwrap(), last_good);
        isolated_status_failure = true;
    } else {
        write_host_key(&directory.join("removed.key"), &members[0].1);
        write_host_key(&directory.join("retained.key"), &members[1].1);
        isolated_status_failure = false;
    }
    println!(
        "{}",
        serde_json::json!({
            "removed": prudent_admission::agents::nebula::thumbprint_to_hex(&members[0].0.thumbprint()),
            "retained": prudent_admission::agents::nebula::thumbprint_to_hex(&members[1].0.thumbprint()),
            "marker_dir": output_dir,
            "federated_admission": true,
            "isolated_status_failure": isolated_status_failure,
        })
    );
}

#[cfg(unix)]
fn scope_lab_artifacts(directory: &Path) {
    // The lab authority uses the generic adapter projection. Its synthetic
    // manifests and marker files go to one explicitly scoped pilot inventory.
    for entry in fs::read_dir(directory.join("markers")).expect("list lab artifacts") {
        let path = entry.expect("read lab artifact entry").path();
        if path.extension().and_then(|extension| extension.to_str()) == Some("yaml") {
            let mut artifact: serde_json::Value =
                serde_saphyr::from_str(&fs::read_to_string(&path).expect("read lab artifact"))
                    .expect("decode lab artifact");
            artifact["deployment"] = "21".repeat(32).into();
            fs::write(
                path,
                serde_json::to_vec(&artifact).expect("encode lab artifact"),
            )
            .expect("save lab deployment scope");
        }
    }
}

#[cfg(unix)]
fn main() {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let parse_ms = |value: &std::ffi::OsStr| {
        value
            .to_str()
            .expect("numeric time")
            .parse()
            .expect("numeric time")
    };
    match args.as_slice() {
        [command, output, start] if command == "initial" => {
            run(Path::new(output), parse_ms(start), Scenario::Initial);
        }
        [command, output, start, withdrawn] if command == "withdraw" => {
            run(
                Path::new(output),
                parse_ms(start),
                Scenario::Withdraw(parse_ms(withdrawn)),
            );
        }
        [command, output, start] if command == "status-expiry" => {
            run(Path::new(output), parse_ms(start), Scenario::StatusExpiry);
        }
        [command, output, start] if command == "replacement" => {
            run(Path::new(output), parse_ms(start), Scenario::Replacement);
        }
        _ => panic!("expected initial/status-expiry/replacement OUTPUT START_MS or withdraw OUTPUT START_MS WITHDRAWAL_MS"),
    }
    scope_lab_artifacts(Path::new(&args[1]));
}

#[cfg(not(unix))]
fn main() {
    panic!("the Nebula lab authority requires Unix file permissions");
}

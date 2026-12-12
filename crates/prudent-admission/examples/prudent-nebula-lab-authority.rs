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
        Agent, MemberView, PollerConfig, RevocationPoller,
    },
    transparency::{LogId, MemorySTHCache, STHCache, SignedCheckpoint},
    verifier::{
        InMemoryRawStatusProvider, SignedStatusProvider, StatusHistory, TrustedRoot, Verifier,
        VerifierError, VerifierInput,
    },
};
use prudent_core::{
    capability::{Scope, ScopeSet},
    clock::FixedClock,
    codec::{cose::HybridEnvelope44, cose_sign1::Ed25519Envelope, CosePurpose},
    credentials::{DidUri, MemberVC, StatusListRef},
    identity::{derive_keyset_from_seed, KeySetBytes, SecretKeyBundle},
    status_list::StatusListBucket,
};
use zeroize::Zeroizing;

const BUCKET_URL: &str = "https://nebula-fixture.example/status/0.cbor";
const LOG_ID: LogId = LogId([0x61; 32]);

fn publish(
    raw: &InMemoryRawStatusProvider,
    issuer: &DidUri,
    keys: &SecretKeyBundle,
    now: u64,
    generation: u64,
    bits: u8,
) {
    let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
    gzip.write_all(&[bits]).expect("fixture gzip input");
    let bucket = StatusListBucket {
        bucket: 0,
        bucket_url: BUCKET_URL.into(),
        issuer_did: issuer.clone(),
        size: 8,
        frozen: false,
        issued_at: now,
        valid_until: now + 3_600_000,
        generation,
        bitstring: gzip.finish().expect("fixture gzip output"),
    };
    let signed = Ed25519Envelope::sign(
        bucket.encode_payload(),
        CosePurpose::StatusBucket,
        &keys.ed25519,
    )
    .expect("sign fixture status");
    raw.insert(BUCKET_URL, signed);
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
fn run(directory: &Path, now: u64, withdrawal_at: Option<u64>) {
    let issuer = DidUri::new("did:web:nebula-fixture.example").expect("fixture issuer");
    let (issuer_public, issuer_keys) = derive_keyset_from_seed([0x41; 32]);
    let issuer_public_bytes = KeySetBytes::from(&issuer_public);
    let members = [
        derive_keyset_from_seed([0x42; 32]),
        derive_keyset_from_seed([0x43; 32]),
    ];
    let raw = InMemoryRawStatusProvider::new();
    publish(&raw, &issuer, &issuer_keys, now, 1, 0);
    let status = Arc::new(SignedStatusProvider::new(
        raw.clone(),
        StatusHistory::in_memory(HashMap::from([(issuer.clone(), issuer_public.ed25519)])),
    ));
    let mut evidence = Vec::new();
    for (index, (member, _)) in members.iter().enumerate() {
        let claim = MemberVC {
            vc_id: [index as u8 + 1; 16],
            issuer: issuer.clone(),
            subject_pubkey_thumbprint: member.thumbprint(),
            subject_keys: KeySetBytes::from(member),
            capabilities: ScopeSet::from_strings(["mesh.peer"]).expect("fixture scopes"),
            valid_from: now,
            valid_until: now + 3_600_000,
            status_list_ref: StatusListRef::new(BUCKET_URL.to_owned(), 0, index as u32)
                .expect("fixture bucket reference"),
        };
        let envelope = HybridEnvelope44::sign(
            claim.encode_payload(),
            CosePurpose::MemberVc,
            &issuer_keys.ed25519,
            &issuer_keys.mldsa,
        )
        .expect("sign fixture credential");
        evidence.push(content_log::logged(
            envelope,
            CosePurpose::MemberVc,
            &issuer_public_bytes,
            LOG_ID,
        ));
    }
    let checkpoint = content_log::checkpoint(&mut evidence.iter_mut().collect::<Vec<_>>());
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
    let verifier = Verifier::new(
        vec![TrustedRoot {
            site: issuer.clone(),
            root_pubkeys: issuer_public_bytes,
        }],
        status.clone(),
        history,
        LOG_ID,
    );
    let clock = FixedClock::new(now);
    let (poller, _receiver) =
        RevocationPoller::new(status, PollerConfig::default(), Arc::new(clock.clone()));
    let verify = |index: usize| {
        verifier.verify(VerifierInput::new(
            evidence[index].clone(),
            Scope::Admission("mesh.peer".to_owned()),
            clock.decision(),
        ))
    };
    for index in 0..members.len() {
        let verified = verify(index).expect("fixture member admitted");
        let valid_until = verified.valid_until();
        let claim = verified.claim;
        poller
            .register_member(MemberView {
                vc_id: claim.vc_id,
                issuer: verified.issuer,
                subject_pubkey_thumbprint: claim.subject_pubkey_thumbprint,
                subject_keys: claim.subject_keys,
                capabilities: verified.effective_capabilities,
                valid_until,
                status_list_ref: claim.status_list_ref,
            })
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
    if let Some(updated) = withdrawal_at {
        assert!(updated > now && updated < now + 3_600_000);
        clock.set(updated);
        publish(&raw, &issuer, &issuer_keys, updated, 2, 0x80);
        assert!(matches!(verify(0), Err(VerifierError::Revoked { .. })));
        verify(1).expect("retained member still admitted");
        let output = agent
            .apply_state(
                &poller
                    .tick(clock.decision())
                    .expect("updated signed status"),
            )
            .expect("project withdrawal");
        assert_eq!(output.manifests.len(), 1);
        assert_eq!(output.removals.len(), 1);
        assert_eq!(
            output.removals[0].name,
            prudent_admission::agents::nebula::thumbprint_to_hex(&members[0].0.thumbprint())
        );
    } else {
        write_host_key(&directory.join("removed.key"), &members[0].1);
        write_host_key(&directory.join("retained.key"), &members[1].1);
    }
    println!(
        "{}",
        serde_json::json!({
            "removed": prudent_admission::agents::nebula::thumbprint_to_hex(&members[0].0.thumbprint()),
            "retained": prudent_admission::agents::nebula::thumbprint_to_hex(&members[1].0.thumbprint()),
            "marker_dir": output_dir,
        })
    );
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
            run(Path::new(output), parse_ms(start), None);
        }
        [command, output, start, withdrawn] if command == "withdraw" => {
            run(
                Path::new(output),
                parse_ms(start),
                Some(parse_ms(withdrawn)),
            );
        }
        _ => panic!("expected initial OUTPUT START_MS or withdraw OUTPUT START_MS WITHDRAWAL_MS"),
    }
}

#[cfg(not(unix))]
fn main() {
    panic!("the Nebula lab authority requires Unix file permissions");
}

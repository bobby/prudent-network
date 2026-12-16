//! A synthetic authority for the native kernel-TUN application drill.
//! Public deterministic keys must never be used by a deployed network.
#![cfg_attr(not(unix), allow(dead_code, unused_imports))]

#[path = "../../prudent-admission/tests/support/content.rs"]
mod content_log;

use std::{fs, io::Write as _, path::Path};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use flate2::{write::GzEncoder, Compression};
use prudent_admission::{
    transparency::PinnedContentLog,
    verifier::{AdmissionSnapshot, SnapshotBucket, ADMISSION_SNAPSHOT_VERSION},
};
use prudent_core::{
    capability::ScopeSet,
    codec::{cose::HybridEnvelope44, cose_sign1::Ed25519Envelope, CosePurpose},
    credentials::{AdmissionAudience, DidUri, MemberVC, StatusListRef},
    identity::{derive_keyset_from_seed, write_keyset, KeySetBytes, SecretKeyBundle},
    status_list::StatusListBucket,
    transparency::CheckpointRef,
};
use prudent_mesh::trust::SiteRootPubkey;

const BUCKET_URL: &str = "https://native-fixture.example/status/0.cbor";
const HTTPS_BUCKET_URL: &str = "https://192.0.2.4:5444/status/0.cbor";
const ORIGIN: &str = "native-fixture.example/log";
const LIFETIME_MS: u64 = 3_600_000;

const SHORT_STATUS_LIFETIME_MS: u64 = 150_000;

#[derive(Clone, Copy)]
enum Publication {
    Initial,
    Expiring,
    Recovery(u64),
    Withdrawal(u64),
}

impl Publication {
    fn valid_until(self, start: u64) -> u64 {
        start
            + if matches!(self, Self::Expiring) {
                SHORT_STATUS_LIFETIME_MS
            } else {
                LIFETIME_MS
            }
    }
}

fn publish(
    directory: &Path,
    issuer: &DidUri,
    keys: &SecretKeyBundle,
    pin: &PinnedContentLog,
    start: u64,
    publication: Publication,
    https: bool,
) {
    let bucket_url = if https { HTTPS_BUCKET_URL } else { BUCKET_URL };
    let (now, generation, bits) = match publication {
        Publication::Initial | Publication::Expiring => (start, 1, 0),
        Publication::Recovery(now) => (now, 2, 0),
        Publication::Withdrawal(now) => (now, 3, 0x40),
    };
    let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
    gzip.write_all(&[bits]).expect("write status bits");
    let status = StatusListBucket {
        bucket: 0,
        bucket_url: bucket_url.to_owned(),
        issuer_did: issuer.clone(),
        size: 8,
        frozen: false,
        issued_at: now,
        valid_until: publication.valid_until(start),
        generation,
        bitstring: gzip.finish().expect("compress status bits"),
    };
    let envelope = Ed25519Envelope::sign(
        status.encode_payload(),
        CosePurpose::StatusBucket,
        &keys.ed25519,
    )
    .expect("sign status")
    .encode()
    .expect("encode status");
    if https {
        let stage = directory.join("status.next");
        fs::write(&stage, &envelope).expect("stage signed HTTPS status");
        fs::rename(stage, directory.join("status.cose")).expect("publish signed HTTPS status");
        if generation != 1 {
            return;
        }
    }
    let snapshot = AdmissionSnapshot {
        version: ADMISSION_SNAPSHOT_VERSION,
        log_id: pin.id().0,
        captured_at_ms: now,
        buckets: vec![SnapshotBucket {
            url: bucket_url.to_owned(),
            envelope_bytes: envelope,
        }],
    };
    let staging = directory.join("snapshot.next");
    fs::write(&staging, snapshot.encode()).expect("stage signed status snapshot");
    fs::rename(staging, directory.join("snapshot.cbor")).expect("publish signed status snapshot");
}

fn write_checkpoint(path: &Path, signer: &signed_note::Ed25519NoteSigner, head: &CheckpointRef) {
    let body = format!(
        "{ORIGIN}\n{}\n{}\n",
        head.tree_size,
        STANDARD.encode(head.root_hash)
    );
    let mut note = signed_note::Note::new(body.as_bytes(), &[]).expect("model checkpoint");
    note.add_sigs(&[signer]).expect("sign model checkpoint");
    fs::write(path, note.to_bytes()).expect("write model checkpoint");
}

fn prepare(directory: &Path, start: u64, publication: Publication, gateways: bool, https: bool) {
    let bucket_url = if https { HTTPS_BUCKET_URL } else { BUCKET_URL };
    let issuer = DidUri::new("did:web:native-fixture.example").expect("fixture issuer");
    let (issuer_public, issuer_keys) = derive_keyset_from_seed([0x51; 32]);
    let (_, log_keys) = derive_keyset_from_seed([0x52; 32]);
    let name = signed_note::KeyName::new(ORIGIN.into()).expect("fixture checkpoint origin");
    let verifier_key =
        signed_note::new_encoded_ed25519_verifier_key(&name, &log_keys.ed25519.verifying_key());
    let pin = PinnedContentLog::new(ORIGIN.into(), verifier_key.clone()).expect("fixture log pin");
    let audience = AdmissionAudience::new([0x53; 32]).expect("fixture audience");
    let member_context = audience.context(CosePurpose::MemberVc);
    if let Publication::Withdrawal(now) | Publication::Recovery(now) = publication {
        assert!(now > start && now < start + LIFETIME_MS);
        publish(
            directory,
            &issuer,
            &issuer_keys,
            &pin,
            start,
            publication,
            https,
        );
        return;
    }

    let issuer_bytes = KeySetBytes::from(&issuer_public);
    let site_root = SiteRootPubkey::new(issuer.clone(), issuer_bytes.clone());
    fs::write(directory.join("site.cbor"), site_root.encode()).expect("write fixture site pin");
    let mut members = Vec::new();
    let scopes = if gateways {
        ScopeSet::from_strings(["mesh.peer", "mesh.federation"])
    } else {
        ScopeSet::from_strings(["mesh.peer"])
    }
    .expect("fixture scopes");
    for index in 0..if https { 4u8 } else { 3u8 } {
        let (member, secrets) = derive_keyset_from_seed([0x53 + index; 32]);
        let slot = directory.join(format!("node-{}", index + 1));
        if index < 3 {
            fs::create_dir(&slot).expect("new fixture node directory");
            write_keyset(&slot.join("keys"), &secrets).expect("write fixture node PEM keys");
        }
        let claim = MemberVC {
            vc_id: [index + 1; 16],
            issuer: issuer.clone(),
            subject_pubkey_thumbprint: member.thumbprint(),
            subject_keys: KeySetBytes::from(&member),
            capabilities: scopes.clone(),
            valid_from: start,
            valid_until: start + LIFETIME_MS,
            status_list_ref: StatusListRef::new(bucket_url.to_owned(), 0, u32::from(index))
                .expect("fixture status reference"),
        };
        let envelope = HybridEnvelope44::sign(
            claim.encode_payload(),
            member_context,
            &issuer_keys.ed25519,
            &issuer_keys.mldsa,
        )
        .expect("sign fixture member");
        let logged = content_log::logged(envelope, member_context, &issuer_bytes, pin.id());
        members.push((slot, logged));
    }
    let checkpoint = content_log::checkpoint(
        &mut members[..3]
            .iter_mut()
            .map(|(_, logged)| logged)
            .collect::<Vec<_>>(),
    );
    for (slot, logged) in &members[..3] {
        fs::write(
            slot.join("member.cbor"),
            logged.encode().expect("encode logged member"),
        )
        .expect("write logged member");
    }
    let signer = signed_note::Ed25519NoteSigner::new(name, log_keys.ed25519.clone());
    write_checkpoint(&directory.join("checkpoint.note"), &signer, &checkpoint);
    if https {
        let grown = content_log::checkpoint(
            &mut members
                .iter_mut()
                .map(|(_, logged)| logged)
                .collect::<Vec<_>>(),
        );
        write_checkpoint(&directory.join("checkpoint-grown.note"), &signer, &grown);
        // C2SP tile 0/000.p/4 contains four consecutive level-zero hashes.
        let mut tile = Vec::with_capacity(4 * 32);
        for (_, logged) in &members {
            tile.extend(
                logged
                    .expected_leaf(member_context, &issuer_bytes, &pin.id().0)
                    .expect("derive canonical model leaf"),
            );
        }
        fs::write(directory.join("checkpoint-tile.bin"), tile).expect("write partial model tile");
    }
    publish(
        directory,
        &issuer,
        &issuer_keys,
        &pin,
        start,
        publication,
        https,
    );
    println!(
        "{}",
        serde_json::json!({
            "origin": ORIGIN,
            "status_valid_until_ms": publication.valid_until(start),
            "verifier_key": verifier_key,
            "audience": hex::encode(audience.as_bytes()),
        })
    );
}

fn main() {
    let mut arguments: Vec<_> = std::env::args_os().skip(1).collect();
    let https = arguments
        .last()
        .is_some_and(|argument| argument == "--https");
    if https {
        arguments.pop();
    }
    let expiring = arguments
        .last()
        .is_some_and(|argument| argument == "--expiring");
    if expiring {
        assert!(https, "expiry requires HTTPS status");
        arguments.pop();
    }
    let parse_ms = |value: &std::ffi::OsStr| {
        value
            .to_str()
            .expect("numeric timestamp")
            .parse()
            .expect("numeric timestamp")
    };
    match arguments.as_slice() {
        [action, path, start] if action == "initial" || action == "gateways" => {
            prepare(
                Path::new(path),
                parse_ms(start),
                if expiring { Publication::Expiring } else { Publication::Initial },
                action == "gateways",
                https,
            );
        }
        [action, path, start, now] if !expiring && (action == "withdraw" || action == "recover") => {
            let now = parse_ms(now);
            let publication = if action == "recover" {
                assert!(https && now >= parse_ms(start) + SHORT_STATUS_LIFETIME_MS);
                Publication::Recovery(now)
            } else {
                Publication::Withdrawal(now)
            };
            prepare(
                Path::new(path),
                parse_ms(start),
                publication,
                false,
                https,
            );
        }
        _ => panic!(
            "expected initial|gateways OUTPUT START_MS [--expiring] or withdraw|recover OUTPUT START_MS DECISION_MS, optionally followed by --https"
        ),
    }
}

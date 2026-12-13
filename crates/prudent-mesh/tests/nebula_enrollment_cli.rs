//! Project an enrollment through the stock daemon and authenticated sources.
#![cfg(all(feature = "nebula-enrollment", unix, not(madsim)))]

#[path = "../../prudent-admission/tests/support/content.rs"]
mod content;

use std::{fs, io::Write, os::unix::fs::PermissionsExt, process::Command};

use base64::{engine::general_purpose::STANDARD, Engine};
use flate2::{write::GzEncoder, Compression};
use prudent_admission::{
    transparency::{CheckpointHistory, PinnedContentLog},
    verifier::{
        AdmissionSnapshot, SnapshotBucket, StatusHistory, StatusHistoryId,
        ADMISSION_SNAPSHOT_VERSION,
    },
};
use prudent_core::{
    capability::ScopeSet,
    clock::{Clock, SystemClock},
    codec::{cose::HybridEnvelope44, cose_sign1::Ed25519Envelope, CosePurpose},
    credentials::{DidUri, MemberVC, StatusListRef},
    identity::derive_keyset_from_seed,
    status_list::StatusListBucket,
};
use prudent_mesh::trust::{SiteRootPubkey, VcPresentation};

#[test]
fn cli_projects_only_the_witnessed_current_member_and_preserves_status_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let config = root.join("issuer.toml");
    let presentation = root.join("presentation.cbor");
    let output = root.join("manifest.yaml");
    let (issuer_keys, issuer_secrets) = derive_keyset_from_seed([0x31; 32]);
    let (member_keys, _) = derive_keyset_from_seed([0x32; 32]);
    let issuer = DidUri::new("did:web:issuer.example").unwrap();
    let url = "https://issuer.example/status/0";
    let now = SystemClock.now_ms() - 1_000;
    let status_deadline = now + 60_000;
    fs::write(
        root.join("root.cbor"),
        SiteRootPubkey::new(issuer.clone(), (&issuer_keys).into()).encode(),
    )
    .unwrap();
    let claim = MemberVC {
        vc_id: [3; 16],
        issuer: issuer.clone(),
        subject_pubkey_thumbprint: member_keys.thumbprint(),
        subject_keys: (&member_keys).into(),
        capabilities: ScopeSet::from_strings(["mesh.peer"]).unwrap(),
        valid_from: now,
        valid_until: now + 3_600_000,
        status_list_ref: StatusListRef::new(url, 0, 0).unwrap(),
    };
    let name = signed_note::KeyName::new("log.example/prudent".into()).unwrap();
    let verifier_key = signed_note::new_encoded_ed25519_verifier_key(
        &name,
        &issuer_secrets.ed25519.verifying_key(),
    );
    let pin = PinnedContentLog::new(name.to_string(), verifier_key.clone()).unwrap();
    let signer = signed_note::Ed25519NoteSigner::new(name, issuer_secrets.ed25519.clone());
    let logged = content::logged(
        HybridEnvelope44::sign(
            claim.encode_payload(),
            CosePurpose::MemberVc,
            &issuer_secrets.ed25519,
            &issuer_secrets.mldsa,
        )
        .unwrap(),
        CosePurpose::MemberVc,
        &(&issuer_keys).into(),
        pin.id(),
    );
    let checkpoint = &logged.receipt.inclusion.checkpoint;
    let body = format!(
        "log.example/prudent\n{}\n{}\n",
        checkpoint.tree_size,
        STANDARD.encode(checkpoint.root_hash)
    );
    let mut note = signed_note::Note::new(body.as_bytes(), &[]).unwrap();
    note.add_sigs(&[&signer]).unwrap();
    CheckpointHistory::initialize(
        &root.join("checkpoint.sqlite"),
        &pin,
        &note.to_bytes(),
        now / 1000,
    )
    .unwrap();
    let status_id = StatusHistoryId::new([0x41; 32]).unwrap();
    StatusHistory::initialize(&root.join("status.sqlite"), status_id).unwrap();
    fs::write(
        &presentation,
        VcPresentation {
            vc_cbor: logged.encode().unwrap(),
            chain_cbor: vec![],
            federation_groups_cbor: vec![],
        }
        .encode()
        .unwrap(),
    )
    .unwrap();
    fs::write(&config, format!(
        "site_root_pubkey_path='{}'\nbootstrap_list_path='unused.cbor'\nmember_vc_paths=[]\n         admission_snapshot_path='{}'\n[status_history]\npath='{}'\nid='{status_id}'\n         [checkpoint_history]\npath='{}'\norigin='log.example/prudent'\nverifier_key='{verifier_key}'\n",
        root.join("root.cbor").display(), root.join("snapshot.cbor").display(),
        root.join("status.sqlite").display(), root.join("checkpoint.sqlite").display(),
    )).unwrap();
    let write_status = |generation, issued_at, bit| {
        let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
        gzip.write_all(&[bit]).unwrap();
        let bucket = StatusListBucket {
            bucket: 0,
            bucket_url: url.into(),
            issuer_did: issuer.clone(),
            size: 8,
            issued_at,
            valid_until: status_deadline,
            generation,
            frozen: false,
            bitstring: gzip.finish().unwrap(),
        };
        let signed = Ed25519Envelope::sign(
            bucket.encode_payload(),
            CosePurpose::StatusBucket,
            &issuer_secrets.ed25519,
        )
        .unwrap();
        fs::write(
            root.join("snapshot.cbor"),
            AdmissionSnapshot {
                version: ADMISSION_SNAPSHOT_VERSION,
                log_id: pin.id().0,
                captured_at_ms: issued_at,
                buckets: vec![SnapshotBucket {
                    url: url.into(),
                    envelope_bytes: signed.encode().unwrap(),
                }],
            }
            .encode(),
        )
        .unwrap();
    };
    write_status(1, now, 0);
    let invoke = |device| {
        Command::new(env!("CARGO_BIN_EXE_prudent-meshd"))
            .args(["project-nebula-enrollment", "--config"])
            .arg(&config)
            .arg("--presentation")
            .arg(&presentation)
            .arg("--witnessed-device")
            .arg(hex::encode(device))
            .arg("--out")
            .arg(&output)
            .output()
            .unwrap()
    };
    let mut other_device = member_keys.thumbprint().0;
    other_device[31] ^= 1;
    let mismatch = invoke(other_device);
    assert!(!mismatch.status.success() && !output.exists());
    assert!(
        String::from_utf8_lossy(&mismatch.stderr).contains("does not match the witnessed device")
    );

    let result = invoke(member_keys.thumbprint().0);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let manifest_bytes = fs::read(&output).unwrap();
    let manifest: serde_json::Value = serde_json::from_slice(&manifest_bytes).unwrap();
    assert_eq!(manifest["name"], hex::encode(member_keys.thumbprint().0));
    assert_eq!(manifest["groups"], serde_json::json!(["peers"]));
    assert_eq!(
        manifest["host_pubkey_x25519_hex"],
        hex::encode(claim.subject_keys.x25519)
    );
    let deadline = manifest["not_after_ms"].as_u64().unwrap();
    assert!((status_deadline - 999..=status_deadline).contains(&deadline));
    assert_eq!(
        fs::metadata(&output).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(!invoke(member_keys.thumbprint().0).status.success());
    assert_eq!(fs::read(&output).unwrap(), manifest_bytes);

    write_status(2, now + 1, 0x80);
    fs::remove_file(&output).unwrap();
    let revoked = invoke(member_keys.thumbprint().0);
    assert!(!revoked.status.success() && !output.exists());
    assert!(String::from_utf8_lossy(&revoked.stderr).contains("membership was not authorized"));
}

//! Project an enrollment through the stock daemon and authenticated sources.
#![cfg(all(feature = "nebula-enrollment", unix, not(madsim)))]

#[path = "../../prudent-admission/tests/support/content.rs"]
mod content;

use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    thread::sleep,
    time::{Duration, Instant},
};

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
    credentials::{AdmissionAudience, CapabilityDelta, DidUri, MemberVC, StatusListRef},
    identity::{derive_keyset_from_seed, KeySetBytes},
    status_list::StatusListBucket,
};
use prudent_mesh::{daemon::write_keyset, trust::SiteRootPubkey};
use prudent_mobile::EnrollmentSigner;
use sha2::{Digest, Sha256};

#[test]
fn cli_projects_only_the_witnessed_current_member_and_preserves_status_deadline() {
    exercise_enrollment(false, false);
}

#[test]
fn projection_consumes_the_issuer_delta_set_and_reconciles_delta_only_withdrawal() {
    exercise_enrollment(false, true);
}

#[test]
#[ignore = "requires pinned Nebula binaries, consumer Python and Linux network namespaces"]
fn signed_prudent_enrollment_and_withdrawal_control_live_nebula_access() {
    exercise_enrollment(true, false);
}

#[test]
#[ignore = "requires pinned Nebula binaries, consumer Python and Linux network namespaces"]
fn delta_only_revocation_withdraws_both_live_nebula_certificates() {
    exercise_enrollment(true, true);
}

fn exercise_enrollment(with_upstream_signer: bool, with_deltas: bool) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    let config = root.join("issuer.toml");
    let presentation = root.join("presentation.cbor");
    let output = root.join("manifest.yaml");
    let records = root.join("enrollments");
    fs::create_dir(&records).unwrap();
    fs::set_permissions(&records, fs::Permissions::from_mode(0o700)).unwrap();
    let record = records.join("withdrawal.json");
    let deployment_id = [0x21; 32];
    let deployment = hex::encode(deployment_id);
    let (issuer_keys, issuer_secrets) = derive_keyset_from_seed([0x31; 32]);
    let member_seed = [0x32; 32];
    let (member_keys, member_secrets) = derive_keyset_from_seed(member_seed);
    let issuer = DidUri::new("did:web:issuer.example").unwrap();
    let https = with_upstream_signer.then(|| HttpsAuthority::start(root.join("https")));
    let online = https.is_some();
    let url = match &https {
        Some(source) => format!("{}/status/0.cbor", source.base_url),
        None => "https://issuer.example/status/0".to_owned(),
    };
    let mesh_command = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_prudent-meshd"));
        if let Some(source) = &https {
            command.env("SSL_CERT_FILE", source.directory.join("source-ca.crt"));
        }
        command
    };
    let now = SystemClock.now_ms() - 1_000;
    // Keep the live certificates valid through observer setup and withdrawal
    // on a loaded host, so certificate expiry cannot explain traffic denial.
    let status_deadline = now + if online { 600_000 } else { 180_000 };
    let online_status_max_age = 480_000;
    // Exercise a still-valid approval older than the freshly issued status.
    let approval_start = if !with_deltas { now - 30_000 } else { now };
    let delta_deadline = now
        + match (online, with_deltas) {
            (_, false) => 720_000,
            (true, true) => 420_000,
            (false, true) => 120_000,
        };
    let projection_deadline = if with_deltas {
        delta_deadline
    } else if online {
        approval_start + online_status_max_age
    } else {
        status_deadline
    };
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
        capabilities: if with_deltas {
            ScopeSet::from_strings(["mesh.peer", "audit.read"]).unwrap()
        } else {
            ScopeSet::from_strings(["mesh.peer"]).unwrap()
        },
        valid_from: now,
        valid_until: now + 3_600_000,
        status_list_ref: StatusListRef::new(&url, 0, 0).unwrap(),
    };
    let name = signed_note::KeyName::new("log.example/prudent".into()).unwrap();
    let verifier_key = signed_note::new_encoded_ed25519_verifier_key(
        &name,
        &issuer_secrets.ed25519.verifying_key(),
    );
    let pin = PinnedContentLog::new(name.to_string(), verifier_key.clone()).unwrap();
    let signer = signed_note::Ed25519NoteSigner::new(name, issuer_secrets.ed25519.clone());
    let audience = AdmissionAudience::new(deployment_id).unwrap();
    let context = audience.context(CosePurpose::MemberVc);
    let mut logged = content::logged(
        HybridEnvelope44::sign(
            claim.encode_payload(),
            context,
            &issuer_secrets.ed25519,
            &issuer_secrets.mldsa,
        )
        .unwrap(),
        context,
        &(&issuer_keys).into(),
        pin.id(),
    );
    let mut delta_leaves = None;
    let allowed_delta = root.join("permitted.cbor");
    let removal_delta = root.join("removed.cbor");
    if with_deltas {
        let make = |index, removed| {
            let delta = CapabilityDelta {
                delta_id: [index as u8; 16],
                vc_id_ref: claim.vc_id,
                issuer: issuer.clone(),
                valid_from: now,
                valid_until: claim.valid_until,
                added_capabilities: ScopeSet::new(),
                removed_capabilities: ScopeSet::from_strings([removed]).unwrap(),
                status_list_ref: StatusListRef::new(&url, 0, index).unwrap(),
            };
            let context = audience.context(CosePurpose::CapabilityDelta);
            content::logged(
                HybridEnvelope44::sign(
                    delta.encode_payload(),
                    context,
                    &issuer_secrets.ed25519,
                    &issuer_secrets.mldsa,
                )
                .unwrap(),
                context,
                &(&issuer_keys).into(),
                pin.id(),
            )
        };
        let mut allowed = make(1, "audit.read");
        let mut removal = make(2, "mesh.peer");
        if online {
            // Leave the original member receipt at size one. Both Deltas use
            // the four-leaf head authenticated through the live tile mirror.
            let mut fourth = make(3, "audit.read");
            delta_leaves = Some(
                [&allowed, &removal, &fourth]
                    .map(|item| item.receipt.inclusion.checkpoint.root_hash),
            );
            content::checkpoint(&mut [
                &mut logged.clone(),
                &mut allowed,
                &mut removal,
                &mut fourth,
            ]);
        } else {
            content::checkpoint(&mut [&mut logged, &mut allowed, &mut removal]);
        }
        fs::write(&allowed_delta, allowed.encode().unwrap()).unwrap();
        fs::write(&removal_delta, removal.encode().unwrap()).unwrap();
    }
    let checkpoint = &logged.receipt.inclusion.checkpoint;
    let (tree_size, root_hash) = if let Some(source) = &https {
        assert_eq!(checkpoint.tree_size, 1);
        let leaf = |byte| <[u8; 32]>::from(Sha256::digest([0u8, byte]));
        let join = |left: [u8; 32], right: [u8; 32]| {
            let mut hasher = Sha256::new();
            hasher.update([1]);
            hasher.update(left);
            hasher.update(right);
            <[u8; 32]>::from(hasher.finalize())
        };
        let [b, c, d] = delta_leaves.unwrap_or_else(|| [leaf(2), leaf(3), leaf(4)]);
        let tile = [checkpoint.root_hash, b, c, d];
        fs::write(
            source.directory.join("checkpoint-tile.bin"),
            tile.as_flattened(),
        )
        .unwrap();
        (4, join(join(tile[0], tile[1]), join(tile[2], tile[3])))
    } else {
        (checkpoint.tree_size, checkpoint.root_hash)
    };
    let body = format!(
        "log.example/prudent\n{tree_size}\n{}\n",
        STANDARD.encode(root_hash)
    );
    let mut note = signed_note::Note::new(body.as_bytes(), &[]).unwrap();
    note.add_sigs(&[&signer]).unwrap();
    if let Some(source) = &https {
        fs::write(source.directory.join("checkpoint.note"), note.to_bytes()).unwrap();
        let member_note_body = format!(
            "log.example/prudent\n{}\n{}\n",
            checkpoint.tree_size,
            STANDARD.encode(checkpoint.root_hash)
        );
        let mut member_note = signed_note::Note::new(member_note_body.as_bytes(), &[]).unwrap();
        member_note.add_sigs(&[&signer]).unwrap();
        fs::write(root.join("member-checkpoint.note"), member_note.to_bytes()).unwrap();
        CheckpointHistory::initialize(
            &root.join("older-checkpoint.sqlite"),
            &pin,
            &member_note.to_bytes(),
            now / 1000,
        )
        .unwrap();
    }
    CheckpointHistory::initialize(
        &root.join("checkpoint.sqlite"),
        &pin,
        &note.to_bytes(),
        now / 1000,
    )
    .unwrap();
    let status_id = StatusHistoryId::new([0x41; 32]).unwrap();
    StatusHistory::initialize(&root.join("status.sqlite"), status_id).unwrap();
    if !online {
        fs::copy(root.join("status.sqlite"), root.join("older-status.sqlite")).unwrap();
    }
    let phone_export = root.join("member-credential.cbor");
    fs::write(&phone_export, logged.encode().unwrap()).unwrap();
    checked(
        mesh_command()
            .arg("build-credential-presentation")
            .arg("--member")
            .arg(&phone_export)
            .arg("--out")
            .arg(&presentation)
            .output()
            .unwrap(),
    );
    let (status_mode, refresh) = match &https {
        Some(source) => (
            "https",
            format!(
                "refresh_url='{}/log/'\nrefresh_interval_seconds=60\n",
                source.base_url
            ),
        ),
        None => ("snapshot", String::new()),
    };
    fs::write(&config, format!(
        "status_source='{status_mode}'\nsite_root_pubkey_path='{}'\nbootstrap_list_path='unused.cbor'\nmember_vc_paths=[]\n         admission_snapshot_path='{}'\n[status_history]\npath='{}'\nid='{status_id}'\n         [checkpoint_history]\npath='{}'\norigin='log.example/prudent'\nverifier_key='{verifier_key}'\n{refresh}",
        root.join("root.cbor").display(), root.join("snapshot.cbor").display(),
        root.join("status.sqlite").display(), root.join("checkpoint.sqlite").display(),
    )).unwrap();
    let encode_status = |bucket: &StatusListBucket| {
        Ed25519Envelope::sign(
            bucket.encode_payload(),
            CosePurpose::StatusBucket,
            &issuer_secrets.ed25519,
        )
        .unwrap()
        .encode()
        .unwrap()
    };
    let write_status = |generation, issued_at, bit| {
        let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
        gzip.write_all(&[bit]).unwrap();
        let bucket = StatusListBucket {
            bucket: 0,
            bucket_url: url.clone(),
            issuer_did: issuer.clone(),
            size: 8,
            issued_at,
            valid_until: status_deadline,
            generation,
            frozen: false,
            bitstring: gzip.finish().unwrap(),
        };
        let signed = encode_status(&bucket);
        if let Some(source) = &https {
            fs::write(source.directory.join("status.cose"), &signed).unwrap();
            if generation != 1 {
                return;
            }
        }
        fs::write(
            root.join("snapshot.cbor"),
            AdmissionSnapshot {
                version: ADMISSION_SNAPSHOT_VERSION,
                log_id: pin.id().0,
                captured_at_ms: issued_at,
                buckets: vec![SnapshotBucket {
                    url: url.clone(),
                    envelope_bytes: signed,
                }],
            }
            .encode(),
        )
        .unwrap();
    };
    write_status(1, now, 0);
    if let Some(source) = &https {
        fs::write(
            root.join("status-max-age-ms"),
            online_status_max_age.to_string(),
        )
        .unwrap();
        fs::copy(
            source.directory.join("status.cose"),
            root.join("initial-status.cose"),
        )
        .unwrap();
    }
    let host_pub = root.join("node-9.pub");
    let rotated_pub = root.join("node-10.pub");
    if online {
        let nebula_cert = PathBuf::from(std::env::var_os("PRUDENT_NEBULA_LAB_BIN_DIR").unwrap())
            .join("nebula-cert");
        for (public, private) in [(&host_pub, "node-9.key"), (&rotated_pub, "node-10.key")] {
            checked(
                Command::new(&nebula_cert)
                    .args(["keygen", "-out-pub"])
                    .arg(public)
                    .arg("-out-key")
                    .arg(root.join(private))
                    .output()
                    .unwrap(),
            );
        }
    } else {
        let (host, _) = derive_keyset_from_seed([0x55; 32]);
        write_nebula_public(&host_pub, &KeySetBytes::from(&host).x25519);
        let (rotated, _) = derive_keyset_from_seed([0x56; 32]);
        write_nebula_public(&rotated_pub, &KeySetBytes::from(&rotated).x25519);
    }
    let host_key = STANDARD
        .decode(
            fs::read_to_string(&host_pub)
                .unwrap()
                .lines()
                .nth(1)
                .unwrap(),
        )
        .unwrap();
    let member_key_dir = root.join("member-keys");
    write_keyset(&member_key_dir, &member_secrets).unwrap();
    let authorize = |deployment_id: &str, public: &Path, out: &Path| {
        mesh_command()
            .arg("authorize-nebula-host-key")
            .args(["--deployment", deployment_id])
            .arg("--member-keys-dir")
            .arg(&member_key_dir)
            .arg("--nebula-public-key")
            .arg(public)
            .arg("--out")
            .arg(out)
            .output()
            .unwrap()
    };
    let host_authorization = root.join("host-authorization.cbor");
    let mobile_signer = EnrollmentSigner::new(member_seed.to_vec()).unwrap();
    assert_eq!(mobile_signer.thumbprint(), member_keys.thumbprint().0);
    let device_authorization = mobile_signer
        .authorize_nebula_host(
            hex::decode(&deployment).unwrap(),
            fs::read(&host_pub).unwrap(),
        )
        .unwrap();
    fs::write(&host_authorization, device_authorization).unwrap();
    let membership_pub = root.join("membership.pub");
    write_nebula_public(&membership_pub, &claim.subject_keys.x25519);
    let rejected_auth = root.join("rejected-authorization.cbor");
    assert!(!authorize(&deployment, &membership_pub, &rejected_auth)
        .status
        .success());
    assert!(!rejected_auth.exists());

    let delta_args = |command: &mut Command, paths: &[&Path], start: u64, end: u64| {
        command
            .arg("--delta-issued-at-ms")
            .arg(start.to_string())
            .arg("--delta-valid-until-ms")
            .arg(end.to_string());
        for path in paths {
            command.arg("--delta").arg(path);
        }
    };
    let fingerprint = |paths: &[&Path], start, end, member: &Path, audience: &str| {
        let mut command = mesh_command();
        command
            .arg("nebula-delta-fingerprint")
            .arg("--member")
            .arg(member)
            .args(["--deployment", audience]);
        delta_args(&mut command, paths, start, end);
        if paths.is_empty() {
            command.arg("--empty");
        }
        command.output().unwrap()
    };
    let approved: Vec<&Path> = if with_deltas {
        vec![&allowed_delta]
    } else {
        vec![]
    };
    let pin_for = |paths: &[&Path], start, end, member: &Path, audience: &str| {
        String::from_utf8(checked(fingerprint(paths, start, end, member, audience)))
            .unwrap()
            .trim()
            .to_owned()
    };
    let expected_pin = pin_for(
        &approved,
        approval_start,
        delta_deadline,
        &phone_export,
        &deployment,
    );
    fs::write(root.join("delta-issued-at-ms"), approval_start.to_string()).unwrap();
    fs::write(root.join("delta-set.sha256"), &expected_pin).unwrap();
    fs::write(
        root.join("delta-valid-until-ms"),
        delta_deadline.to_string(),
    )
    .unwrap();
    let base_command = |candidate_config: &Path,
                        device,
                        deployment_id: &str,
                        retained: &Path,
                        proof: &Path,
                        manifest_path: &Path| {
        let mut command = mesh_command();
        command
            .args(["project-nebula-enrollment", "--config"])
            .arg(candidate_config)
            .arg("--presentation")
            .arg(&presentation)
            .arg("--witnessed-device")
            .arg(hex::encode(device))
            .args(["--deployment", deployment_id])
            .arg("--withdrawal-record")
            .arg(retained)
            .arg("--host-key-authorization")
            .arg(proof)
            .arg("--out")
            .arg(manifest_path);
        if online {
            command
                .arg("--status-max-age-ms")
                .arg(online_status_max_age.to_string());
        }
        command
    };
    let projection_command = |candidate_config: &Path,
                              device,
                              deployment_id: &str,
                              retained: &Path,
                              proof: &Path,
                              manifest_path: &Path| {
        let mut command = base_command(
            candidate_config,
            device,
            deployment_id,
            retained,
            proof,
            manifest_path,
        );
        delta_args(&mut command, &approved, approval_start, delta_deadline);
        let expected = if deployment_id == deployment {
            expected_pin.clone()
        } else {
            pin_for(
                &approved,
                approval_start,
                delta_deadline,
                &phone_export,
                deployment_id,
            )
        };
        command.args(["--expected-delta-fingerprint", &expected]);
        command
    };
    let trial = |paths: &[&Path], start, end, expected: Option<&str>| {
        let mut command = base_command(
            &config,
            member_keys.thumbprint().0,
            &deployment,
            &record,
            &host_authorization,
            &output,
        );
        delta_args(&mut command, paths, start, end);
        if let Some(expected) = expected {
            command.args(["--expected-delta-fingerprint", expected]);
        }
        let result = command.output().unwrap();
        assert!(!result.status.success() && !record.exists() && !output.exists());
        String::from_utf8(result.stderr).unwrap()
    };
    assert!(trial(&approved, now, delta_deadline, None).contains("--expected-delta-fingerprint"));
    assert!(
        trial(&approved, now, delta_deadline + 1, Some(&expected_pin))
            .contains("fingerprint mismatch")
    );
    if online {
        let stale = now - online_status_max_age;
        let digest = pin_for(&approved, stale, delta_deadline, &phone_export, &deployment);
        assert!(trial(&approved, stale, delta_deadline, Some(&digest)).contains("authority time:"));
    }
    for (start, end) in [(now - 1, now), (now + 120_000, now + 240_000)] {
        let digest = pin_for(&approved, start, end, &phone_export, &deployment);
        let failure = trial(&approved, start, end, Some(&digest));
        assert!(failure.contains(if end == now {
            "authority time:"
        } else {
            "not yet current"
        }));
    }
    assert!(
        !fingerprint(&approved, now, now + 86_400_001, &phone_export, &deployment)
            .status
            .success()
    );
    if with_deltas {
        let both = [allowed_delta.as_path(), removal_delta.as_path()];
        let digest = pin_for(&both, now, delta_deadline, &phone_export, &deployment);
        assert!(
            trial(&approved, now, delta_deadline, Some(&digest)).contains("fingerprint mismatch")
        );
        assert!(
            trial(&[both[1], both[0]], now, delta_deadline, Some(&digest))
                .contains("fingerprint mismatch")
        );
        if !online {
            assert!(trial(&both, now, delta_deadline, Some(&digest))
                .contains("membership was not authorized"));
        }
        assert!(!fingerprint(
            &[both[0]; 2],
            now,
            delta_deadline,
            &phone_export,
            &deployment
        )
        .status
        .success());
        assert!(!fingerprint(
            &[both[0]; 33],
            now,
            delta_deadline,
            &phone_export,
            &deployment
        )
        .status
        .success());
    }
    let project =
        |device, deployment_id: &str, retained: &Path, proof: &Path, manifest_path: &Path| {
            projection_command(
                &config,
                device,
                deployment_id,
                retained,
                proof,
                manifest_path,
            )
            .output()
            .unwrap()
        };
    let invoke = |device| project(device, &deployment, &record, &host_authorization, &output);
    let fingerprint_at = |operation, candidate_config: &Path| {
        let digest = checked(
            mesh_command()
                .arg(operation)
                .arg("--config")
                .arg(candidate_config)
                .output()
                .unwrap(),
        );
        String::from_utf8(digest).unwrap().trim().to_owned()
    };
    let history_fingerprint = |operation| fingerprint_at(operation, &config);
    let older_status = history_fingerprint("status-history-fingerprint");
    let mut other_device = member_keys.thumbprint().0;
    other_device[31] ^= 1;
    let mismatch = invoke(other_device);
    assert!(!mismatch.status.success() && !output.exists() && !record.exists());
    assert!(
        String::from_utf8_lossy(&mismatch.stderr).contains("does not match the witnessed device")
    );

    let requests_before = https.as_ref().map(HttpsAuthority::request_log);
    for sites in [
        &["did:web:example.test:alternate"][..],
        &["did:web:example.test", "did:web:example.test"][..],
    ] {
        let mut command = projection_command(
            &config,
            member_keys.thumbprint().0,
            &deployment,
            &record,
            &host_authorization,
            &output,
        );
        for site in sites {
            command.args(["--federation-publication-site", site]);
        }
        let rejected = command.output().unwrap();
        assert!(!rejected.status.success() && !output.exists() && !record.exists());
        let failure = String::from_utf8_lossy(&rejected.stderr);
        assert!(failure.contains("invalid federation publication configuration"));
        assert!(!failure.contains("example.test"));
    }
    assert_eq!(
        https.as_ref().map(HttpsAuthority::request_log),
        requests_before
    );

    let original_presentation = fs::read(&presentation).unwrap();
    let mut wrong_signature =
        prudent_mesh::trust::VcPresentation::decode(&original_presentation).unwrap();
    let mut wrong_member = logged.clone();
    wrong_member.envelope.signature.ed25519[0] ^= 1;
    wrong_signature.vc_cbor = wrong_member.encode().unwrap();
    fs::write(&presentation, wrong_signature.encode().unwrap()).unwrap();
    let changed = root.join("changed-member.cbor");
    fs::write(&changed, &wrong_signature.vc_cbor).unwrap();
    let wrong_pin = pin_for(&approved, now, delta_deadline, &changed, &deployment);
    assert_ne!(wrong_pin, expected_pin);
    assert!(trial(&approved, now, delta_deadline, Some(&wrong_pin))
        .contains("membership was not authorized"));
    assert_eq!(
        https.as_ref().map(HttpsAuthority::request_log),
        requests_before,
        "a matching device and host key do not allow an unauthenticated membership to trigger refresh"
    );
    fs::write(&presentation, original_presentation).unwrap();

    if let Some(source) = &https {
        for (flag, expected_request) in [
            ("checkpoint-offline", "/log/checkpoint 503"),
            ("status-offline", "/status/0.cbor 503"),
        ] {
            let path = source.directory.join(flag);
            fs::write(&path, []).unwrap();
            if flag == "checkpoint-offline" {
                write_status(0, now, 0);
            }
            let unavailable = invoke(member_keys.thumbprint().0);
            assert!(!unavailable.status.success() && !output.exists() && !record.exists());
            assert!(source
                .request_log()
                .lines()
                .any(|line| line == expected_request));
            if flag == "checkpoint-offline" {
                assert_ne!(
                    history_fingerprint("status-history-fingerprint"),
                    older_status
                );
                fs::copy(root.join("status.sqlite"), root.join("older-status.sqlite")).unwrap();
                write_status(1, now, 0);
            }
            fs::remove_file(path).unwrap();
        }
    }

    #[cfg(target_os = "linux")]
    if !online {
        let socket = root.join("issuer.sock");
        let timed_out = root.join("timed-manifest.yaml");
        let run_with_time = || {
            projection_command(
                &config,
                member_keys.thumbprint().0,
                &deployment,
                &record,
                &host_authorization,
                &timed_out,
            )
            .arg("--authority-time-socket")
            .arg(&socket)
            .output()
            .unwrap()
        };
        let rejected = run_with_time();
        assert!(!rejected.status.success() && !timed_out.exists());
        assert!(
            String::from_utf8_lossy(&rejected.stderr).contains("private, absolute operator socket")
        );
        // Prior point-clock checks recorded a durable observation floor.
        // Let the next synthetic interval's lower bound reach that floor.
        sleep(Duration::from_millis(SYNTHETIC_TIME_HALF_WIDTH_MS + 50));
        let operator = synthetic_time_endpoint(&socket, 0);
        checked(run_with_time());
        operator.join().unwrap();
        let timed: serde_json::Value =
            serde_json::from_slice(&fs::read(timed_out).unwrap()).unwrap();
        let expiry = timed["not_after_ms"].as_u64().unwrap();
        assert!((projection_deadline - 999..=projection_deadline).contains(&expiry));
    }

    if !online {
        let capped_record = records.join("capped.json");
        let capped_manifest = root.join("capped-manifest.json");
        let project_with_age = |age: &str| {
            projection_command(
                &config,
                member_keys.thumbprint().0,
                &deployment,
                &capped_record,
                &host_authorization,
                &capped_manifest,
            )
            .args(["--status-max-age-ms", age])
            .output()
            .unwrap()
        };
        for age in ["0", "86400001", "1"] {
            let rejected = project_with_age(age);
            assert!(!rejected.status.success());
            assert!(!capped_record.exists() && !capped_manifest.exists());
        }
        checked(project_with_age("90000"));
        let capped: serde_json::Value =
            serde_json::from_slice(&fs::read(&capped_manifest).unwrap()).unwrap();
        let deadline = capped["not_after_ms"].as_u64().unwrap();
        assert!((approval_start + 90_000 - 999..=approval_start + 90_000).contains(&deadline));
        fs::remove_file(capped_record).unwrap();
    }

    let result = invoke(member_keys.thumbprint().0);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    if let Some(source) = &https {
        assert!(source
            .request_log()
            .lines()
            .any(|line| line == "/log/tile/0/000.p/4 200"));
        let history =
            CheckpointHistory::open_existing(&root.join("checkpoint.sqlite"), pin.clone()).unwrap();
        assert_eq!(history.current().unwrap().tree_size, 4);
        assert!(prudent_admission::transparency::STHCache::receipt_deadline(
            &history,
            &pin.id(),
            checkpoint,
            now / 1_000
        )
        .is_err());
    }
    let manifest_bytes = fs::read(&output).unwrap();
    let approved_status = history_fingerprint("status-history-fingerprint");
    let approved_checkpoint = history_fingerprint("checkpoint-history-fingerprint");
    assert_ne!(older_status, approved_status);
    let recovery_record = records.join("recovery.json");
    let recovery_manifest = root.join("recovery-manifest.yaml");
    let project_after_restore = |candidate_config: &Path, status: &str, checkpoint: &str| {
        projection_command(
            candidate_config,
            member_keys.thumbprint().0,
            &deployment,
            &recovery_record,
            &host_authorization,
            &recovery_manifest,
        )
        .args([
            "--expected-status-fingerprint",
            status,
            "--expected-checkpoint-fingerprint",
            checkpoint,
        ])
        .output()
        .unwrap()
    };
    let earlier_status = project_after_restore(&config, &older_status, &approved_checkpoint);
    assert!(!earlier_status.status.success());
    assert!(String::from_utf8_lossy(&earlier_status.stderr).contains("status history differs"));
    let incorrect_checkpoint = project_after_restore(&config, &approved_status, &"00".repeat(32));
    assert!(!incorrect_checkpoint.status.success());
    assert!(String::from_utf8_lossy(&incorrect_checkpoint.stderr)
        .contains("checkpoint history differs"));
    assert!(!recovery_record.exists() && !recovery_manifest.exists());
    if let Some(source) = &https {
        let current_config = fs::read_to_string(&config).unwrap();
        let restored_config = root.join("restore-candidate.toml");
        let requests = source.request_log();
        for (store, command, approved, error) in [
            (
                "status",
                "status-history-fingerprint",
                &approved_status,
                "status history differs",
            ),
            (
                "checkpoint",
                "checkpoint-history-fingerprint",
                &approved_checkpoint,
                "checkpoint history differs",
            ),
        ] {
            let older = current_config.replace(
                &format!("/{store}.sqlite"),
                &format!("/older-{store}.sqlite"),
            );
            fs::write(&restored_config, older).unwrap();
            // The candidate is a readable authentic image under the current
            // pins. It must still fail the independently retained comparison.
            let old = fingerprint_at(command, &restored_config);
            assert_ne!(&old, approved);
            let rejected =
                project_after_restore(&restored_config, &approved_status, &approved_checkpoint);
            assert!(!rejected.status.success());
            assert!(String::from_utf8_lossy(&rejected.stderr).contains(error));
            assert!(!recovery_record.exists() && !recovery_manifest.exists());
            assert_eq!(source.request_log(), requests);
            assert_eq!(fingerprint_at(command, &restored_config), old);
        }
    }
    checked(project_after_restore(
        &config,
        &approved_status,
        &approved_checkpoint,
    ));
    assert!(recovery_record.exists() && recovery_manifest.exists());
    fs::remove_file(recovery_record).unwrap();
    if !online {
        verify_native_restore(
            root,
            &config,
            &deployment,
            &history_fingerprint("status-history-fingerprint"),
            &history_fingerprint("checkpoint-history-fingerprint"),
        );
    }
    let manifest: serde_json::Value = serde_json::from_slice(&manifest_bytes).unwrap();
    let name = manifest["name"].as_str().unwrap();
    let mut expected = [0; 32];
    hex::decode_to_slice(name, &mut expected).unwrap();
    assert_ne!(expected, member_keys.thumbprint().0);

    let renewed_out = root.join("renewed-manifest.yaml");
    checked(project(
        member_keys.thumbprint().0,
        &deployment,
        &record,
        &host_authorization,
        &renewed_out,
    ));
    let renewed: serde_json::Value =
        serde_json::from_slice(&fs::read(renewed_out).unwrap()).unwrap();
    assert_eq!(renewed["name"], name);

    let rotated_authorization = root.join("rotated-authorization.cbor");
    checked(authorize(&deployment, &rotated_pub, &rotated_authorization));
    let rotated_out = root.join("rotated-manifest.yaml");
    let rotated_record = records.join("rotation.json");
    checked(project(
        member_keys.thumbprint().0,
        &deployment,
        &rotated_record,
        &rotated_authorization,
        &rotated_out,
    ));
    let rotated: serde_json::Value =
        serde_json::from_slice(&fs::read(&rotated_out).unwrap()).unwrap();
    assert_eq!(rotated["name"], name);
    assert_ne!(
        rotated["host_pubkey_x25519_hex"],
        manifest["host_pubkey_x25519_hex"]
    );

    let other_out = root.join("other-manifest.yaml");
    let other_record = root.join("other-record.json");
    let other_deployment = "22".repeat(32);
    let device = member_keys.thumbprint().0;
    let requests_before = https.as_ref().map(HttpsAuthority::request_log);
    let wrong_deployment = project(
        device,
        &other_deployment,
        &other_record,
        &host_authorization,
        &other_out,
    );
    assert!(!wrong_deployment.status.success() && !other_out.exists() && !other_record.exists());
    assert!(
        String::from_utf8_lossy(&wrong_deployment.stderr).contains("host key is not authorized")
    );
    assert_eq!(
        https.as_ref().map(HttpsAuthority::request_log),
        requests_before,
        "a host key proof for a different deployment must be rejected before authority refresh"
    );
    let malformed_authorization = root.join("malformed-host-authorization.cbor");
    fs::write(&malformed_authorization, b"invalid host authorization").unwrap();
    let malformed = project(
        device,
        &deployment,
        &other_record,
        &malformed_authorization,
        &other_out,
    );
    assert!(!malformed.status.success() && !other_out.exists() && !other_record.exists());
    assert!(String::from_utf8_lossy(&malformed.stderr).contains("host key is not authorized"));
    assert_eq!(
        https.as_ref().map(HttpsAuthority::request_log),
        requests_before
    );
    let other_host = root.join("other-host.pub");
    let (other_keys, _) = derive_keyset_from_seed([0x58; 32]);
    write_nebula_public(&other_host, &KeySetBytes::from(&other_keys).x25519);
    let other_authorization = root.join("other-authorization.cbor");
    checked(authorize(
        &other_deployment,
        &other_host,
        &other_authorization,
    ));
    let wrong_audience = project(
        device,
        &other_deployment,
        &other_record,
        &other_authorization,
        &other_out,
    );
    assert!(!wrong_audience.status.success() && !other_out.exists() && !other_record.exists());
    assert!(
        String::from_utf8_lossy(&wrong_audience.stderr).contains("membership was not authorized")
    );
    assert_eq!(
        https.as_ref().map(HttpsAuthority::request_log),
        requests_before,
        "a valid host proof for another deployment cannot authorize this credential or trigger refresh"
    );
    assert_eq!(manifest["groups"], serde_json::json!(["peers"]));
    assert_eq!(manifest["host_pubkey_x25519_hex"], hex::encode(host_key));
    assert_ne!(
        manifest["host_pubkey_x25519_hex"],
        hex::encode(claim.subject_keys.x25519)
    );
    let deadline = manifest["not_after_ms"].as_u64().unwrap();
    assert!((projection_deadline - 999..=projection_deadline).contains(&deadline));
    assert_eq!(
        fs::metadata(&output).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(!invoke(member_keys.thumbprint().0).status.success());
    assert_eq!(fs::read(&output).unwrap(), manifest_bytes);

    assert_eq!(
        fs::metadata(&record).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let marker = root.join(format!(
        "{}.revoked.yaml",
        manifest["name"].as_str().unwrap()
    ));
    let reconcile_command = |expected: &str, retained: &Path| {
        let mut command = mesh_command();
        command
            .env(
                "RUST_LOG",
                "prudent_admission::verifier::status_https=debug",
            )
            .args(["reconcile-nebula-withdrawal", "--config"])
            .arg(&config)
            .args(["--deployment", expected])
            .arg("--withdrawal-record")
            .arg(retained)
            .arg("--spool")
            .arg(root);
        command
    };
    let reconcile_record =
        |expected: &str, retained: &Path| reconcile_command(expected, retained).output().unwrap();
    let unavailable_time_socket = root.join("unavailable-authority-time.sock");
    let reconcile_with_time = |socket: &Path| {
        let output = reconcile_command(&deployment, &record)
            .arg("--authority-time-socket")
            .arg(socket)
            .output()
            .unwrap();
        serde_json::from_slice::<serde_json::Value>(&checked(output)).unwrap()
    };
    let reconcile = |expected: &str| reconcile_record(expected, &record);
    assert!(!reconcile(&"22".repeat(32)).status.success() && !marker.exists());
    let mut old_record: serde_json::Value =
        serde_json::from_slice(&fs::read(&record).unwrap()).unwrap();
    if with_deltas {
        assert_eq!(old_record["references"].as_array().unwrap().len(), 2);
        assert!(old_record["references"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["index"] == 1));
    }
    assert_eq!(old_record["version"], 3);
    old_record["version"] = 2.into();
    old_record.as_object_mut().unwrap().remove("credential_id");
    let old_path = root.join("unbound-record.json");
    fs::write(&old_path, serde_json::to_vec(&old_record).unwrap()).unwrap();
    fs::set_permissions(&old_path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(!reconcile_record(&deployment, &old_path).status.success());
    assert!(!marker.exists());
    let clear: serde_json::Value =
        serde_json::from_slice(&checked(reconcile(&deployment))).unwrap();
    assert_eq!(clear["withdrawal_confirmed"], false);
    assert!(!marker.exists());

    let catalogue = root.join("snapshot.cbor");
    if online {
        let bytes = fs::read(&catalogue).unwrap();
        fs::remove_file(&catalogue).unwrap();
        let missing: serde_json::Value =
            serde_json::from_slice(&checked(reconcile(&deployment))).unwrap();
        assert_eq!(missing["https_catalogue_unavailable"], true);
        assert_eq!(missing["withdrawal_confirmed"], false);
        assert_eq!(missing["unavailable_buckets"], 1);
        assert!(!marker.exists());
        fs::write(&catalogue, bytes).unwrap();
    }

    let confirm = || {
        let original_catalogue = if let Some(source) = &https {
            let bytes = fs::read(&catalogue).unwrap();
            write_partial_catalogue(&catalogue, &bytes);
            let offered = root.join("blocked-manifest.yaml");
            fs::rename(&output, &offered).unwrap();
            let blocked = invoke(member_keys.thumbprint().0);
            assert!(!blocked.status.success() && !output.exists());
            fs::rename(offered, &output).unwrap();
            let mut seed = AdmissionSnapshot::decode(&bytes).unwrap();
            let mut partial = AdmissionSnapshot::load_from_file(&catalogue).unwrap();
            let envelope = Ed25519Envelope::decode(&seed.buckets[0].envelope_bytes).unwrap();
            let mut sibling = StatusListBucket::decode_payload(&envelope.payload).unwrap();
            sibling.bucket = 1;
            sibling.bucket_url = url.replace("/0.cbor", "/1.cbor");
            let sibling = SnapshotBucket {
                url: sibling.bucket_url.clone(),
                envelope_bytes: encode_status(&sibling),
            };
            seed.buckets.push(sibling.clone());
            fs::write(&catalogue, seed.encode()).unwrap();
            let unrelated_out = root.join("isolated-bucket-manifest.yaml");
            let unrelated_record = root.join("isolated-bucket-withdrawal.json");
            let before = source.request_log().len();
            checked(project(
                device,
                &deployment,
                &unrelated_record,
                &host_authorization,
                &unrelated_out,
            ));
            assert!(unrelated_record.exists() && unrelated_out.exists());
            let requests = source.request_log();
            assert!(requests[before..]
                .lines()
                .any(|line| line == "/status/0.cbor 200"));
            assert!(requests[before..]
                .lines()
                .any(|line| line == "/status/1.cbor 503"));

            let served = source.directory.join("sibling-status.cose");
            let primary = source.directory.join("status.cose");
            let offline = source.directory.join("held-status.cose");
            fs::write(&served, &sibling.envelope_bytes).unwrap();
            fs::rename(&primary, &offline).unwrap();
            let required_out = root.join("required-bucket-offline.yaml");
            let required_record = root.join("required-bucket-offline.json");
            let before = source.request_log().len();
            let refused = project(
                device,
                &deployment,
                &required_record,
                &host_authorization,
                &required_out,
            );
            assert!(
                !refused.status.success() && !required_out.exists() && !required_record.exists()
            );
            assert!(String::from_utf8_lossy(&refused.stderr)
                .contains("live status refresh did not cover enrollment authority"));
            let requests = source.request_log();
            assert!(requests[before..]
                .lines()
                .any(|line| line == "/status/0.cbor 503"));
            assert!(requests[before..]
                .lines()
                .any(|line| line == "/status/1.cbor 200"));
            assert!(!requests[before..].contains("/log/"));
            fs::rename(offline, primary).unwrap();
            fs::remove_file(served).unwrap();

            partial.buckets.push(sibling.clone());
            fs::write(&catalogue, partial.encode()).unwrap();
            Some((bytes, seed, sibling))
        } else {
            None
        };
        write_status(2, now + 1, if with_deltas { 0x40 } else { 0x80 });
        let previous_digest = history_fingerprint("status-history-fingerprint");
        let previous_requests = https.as_ref().map(HttpsAuthority::request_log);
        let no_time = reconcile_with_time(&unavailable_time_socket);
        assert_eq!(no_time["authority_time_unavailable"], true);
        assert_eq!(no_time["withdrawal_confirmed"], false);
        assert!(!marker.exists());
        assert_eq!(
            history_fingerprint("status-history-fingerprint"),
            previous_digest
        );
        assert_eq!(
            https.as_ref().map(HttpsAuthority::request_log),
            previous_requests
        );

        #[cfg(target_os = "linux")]
        let withdrawn: serde_json::Value = {
            let socket = root.join("publisher-time.sock");
            let operator = synthetic_time_endpoint(&socket, 250);
            let report = reconcile_with_time(&socket);
            operator.join().unwrap();
            report
        };
        #[cfg(not(target_os = "linux"))]
        let withdrawn: serde_json::Value =
            serde_json::from_slice(&checked(reconcile(&deployment))).unwrap();
        assert_eq!(withdrawn["authority_time_unavailable"], false);
        assert_eq!(withdrawn["withdrawal_confirmed"], true);
        assert_eq!(withdrawn["unavailable_buckets"], 0);
        assert_eq!(withdrawn["https_catalogue_unavailable"], false);
        assert_eq!(withdrawn["invalid_catalogue_entries"], usize::from(online));
        assert_eq!(withdrawn["unavailable_refreshes"], usize::from(online));
        assert!(marker.is_file());
        if let (Some(source), Some((bytes, clean, sibling))) = (&https, original_catalogue) {
            assert!(source.request_log().contains("/status/1.cbor 503"));
            let served = source.directory.join("sibling-status.cose");
            let envelope = Ed25519Envelope::decode(&sibling.envelope_bytes).unwrap();
            let mut mismatched = StatusListBucket::decode_payload(&envelope.payload).unwrap();
            let private_url = "https://private-status.example/synthetic-operator-reference";
            mismatched.bucket_url = private_url.into();
            fs::write(&served, encode_status(&mismatched)).unwrap();
            fs::write(&catalogue, clean.encode()).unwrap();
            let rejected = reconcile(&deployment);
            let stderr = String::from_utf8_lossy(&rejected.stderr);
            assert!(
                !stderr.contains(private_url) && !stderr.contains(&sibling.url),
                "debug refresh diagnostics disclosed a bucket URL"
            );
            let summary: serde_json::Value = serde_json::from_slice(&checked(rejected)).unwrap();
            assert_eq!(summary["invalid_catalogue_entries"], 0);
            assert_eq!(summary["unavailable_refreshes"], 1);
            assert_eq!(summary["withdrawal_confirmed"], true);
            assert!(marker.is_file());

            fs::write(&served, sibling.envelope_bytes).unwrap();
            let recovered: serde_json::Value =
                serde_json::from_slice(&checked(reconcile(&deployment))).unwrap();
            assert_eq!(recovered["invalid_catalogue_entries"], 0);
            assert_eq!(recovered["unavailable_refreshes"], 0);
            assert_eq!(recovered["unavailable_buckets"], 0);
            assert_eq!(recovered["withdrawal_confirmed"], true);
            assert!(source.request_log().contains("/status/1.cbor 200"));
            assert!(marker.is_file());
            fs::write(&catalogue, bytes).unwrap();
        }
        fs::remove_file(&output).unwrap();
        let revoked = invoke(member_keys.thumbprint().0);
        assert!(!revoked.status.success() && !output.exists());
        assert!(String::from_utf8_lossy(&revoked.stderr).contains("membership was not authorized"));

        if let Some(source) = &https {
            fs::write(source.directory.join("status-offline"), []).unwrap();
        } else {
            fs::remove_file(root.join("snapshot.cbor")).unwrap();
        }
        fs::remove_file(&marker).unwrap();
        let retained: serde_json::Value =
            serde_json::from_slice(&checked(reconcile(&deployment))).unwrap();
        assert_eq!(retained["withdrawal_confirmed"], true);
        assert_eq!(retained["unavailable_buckets"], usize::from(!online));
        assert_eq!(retained["unavailable_refreshes"], usize::from(online));
        assert!(marker.is_file());
        fs::remove_file(&marker).unwrap();
        let previous_digest = history_fingerprint("status-history-fingerprint");
        let previous_requests = https.as_ref().map(HttpsAuthority::request_log);
        let after_clock_loss = reconcile_with_time(&unavailable_time_socket);
        assert_eq!(after_clock_loss["authority_time_unavailable"], true);
        assert_eq!(after_clock_loss["withdrawal_confirmed"], true);
        assert!(marker.is_file());
        assert_eq!(
            history_fingerprint("status-history-fingerprint"),
            previous_digest
        );
        assert_eq!(
            https.as_ref().map(HttpsAuthority::request_log),
            previous_requests
        );
        if online {
            assert_eq!(retained["https_catalogue_unavailable"], false);
            fs::remove_file(&marker).unwrap();
            fs::write(&catalogue, [0xff]).unwrap();
            let malformed: serde_json::Value =
                serde_json::from_slice(&checked(reconcile(&deployment))).unwrap();
            assert_eq!(malformed["https_catalogue_unavailable"], true);
            assert_eq!(malformed["unavailable_refreshes"], 0);
            assert_eq!(malformed["unavailable_buckets"], 1);
            assert_eq!(malformed["withdrawal_confirmed"], true);
            assert!(marker.is_file());
            fs::remove_file(&catalogue).unwrap();
            assert!(!invoke(member_keys.thumbprint().0).status.success());
            assert!(!output.exists());
        }
    };
    if let Some(source) = &https {
        verify_issuance(
            root,
            member_keys.thumbprint().0,
            [(&output, &manifest), (&rotated_out, &rotated)],
            &marker,
            &source.directory.join("source-ca.crt"),
            confirm,
        );
    } else {
        confirm();
    }
}

struct HttpsAuthority {
    directory: PathBuf,
    base_url: String,
    process: Child,
}

impl HttpsAuthority {
    fn start(directory: PathBuf) -> Self {
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let python = std::env::var_os("PRUDENT_NEBULA_LAB_PYTHON").unwrap();
        let script = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../dev/federation-testbed/scripts/https_status_lab.py");
        let process = Command::new(python)
            .args(["-B"])
            .arg(script)
            .arg(&directory)
            .arg("--loopback")
            .stdout(fs::File::create(directory.join("requests.log")).unwrap())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let mut authority = Self {
            directory,
            base_url: String::new(),
            process,
        };
        let ready = authority.directory.join("port");
        let deadline = Instant::now() + Duration::from_secs(10);
        while !ready.exists() {
            assert!(
                authority.process.try_wait().unwrap().is_none(),
                "HTTPS authority exited"
            );
            assert!(Instant::now() < deadline, "HTTPS authority did not start");
            sleep(Duration::from_millis(20));
        }
        let port: u16 = fs::read_to_string(ready).unwrap().parse().unwrap();
        authority.base_url = format!("https://127.0.0.1:{port}");
        authority
    }

    fn request_log(&self) -> String {
        fs::read_to_string(self.directory.join("requests.log")).unwrap()
    }
}

impl Drop for HttpsAuthority {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

// The synthetic authenticated time interval is used by the Linux signer.
const SIGNER_TIME_MAX_WIDTH_MS: u64 = if cfg!(target_os = "linux") { 1_000 } else { 0 };

#[cfg(target_os = "linux")]
const SYNTHETIC_TIME_HALF_WIDTH_MS: u64 = 250;

#[cfg(target_os = "linux")]
fn synthetic_time_endpoint(path: &Path, utc_offset_ms: i64) -> std::thread::JoinHandle<()> {
    use std::{io::Read, num::NonZeroU64, os::unix::net::UnixListener};

    use prudent_admission::local_time::{boot_elapsed_clock, LocalTimeObservation};
    use prudent_core::{
        clock::TimeInterval,
        roughtime::{HoldoverPolicy, RoughtimeAnchor},
    };

    let listener = UnixListener::bind(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut request = [0; 1024];
        let len = stream.read(&mut request).unwrap();
        assert!(request[..len].starts_with(b"GET /authority-time HTTP/1.1"));
        let at = boot_elapsed_clock().unwrap().elapsed_ms().unwrap();
        let utc = SystemClock
            .now_ms()
            .checked_add_signed(utc_offset_ms)
            .unwrap();
        let anchor = LocalTimeObservation::from_anchor(RoughtimeAnchor {
            received: TimeInterval::new(
                utc - SYNTHETIC_TIME_HALF_WIDTH_MS,
                utc + SYNTHETIC_TIME_HALF_WIDTH_MS,
            )
            .unwrap(),
            received_at_ms: at,
            oldest_at_ms: at,
            policy: HoldoverPolicy {
                max_elapsed_ms: NonZeroU64::new(30_000).unwrap(),
                max_width_ms: NonZeroU64::new(SIGNER_TIME_MAX_WIDTH_MS).unwrap(),
                max_drift_ppm: 100,
            },
        })
        .unwrap();
        let body = serde_json::to_vec(&anchor).unwrap();
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len(),
        )
        .unwrap();
        stream.write_all(&body).unwrap();
    })
}

fn write_nebula_public(path: &Path, key: &[u8; 32]) {
    fs::write(
        path,
        format!(
            "-----BEGIN NEBULA X25519 PUBLIC KEY-----\n{}\n-----END NEBULA X25519 PUBLIC KEY-----\n",
            STANDARD.encode(key)
        ),
    )
    .unwrap();
}

fn write_partial_catalogue(path: &Path, clean: &[u8]) {
    let mut partial = AdmissionSnapshot::decode(clean).unwrap();
    partial.buckets.push(SnapshotBucket {
        url: partial.buckets[0].url.replace("0.cbor", "invalid.cbor"),
        envelope_bytes: vec![0xff],
    });
    fs::write(path, partial.encode()).unwrap();
}

fn verify_native_restore(
    root: &Path,
    projection_config: &Path,
    audience: &str,
    status: &str,
    checkpoint: &str,
) {
    use prudent_core::address::NetworkGid;
    use prudent_mesh::bootstrap::types::BootstrapList;

    let bootstrap = root.join("bootstrap.cbor");
    fs::write(
        &bootstrap,
        BootstrapList {
            version: 1,
            network_gid: NetworkGid([0x21; 5]),
            valid_from: 0,
            valid_until: u64::MAX,
            peers: Vec::new(),
        }
        .encode(),
    )
    .unwrap();
    let stats = root.join("native.sock");
    let native_config = root.join("native.toml");
    let common = fs::read_to_string(projection_config)
        .unwrap()
        .replace(
            "bootstrap_list_path='unused.cbor'",
            &format!("bootstrap_list_path='{}'", bootstrap.display()),
        )
        .replace(
            "member_vc_paths=[]",
            &format!(
                "member_vc_paths=['{}']",
                root.join("member-credential.cbor").display()
            ),
        );
    let common = format!(
        "listen='[::1]:0'\ndata_plane='disabled'\nkeys_dir='{}'\nstats_socket='{}'\n{common}",
        root.join("member-keys").display(),
        stats.display()
    );
    let run = |config: &str, checkpoint: &str| {
        fs::write(&native_config, config).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_prudent-meshd"))
            .args(["run", "--config"])
            .arg(&native_config)
            .args([
                "--expected-status-fingerprint",
                status,
                "--expected-checkpoint-fingerprint",
                checkpoint,
            ])
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !stats.exists() && Instant::now() < deadline {
            if child.try_wait().unwrap().is_some() {
                break;
            }
            sleep(Duration::from_millis(10));
        }
        let bound = stats.exists();
        if child.try_wait().unwrap().is_none() {
            child.kill().unwrap();
        }
        (bound, child.wait_with_output().unwrap())
    };

    let config = format!("native_admission_audience='{audience}'\n{common}");
    let zero_audience = format!("native_admission_audience='{}'\n{common}", "00".repeat(32));
    let older = config.replace("status.sqlite", "older-status.sqlite");
    for (candidate, fingerprint, rejection) in [
        (&common, checkpoint, "native admission requires"),
        (
            &zero_audience,
            checkpoint,
            "native admission audience must be nonzero",
        ),
        (&older, checkpoint, "status history differs"),
        (&config, &"00".repeat(32), "checkpoint history differs"),
    ] {
        let (bound, outcome) = run(candidate, fingerprint);
        let stderr = String::from_utf8_lossy(&outcome.stderr);
        assert!(!bound && !outcome.status.success(), "{stderr}");
        assert!(stderr.contains(rejection), "{stderr}");
        assert!(!stderr.contains("QUIC endpoint bound"), "{stderr}");
    }
    let (bound, outcome) = run(&config, checkpoint);
    assert!(bound, "{}", String::from_utf8_lossy(&outcome.stderr));
}

fn checked(output: Output) -> Vec<u8> {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn verify_issuance(
    root: &Path,
    witnessed_device: [u8; 32],
    manifests: [(&Path, &serde_json::Value); 2],
    marker: &Path,
    status_ca: &Path,
    confirm: impl FnOnce(),
) {
    let bin_dir = PathBuf::from(std::env::var_os("PRUDENT_NEBULA_LAB_BIN_DIR").unwrap());
    let nebula_cert = bin_dir.join("nebula-cert");
    let python = PathBuf::from(std::env::var_os("PRUDENT_NEBULA_LAB_PYTHON").unwrap());
    let inventory_script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../dev/federation-testbed/scripts/nebula-issuance-inventory.py");
    let ca_files = ["nebula-ca", "nebula-renewal-ca"].map(|name| {
        (
            root.join(format!("{name}.crt")),
            root.join(format!("{name}.key")),
        )
    });
    let mut ca_bundle = Vec::new();
    for (index, (ca, ca_key)) in ca_files.iter().enumerate() {
        checked(
            Command::new(&nebula_cert)
                .args([
                    "ca",
                    "-name",
                    &format!("synthetic-pilot-ca-{index}"),
                    "-duration",
                    "1h",
                    "-out-crt",
                ])
                .arg(ca)
                .arg("-out-key")
                .arg(ca_key)
                .output()
                .unwrap(),
        );
        ca_bundle.extend(fs::read(ca).unwrap());
    }
    let trust = root.join("nebula-trust.crt");
    fs::write(&trust, ca_bundle).unwrap();

    let inventory = || {
        let mut command = Command::new(&python);
        command
            .args(["-B"])
            .arg(&inventory_script)
            .arg("--inventory")
            .arg(root.join("inventory.sqlite"))
            .args(["--deployment", &"21".repeat(32)]);
        command
    };
    checked(inventory().arg("init").output().unwrap());
    let sign_command =
        |index: usize, manifest_path: &Path, network: &str, socket: Option<PathBuf>| {
            let (ca, ca_key) = &ca_files[index];
            let mut command = inventory();
            if let Some(socket) = socket {
                command.arg("--authority-time-socket").arg(socket);
            }
            command
                .args(["issue", "--manifest"])
                .arg(manifest_path)
                .arg("--ca")
                .arg(&trust)
                .arg("--signing-ca")
                .arg(ca)
                .arg("--signing-key")
                .arg(ca_key)
                .arg("--nebula-cert")
                .arg(&nebula_cert)
                .arg("--withdrawal-dir")
                .arg(root)
                .args(["--network", network, "--max-duration-seconds", "900"]);
            command
        };

    let sign = |index, manifest_path, network: &str, socket| {
        sign_command(index, manifest_path, network, socket)
            .output()
            .unwrap()
    };

    let wrong_manifest = root.join("wrong-scope-manifest.yaml");
    let mut wrong_claim = manifests[0].1.clone();
    wrong_claim["deployment"] = ("22".repeat(32)).into();
    fs::write(&wrong_manifest, serde_json::to_vec(&wrong_claim).unwrap()).unwrap();
    let wrong = sign(0, &wrong_manifest, "10.252.0.9/24", None);
    assert!(!wrong.status.success() && wrong.stdout.is_empty());
    assert!(String::from_utf8_lossy(&wrong.stderr)
        .contains("manifest belongs to a different deployment"));

    #[cfg(target_os = "linux")]
    {
        let socket = root.join("signer-negative-time.sock");
        let unavailable = sign(0, manifests[0].0, "10.252.0.9/24", Some(socket.clone()));
        assert!(!unavailable.status.success() && unavailable.stdout.is_empty());
        assert!(String::from_utf8_lossy(&unavailable.stderr)
            .contains("authenticated signer time is unavailable"));

        let server = synthetic_time_endpoint(&socket, 60_000);
        let wrong_clock = sign(0, manifests[0].0, "10.252.0.9/24", Some(socket.clone()));
        server.join().unwrap();
        assert!(!wrong_clock.status.success() && wrong_clock.stdout.is_empty());
        assert!(String::from_utf8_lossy(&wrong_clock.stderr)
            .contains("Nebula host clock disagrees with authenticated time"));

        let late_inventory = root.join("late-signing.sqlite");
        checked(
            inventory()
                .arg("--inventory")
                .arg(&late_inventory)
                .arg("init")
                .output()
                .unwrap(),
        );
        let short_manifest = root.join("short-signing-manifest.yaml");
        let mut claims = manifests[0].1.clone();
        claims["not_after_ms"] = (SystemClock.now_ms() + 8_000).into();
        fs::write(&short_manifest, serde_json::to_vec(&claims).unwrap()).unwrap();

        let socket = root.join("late-release-time.sock");
        sleep(Duration::from_millis(300));
        let server = synthetic_time_endpoint(&socket, 0);
        let invocation = sign_command(0, &short_manifest, "10.252.0.9/24", Some(socket.clone()));
        // Update the time used by the original observation only after the
        // real signer commits. The host wall clock remains unchanged.
        let after_commit = r#"
import runpy, sqlite3, sys, time
from pathlib import Path
sys.argv = sys.argv[1:]
sys.path.insert(0, str(Path(sys.argv[0]).parent))
expired = False
original_clock = time.clock_gettime_ns
original_connect = sqlite3.connect
class CommitHook(sqlite3.Connection):
    def commit(self):
        global expired
        super().commit()
        expired = True
time.clock_gettime_ns = lambda clock: original_clock(clock) + (
    12_000_000_000 if expired and clock == time.CLOCK_BOOTTIME else 0
)
sqlite3.connect = lambda *args, **kwargs: original_connect(*args, factory=CommitHook, **kwargs)
runpy.run_path(sys.argv[0], run_name="__main__")
"#;
        let arguments: Vec<_> = invocation.get_args().skip(1).collect();
        let issue = arguments.iter().position(|arg| *arg == "issue").unwrap();
        let late = Command::new(&python)
            .args(["-B", "-c", after_commit])
            .args(&arguments[..issue])
            .arg("--inventory")
            .arg(&late_inventory)
            .args(&arguments[issue..])
            .output()
            .unwrap();
        server.join().unwrap();
        assert!(!late.status.success() && late.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&late.stderr).contains("certificate expired before release")
        );
        let saved: serde_json::Value = serde_json::from_slice(&checked(
            inventory()
                .arg("--inventory")
                .arg(&late_inventory)
                .arg("snapshot")
                .output()
                .unwrap(),
        ))
        .unwrap();
        assert_eq!(saved["generation"], 1);
    }

    let mut fingerprints = Vec::new();
    let mut issuers = Vec::new();
    let mut expiry = u64::MAX;
    for (index, (manifest_path, manifest)) in manifests.into_iter().enumerate() {
        let node = index + 9;
        let network = format!("10.252.0.{node}/24");
        let certificate = root.join(format!("node-{node}.crt"));
        #[cfg(target_os = "linux")]
        let issuance = {
            let socket = root.join(format!("signer-time-{index}.sock"));
            // The previous inventory floor must be reached by the next
            // observation's lower bound, including its fixture uncertainty.
            sleep(Duration::from_millis(300));
            let server = synthetic_time_endpoint(&socket, 0);
            let result = sign(index, manifest_path, &network, Some(socket.clone()));
            server.join().unwrap();
            result
        };
        #[cfg(not(target_os = "linux"))]
        let issuance = sign(index, manifest_path, &network, None);
        fs::write(&certificate, checked(issuance)).unwrap();
        checked(
            Command::new(&nebula_cert)
                .args(["verify", "-ca"])
                .arg(&trust)
                .arg("-crt")
                .arg(&certificate)
                .output()
                .unwrap(),
        );
        let printed = checked(
            Command::new(&nebula_cert)
                .args(["print", "-json", "-path"])
                .arg(&certificate)
                .output()
                .unwrap(),
        );
        let certs: Vec<serde_json::Value> = serde_json::from_slice(&printed).unwrap();
        let [cert] = certs.as_slice() else {
            panic!("expected one host certificate");
        };
        assert_eq!(cert["publicKey"], manifest["host_pubkey_x25519_hex"]);
        assert_eq!(cert["details"]["name"], manifest["name"]);
        assert_eq!(cert["details"]["groups"], manifest["groups"]);
        assert_eq!(cert["details"]["networks"], serde_json::json!([network]));
        let expiry_ms = checked(Command::new(&python).args(["-B", "-c",
            "import sys; from datetime import datetime; print(round(datetime.fromisoformat(sys.argv[1]).timestamp() * 1000))",
        ]).arg(cert["details"]["notAfter"].as_str().unwrap()).output().unwrap());
        let expiry_ms: u64 = std::str::from_utf8(&expiry_ms)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let deadline = manifest["not_after_ms"].as_u64().unwrap();
        // The signer budgets from the latest authenticated time. Both the
        // remaining duration and Nebula's start timestamp round down to
        // whole seconds, in addition to that conservative time allowance.
        let maximum_shortfall = SIGNER_TIME_MAX_WIDTH_MS + 2 * 999;
        assert!(
            (deadline - maximum_shortfall..=deadline).contains(&expiry_ms),
            "certificate expiry {expiry_ms} is outside the allowed window ending at {deadline}"
        );
        expiry = expiry.min(expiry_ms);
        fingerprints.push(cert["fingerprint"].as_str().unwrap().to_owned());
        issuers.push(cert["details"]["issuer"].as_str().unwrap().to_owned());
    }
    assert_ne!(fingerprints[0], fingerprints[1]);
    assert_ne!(issuers[0], issuers[1]);
    let retired_fingerprint = fingerprints[0].clone();
    fingerprints.sort_unstable();

    let snapshot = || -> serde_json::Value {
        serde_json::from_slice(&checked(inventory().arg("snapshot").output().unwrap())).unwrap()
    };
    assert_eq!(snapshot()["generation"], 2);
    // The witness has a full device thumbprint. Inventory records use the
    // deployment-scoped certificate name, including across host key changes.
    let archive = root.join("pilot-reference.sqlite");
    let backup: serde_json::Value = serde_json::from_slice(&checked(
        inventory()
            .args(["backup", "--out"])
            .arg(&archive)
            .output()
            .unwrap(),
    ))
    .unwrap();
    let roster = |input: &str| {
        let mut child = inventory()
            .arg("--inventory")
            .arg(&archive)
            .args([
                "pilot-credentials",
                "--reference-sha256",
                backup["sha256"].as_str().unwrap(),
                "--earliest-baseline-ms",
                &SystemClock.now_ms().to_string(),
                "--witnessed-device-stdin",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };
    let device = hex::encode(witnessed_device);
    let exported = checked(roster(&format!("{device}\n")));
    let selected: serde_json::Value = serde_json::from_slice(&exported).unwrap();
    assert_eq!(selected["subject"], manifests[0].1["name"]);
    assert_eq!(selected["fingerprints"], serde_json::json!(fingerprints));
    assert!(!String::from_utf8(exported).unwrap().contains(&device));
    for input in [
        format!("{device}\n0"),
        device[..62].to_owned(),
        "ee".repeat(32),
    ] {
        let denied = roster(&input);
        assert!(!denied.status.success() && denied.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&denied.stderr).contains(&input));
    }
    let manifest_path = manifests[0].0;
    let retained_manifest = fs::read(manifest_path).unwrap();
    publish_reconciled_inventory(
        root,
        &python,
        marker,
        &fingerprints,
        &retired_fingerprint,
        status_ca,
        || {
            let retired = sign(0, manifest_path, "10.252.0.9/24", None);
            assert!(!retired.status.success() && retired.stdout.is_empty());
            assert!(String::from_utf8_lossy(&retired.stderr).contains("host key already retired"));
            confirm();
            fs::write(manifest_path, retained_manifest).unwrap();
        },
    );
    assert!(SystemClock.now_ms() < expiry);
    for (index, (manifest_path, _)) in manifests.into_iter().enumerate() {
        let network = format!("10.252.0.{}/24", index + 9);
        let denied = sign(index, manifest_path, &network, None);
        assert!(!denied.status.success() && denied.stdout.is_empty());
        assert!(String::from_utf8_lossy(&denied.stderr).contains("subject already withdrawn"));
    }
    let after = snapshot();
    assert_eq!(after["generation"], 4);
    assert_eq!(after["pki"]["blocklist"], serde_json::json!(fingerprints));
    assert_eq!(after["withdrawn_subjects_without_records"], 0);

    if let Some(witness) = std::env::var_os("PRUDENT_NEBULA_GO_WITNESS") {
        let independent = Command::new(witness)
            .arg("-test.run=^TestProductionNebulaEnrollmentWitness$")
            .arg("-test.v")
            .env("PRUDENT_TEST_NEBULA_FIXTURE", root)
            .env("PRUDENT_TEST_NEBULA_CERT", &nebula_cert)
            .output()
            .unwrap();
        assert!(
            independent.status.success(),
            "{}{}",
            String::from_utf8_lossy(&independent.stdout),
            String::from_utf8_lossy(&independent.stderr)
        );
        for name in ["initial.cose", "rotation.cose", "withdrawals.cose"] {
            fs::rename(
                root.join("go-publications").join(name),
                root.join("publications").join(name),
            )
            .unwrap();
        }
    }
    let receiver_probe = inventory_script.with_file_name("probe-nebula-receiver.py");
    let guard = std::env::var_os("PRUDENT_NEBULA_LAB_TIME_GUARD");
    let mut command = Command::new(&python);
    command
        .arg("-B")
        .arg(receiver_probe)
        .arg("--bin-dir")
        .arg(bin_dir)
        .arg("--production-issuance-fixture")
        .arg(root)
        .arg(env!("CARGO_BIN_EXE_prudent-meshd"));
    if let Some(guard) = &guard {
        command.arg("--receiver-time-guard").arg(guard);
    }
    let live = checked(command.output().unwrap());
    let result: serde_json::Value = serde_json::from_slice(&live).unwrap();
    assert_eq!(result["receivers_confirmed"], 2);
    assert_eq!(
        result["enrolled_ipv4_paths"],
        serde_json::json!(["tcp", "udp"])
    );
    assert_eq!(result["certificates_withdrawn_per_receiver"], 2);
    if guard.is_some() {
        assert_eq!(result["receiver_time_guard_confirmed"], true);
    }
    assert!(
        SystemClock.now_ms() < expiry,
        "certificate expired during the traffic test"
    );
}

fn publish_reconciled_inventory(
    root: &Path,
    python: &Path,
    marker: &Path,
    fingerprints: &[String],
    retired_fingerprint: &str,
    status_ca: &Path,
    confirm: impl FnOnce(),
) {
    let deployment = "21".repeat(32);
    let records = root.join("enrollments");
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../dev/federation-testbed/scripts/nebula-publish-withdrawals.py");
    let (public, secrets) = derive_keyset_from_seed([0x87; 32]);
    let publisher = root.join("publisher.cbor");
    fs::write(
        &publisher,
        SiteRootPubkey::new(
            DidUri::new("did:web:publisher.example").unwrap(),
            (&public).into(),
        )
        .encode(),
    )
    .unwrap();
    let keys = root.join("publisher-keys");
    write_keyset(&keys, &secrets).unwrap();
    let publications = root.join("publications");
    fs::create_dir(&publications).unwrap();
    fs::set_permissions(&publications, fs::Permissions::from_mode(0o700)).unwrap();
    let publication = publications.join("withdrawals.cose");
    let daemon = env!("CARGO_BIN_EXE_prudent-meshd");
    let publish_in_scope = |directory: &Path, destination: &Path, scope: &str, options: &[&str]| {
        let mut command = Command::new(python);
        command
            .env("SSL_CERT_FILE", status_ca)
            .args(["-B"])
            .arg(&script)
            .arg("--inventory")
            .arg(root.join("inventory.sqlite"))
            .arg("--withdrawal-dir")
            .arg(root)
            .args(["--prudent-meshd", daemon, "--deployment", scope])
            .arg("--publisher")
            .arg(&publisher)
            .arg("--keys-dir")
            .arg(&keys)
            .arg("--out")
            .arg(destination)
            .arg("--enrollment-config")
            .arg(root.join("issuer.toml"))
            .arg("--enrollment-records-dir")
            .arg(directory)
            .args(options);
        command.output().unwrap()
    };
    let wrong_scope = publish_in_scope(&records, &publication, &"22".repeat(32), &["--initialize"]);
    assert!(
        !wrong_scope.status.success() && wrong_scope.stdout.is_empty() && !publication.exists()
    );
    assert!(String::from_utf8_lossy(&wrong_scope.stderr)
        .contains("inventory deployment could not be verified"));
    let publish = |directory: &Path, destination: &Path| {
        publish_in_scope(directory, destination, &deployment, &[])
    };
    let initial_publication =
        publish_in_scope(&records, &publication, &deployment, &["--initialize"]);
    assert!(
        initial_publication.status.success(),
        "initial publication failed: {} {}",
        String::from_utf8_lossy(&initial_publication.stdout),
        String::from_utf8_lossy(&initial_publication.stderr),
    );
    let initial: serde_json::Value = serde_json::from_slice(&initial_publication.stdout).unwrap();
    assert_eq!(initial["published_generation"], 2);
    assert_eq!(initial["marker_spool"]["valid_markers"], 0);
    assert_eq!(initial["marker_spool"]["invalid_markers"], 0);
    assert_eq!(initial["reconciliation"]["missing_credentials"], 0);
    assert_eq!(
        initial["reconciliation_coverage"]["roster_unavailable"],
        false
    );
    assert_eq!(initial["reconciliation_coverage"]["new_credentials"], 0);
    fs::copy(&publication, publications.join("initial.cose")).unwrap();

    let unavailable_socket = root.join("unavailable-publisher-time.sock");
    let socket = unavailable_socket.to_str().unwrap();
    let report = publish_in_scope(
        &records,
        &publication,
        &deployment,
        &["--authority-time-socket", socket],
    );
    assert_eq!(
        report.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&report.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&report.stdout).unwrap();
    assert_eq!(report["reconciliation"]["authority_time_unavailable"], true);
    assert_eq!(report["reconciliation"]["withdrawal_confirmed"], false);
    assert_eq!(report["changed"], false);

    // A missing record must be visible even though the rest of the
    // configured directory is readable and its records check out.
    let absent = records.join("withdrawal.saved");
    let rotated = records.join("rotation.json");
    let rotated_saved = records.join("rotation.saved");
    fs::rename(records.join("withdrawal.json"), &absent).unwrap();
    // Both certificates originally used the same device and Member VC.
    let one_record = publish(&records, &publication);
    let one_record: serde_json::Value = serde_json::from_slice(&checked(one_record)).unwrap();
    assert_eq!(one_record["reconciliation"]["missing_credentials"], 0);
    fs::rename(&rotated, &rotated_saved).unwrap();
    let incomplete = publish(&records, &publication);
    fs::rename(&absent, records.join("withdrawal.json")).unwrap();
    assert_eq!(incomplete.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&incomplete.stdout).unwrap();
    assert_eq!(report["reconciliation"]["missing_credentials"], 1);
    assert_eq!(report["published_generation"], 2);
    assert_eq!(report["changed"], false);

    // A well-formed record for the same device but another credential
    // leaves the issued credential uncovered.
    let record = records.join("withdrawal.json");
    let original = fs::read(&record).unwrap();
    let mut unrelated: serde_json::Value = serde_json::from_slice(&original).unwrap();
    unrelated["credential_id"] = serde_json::to_value([0x35u8; 16]).unwrap();
    fs::write(&record, serde_json::to_vec(&unrelated).unwrap()).unwrap();
    let wrong_credential = publish(&records, &publication);
    fs::write(&record, original).unwrap();
    fs::rename(rotated_saved, rotated).unwrap();
    assert_eq!(wrong_credential.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&wrong_credential.stdout).unwrap();
    assert_eq!(report["reconciliation"]["invalid_records"], 0);
    assert_eq!(report["reconciliation"]["missing_credentials"], 1);
    assert_eq!(report["changed"], false);
    let restored: serde_json::Value =
        serde_json::from_slice(&checked(publish(&records, &publication))).unwrap();
    assert_eq!(restored["reconciliation"]["missing_credentials"], 0);

    let inventory = |path: &Path| {
        let mut command = Command::new(python);
        command
            .arg("-B")
            .arg(script.with_file_name("nebula-issuance-inventory.py"))
            .arg("--inventory")
            .arg(path)
            .args(["--deployment", &deployment]);
        command
    };
    let inventory_path = root.join("inventory.sqlite");
    let earlier = root.join("before-retirement.sqlite");
    let latest = root.join("after-retirement.sqlite");
    let backup = |path: &Path| {
        checked(
            inventory(&inventory_path)
                .args(["backup", "--out"])
                .arg(path)
                .output()
                .unwrap(),
        )
    };
    backup(&earlier);
    let retire = |fingerprint: &str| {
        inventory(&inventory_path)
            .args(["retire-host-key", "--fingerprint", fingerprint])
            .output()
            .unwrap()
    };
    assert!(!retire(&"a4".repeat(32)).status.success());
    checked(retire(retired_fingerprint));
    checked(retire(retired_fingerprint));
    backup(&latest);
    let recovery = |trial: &Path| {
        inventory(trial)
            .args(["check-recovery", "--reference"])
            .arg(&latest)
            .output()
            .unwrap()
    };
    assert!(!recovery(&earlier).status.success());
    let unrelated_marker = root.join("unrelated-marker.yaml");
    fs::write(
        &unrelated_marker,
        serde_json::json!({
            "name": "a6".repeat(32),
            "deployment": deployment,
            "revoked_at_ms": SystemClock.now_ms()
        })
        .to_string(),
    )
    .unwrap();
    checked(
        inventory(&earlier)
            .args(["withdraw", "--marker"])
            .arg(unrelated_marker)
            .output()
            .unwrap(),
    );
    let same_generation = recovery(&earlier);
    assert!(!same_generation.status.success());
    assert!(String::from_utf8_lossy(&same_generation.stderr)
        .contains("lost a recorded host key retirement"));
    checked(recovery(&inventory_path));
    let foreign_inventory = root.join("foreign-inventory.sqlite");
    checked(
        Command::new(python)
            .arg("-B")
            .arg(script.with_file_name("nebula-issuance-inventory.py"))
            .arg("--inventory")
            .arg(&foreign_inventory)
            .args(["--deployment", &"22".repeat(32), "init"])
            .output()
            .unwrap(),
    );
    let foreign_restore = inventory(&inventory_path)
        .args(["check-recovery", "--reference"])
        .arg(foreign_inventory)
        .output()
        .unwrap();
    assert!(!foreign_restore.status.success() && foreign_restore.stdout.is_empty());
    assert!(String::from_utf8_lossy(&foreign_restore.stderr)
        .contains("inventory belongs to a different deployment"));
    let rotation: serde_json::Value =
        serde_json::from_slice(&checked(publish(&records, &publication))).unwrap();
    assert_eq!(rotation["published_generation"], 3);
    fs::copy(&publication, publications.join("rotation.cose")).unwrap();

    let catalogue = root.join("snapshot.cbor");
    let initial_catalogue = fs::read(&catalogue).unwrap();
    confirm();
    fs::copy(
        records.join("withdrawal.json"),
        records.join("overlap.json"),
    )
    .unwrap();
    fs::write(records.join("damaged.json"), b"{").unwrap();
    let publish_degraded = |directory: &Path, destination: &Path| {
        let output = publish(directory, destination);
        assert_eq!(
            output.status.code(),
            Some(1),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };
    let damaged_marker = root.join(format!("{}.revoked.yaml", "a4".repeat(32)));
    let linked_marker = root.join(format!("{}.revoked.yaml", "a5".repeat(32)));
    let foreign_subject = "a7".repeat(32);
    let foreign_marker = root.join(format!("{foreign_subject}.revoked.yaml"));
    fs::write(
        &foreign_marker,
        serde_json::to_vec(&serde_json::json!({
            "name": foreign_subject,
            "deployment": "22".repeat(32),
            "revoked_at_ms": SystemClock.now_ms(),
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(&damaged_marker, b"{").unwrap();
    std::os::unix::fs::symlink(marker, &linked_marker).unwrap();

    // Retained evidence recreates the marker independently of damaged
    // sibling records or marker files.
    fs::remove_file(marker).unwrap();
    let first = publish_degraded(&records, &publication);
    assert_eq!(first["published_generation"], 4);
    assert_eq!(first["changed"], true);
    assert_eq!(first["marker_spool"]["valid_markers"], 1);
    assert_eq!(first["marker_spool"]["invalid_markers"], 3);
    assert_eq!(first["reconciliation"]["records_checked"], 3);
    assert_eq!(first["reconciliation"]["invalid_records"], 1);
    assert_eq!(first["reconciliation"]["https_catalogue_unavailable"], true);
    assert_eq!(first["reconciliation"]["unavailable_buckets"], 1);
    assert_eq!(first["reconciliation"]["unavailable_refreshes"], 0);
    assert_eq!(first["reconciliation"]["withdrawn_subjects"], 1);
    assert!(marker.is_file());

    let signed = fs::read(&publication).unwrap();
    fs::remove_file(records.join("damaged.json")).unwrap();
    let unchanged = publish_degraded(&records, &publication);
    assert_eq!(unchanged["reconciliation"]["invalid_records"], 0);
    assert_eq!(
        unchanged["reconciliation"]["https_catalogue_unavailable"],
        true
    );
    assert_eq!(unchanged["changed"], false);
    assert_eq!(fs::read(&publication).unwrap(), signed);

    let recovered = publications.join("recovered.cose");
    fs::copy(publications.join("rotation.cose"), &recovered).unwrap();
    let second = publish_degraded(&root.join("missing-enrollments"), &recovered);
    assert_eq!(second["reconciliation"]["error"], "reconciliation_failed");
    assert_eq!(second["published_generation"], 4);
    assert_eq!(second["changed"], true);
    assert_eq!(fs::read(&recovered).unwrap(), signed);

    fs::write(&catalogue, &initial_catalogue).unwrap();
    fs::remove_file(root.join("https/status-offline")).unwrap();
    let damaged_spool = publish_degraded(&records, &publication);
    assert_eq!(damaged_spool["marker_spool"]["invalid_markers"], 3);
    assert_eq!(
        damaged_spool["reconciliation"]["invalid_catalogue_entries"],
        0
    );
    assert_eq!(damaged_spool["reconciliation"]["unavailable_refreshes"], 0);
    assert_eq!(damaged_spool["changed"], false);
    assert_eq!(fs::read(&publication).unwrap(), signed);
    fs::remove_file(damaged_marker).unwrap();
    fs::remove_file(linked_marker).unwrap();
    fs::remove_file(foreign_marker).unwrap();

    write_partial_catalogue(&catalogue, &initial_catalogue);
    let partial = publish_degraded(&records, &publication);
    assert_eq!(partial["reconciliation"]["invalid_catalogue_entries"], 1);
    assert_eq!(partial["reconciliation"]["invalid_records"], 0);
    assert_eq!(partial["reconciliation"]["unavailable_buckets"], 0);
    assert_eq!(partial["reconciliation"]["unavailable_refreshes"], 0);
    assert_eq!(
        partial["reconciliation"]["https_catalogue_unavailable"],
        false
    );
    assert_eq!(partial["changed"], false);
    assert_eq!(fs::read(&publication).unwrap(), signed);

    let verified = checked(
        Command::new(daemon)
            .arg("verify-nebula-withdrawals")
            .arg("--snapshot")
            .arg(publication)
            .args(["--deployment", &deployment])
            .arg("--publisher")
            .arg(publisher)
            .output()
            .unwrap(),
    );
    let snapshot: serde_json::Value = serde_json::from_slice(&verified).unwrap();
    assert_eq!(
        snapshot["pki"]["blocklist"],
        serde_json::json!(fingerprints)
    );
}

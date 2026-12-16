//! Verify the publisher and receiver boundary through the actual daemon binary.
#![cfg(all(feature = "daemon", unix, not(madsim)))]

use std::{fs, path::PathBuf, process::Command};

use prudent_core::{credentials::DidUri, identity::derive_keyset_from_seed};
use prudent_mesh::{daemon::write_keyset, trust::SiteRootPubkey};

const DAEMON: &str = env!("CARGO_BIN_EXE_prudent-meshd");

fn publisher(directory: &std::path::Path) -> (PathBuf, PathBuf) {
    let (keys, secrets) = derive_keyset_from_seed([0x42; 32]);
    let keys_dir = directory.join("keys");
    write_keyset(&keys_dir, &secrets).unwrap();
    let path = directory.join("publisher.cbor");
    let pin = SiteRootPubkey::new(
        DidUri::new("did:web:publisher.example").unwrap(),
        (&keys).into(),
    );
    fs::write(&path, pin.encode()).unwrap();
    (keys_dir, path)
}

#[test]
fn go_publisher_pin_interoperates_with_production_verification() {
    const PIN: &[u8] = include_bytes!("../../../spec/vectors/nebula-withdrawals/publisher.cbor");
    const OVERLAP: &[u8] =
        include_bytes!("../../../spec/vectors/nebula-withdrawals/positive/overlap.cbor");
    assert_eq!(SiteRootPubkey::decode(PIN).unwrap().encode(), PIN);
    let directory = tempfile::tempdir().unwrap();
    let snapshot = directory.path().join("withdrawals.cose");
    let publisher = directory.path().join("publisher.cbor");
    fs::write(&snapshot, OVERLAP).unwrap();
    fs::write(&publisher, PIN).unwrap();
    let verify = || {
        Command::new(DAEMON)
            .arg("verify-nebula-withdrawals")
            .arg("--snapshot")
            .arg(&snapshot)
            .args(["--deployment", &"21".repeat(32)])
            .arg("--publisher")
            .arg(&publisher)
            .output()
            .unwrap()
    };
    let verified = verify();
    assert!(verified.status.success());
    let expected = serde_json::json!({
        "generation": 4_294_967_297u64,
        "pki": {"blocklist": ["31".repeat(32), "32".repeat(32)]},
        "withdrawn_subjects_without_records": 2,
    });
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&verified.stdout).unwrap(),
        expected
    );

    let mut extra_pin_field = vec![0xa7];
    extra_pin_field.extend_from_slice(&PIN[1..4]);
    extra_pin_field.extend_from_slice(b"\x64xtra\x00");
    extra_pin_field.extend_from_slice(&PIN[4..]);
    fs::write(&publisher, extra_pin_field).unwrap();
    let denied = verify();
    assert!(!denied.status.success() && denied.stdout.is_empty());
}

#[test]
fn signed_inventory_is_released_only_for_the_configured_deployment() {
    let directory = tempfile::tempdir().unwrap();
    let (keys_dir, pin) = publisher(directory.path());
    let snapshot = directory.path().join("inventory.json");
    let signed = directory.path().join("inventory.cose");
    let deployment = "21".repeat(32);
    let expected = serde_json::json!({"generation": 3, "pki": {"blocklist": ["ab".repeat(32)]},
                                      "withdrawn_subjects_without_records": 1});
    fs::write(&snapshot, expected.to_string()).unwrap();
    let output = Command::new(DAEMON)
        .arg("sign-nebula-withdrawals")
        .arg("--snapshot")
        .arg(&snapshot)
        .args(["--deployment", &deployment])
        .arg("--publisher")
        .arg(&pin)
        .arg("--keys-dir")
        .arg(&keys_dir)
        .arg("--out")
        .arg(&signed)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let check = |deployment: &str| {
        Command::new(DAEMON)
            .arg("verify-nebula-withdrawals")
            .arg("--snapshot")
            .arg(&signed)
            .args(["--deployment", deployment])
            .arg("--publisher")
            .arg(&pin)
            .output()
            .unwrap()
    };
    let verified = check(&deployment);
    assert!(
        verified.status.success(),
        "{}",
        String::from_utf8_lossy(&verified.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&verified.stdout).unwrap(),
        expected
    );
    let denied = check(&"22".repeat(32));
    assert!(!denied.status.success() && denied.stdout.is_empty());
    let mut bytes = fs::read(&signed).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&signed, bytes).unwrap();
    let denied = check(&deployment);
    assert!(!denied.status.success() && denied.stdout.is_empty());
}

#[test]
#[ignore = "requires Python 3 for the field evidence CLI"]
fn pilot_withdrawal_evidence_checks_the_production_publication() {
    let directory = tempfile::tempdir().unwrap();
    let (keys, pin) = publisher(directory.path());
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../dev/federation-testbed/tests/test_pilot_withdrawal.py");
    let python = std::env::var_os("PRUDENT_NEBULA_LAB_PYTHON").unwrap_or_else(|| "python3".into());
    let result = Command::new(python)
        .arg("-B")
        .arg(script)
        .arg("PilotWithdrawalTests.test_production_snapshot")
        .env("PRUDENT_FIELD_TEST_MESHD", DAEMON)
        .env("PRUDENT_FIELD_TEST_PUBLISHER", pin)
        .env("PRUDENT_FIELD_TEST_KEYS", keys)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
#[ignore = "requires the Prudent lab authority, Nebula v1.12.0, OpenSSL, PyYAML and Linux network namespaces"]
fn signed_snapshot_drives_the_live_nebula_receiver() {
    let directory = tempfile::tempdir().unwrap();
    let (keys, pin) = publisher(directory.path());
    let bin_dir =
        std::env::var_os("PRUDENT_NEBULA_LAB_BIN_DIR").expect("set PRUDENT_NEBULA_LAB_BIN_DIR");
    let authority = std::env::var_os("PRUDENT_NEBULA_LAB_AUTHORITY").expect(
        "set PRUDENT_NEBULA_LAB_AUTHORITY to the built prudent-nebula-lab-authority example",
    );
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../dev/federation-testbed/scripts/probe-nebula-receiver.py");
    let simplex_dir = std::env::var_os("PRUDENT_SIMPLEX_LAB_BIN_DIR");
    let caddy = std::env::var_os("PRUDENT_NEBULA_LAB_CADDY");
    let python = std::env::var_os("PRUDENT_NEBULA_LAB_PYTHON").unwrap_or_else(|| "python3".into());
    let mut command = Command::new(python);
    command
        .args(["-B"])
        .arg(script)
        .arg("--bin-dir")
        .arg(bin_dir)
        .arg("--authority-fixture")
        .arg(authority)
        .arg("--signing-fixture")
        .arg(DAEMON)
        .arg(keys)
        .arg(pin);
    if let Some(dir) = &simplex_dir {
        command.arg("--simplex-bin-dir").arg(dir);
    }
    if let Some(binary) = &caddy {
        command.arg("--caddy").arg(binary);
    }
    let result = command.output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["signed_authority"], true);
    assert_eq!(report["signed_authority_federation"], true);
    assert_eq!(report["signed_authority_status_failure_isolated"], true);
    assert_eq!(report["signed_delivery"], true);
    assert_eq!(report["mutual_tls_delivery"], true);
    assert_eq!(report["approved_origin_staged_withdrawal"], caddy.is_some());
    assert_eq!(report["pending_reload_recovered_without_publisher"], true);
    assert_eq!(report["atomic_publication"], true);
    assert_eq!(report["inventory_recovery_checked"], true);
    assert_eq!(report["clock_regression_blocked_issuance"], true);
    assert_eq!(report["clock_regression_permitted_withdrawal"], true);
    assert_eq!(report["expired_certificate_suppressed_at_release"], true);
    assert_eq!(
        report["regressed_clock_suppressed_certificate_at_release"],
        true
    );
    assert_eq!(report["withdrawal_suppressed_certificate_at_release"], true);
    assert_eq!(report["retirement_suppressed_certificate_at_release"], true);
    assert_eq!(report["missing_publication_recovery_checked"], true);
    assert_eq!(report["missing_publication_signer_floor_checked"], true);
    assert_eq!(report["approved_reference_inventory_checked"], true);
    assert_eq!(report["recovery_checked_signer_floor"], true);
    assert_eq!(report["new_access_after_restart"], "denied");
    assert_eq!(report["retained_control"], "allowed");
    let receivers = report["receiver_outcomes"].as_object().unwrap();
    assert_eq!(receivers.len(), 2);
    for name in ["1", "5"] {
        let receiver = &receivers[name];
        assert_eq!(receiver["acknowledged_generation"], 3);
        assert_eq!(receiver["new_access_after_restart"], "denied");
        assert_eq!(receiver["retained_control"], "allowed");
        assert_eq!(
            receiver["older_receiver_config_restore"],
            "denies_preserved"
        );
        for family in ["ipv4", "ipv6"] {
            let paths = &receiver[family];
            assert_eq!(paths["tcp_and_udp_before_withdrawal"], "delivered");
            assert_eq!(paths["established_tcp_after_withdrawal"], "denied");
            assert_eq!(paths["fresh_tcp_and_udp_after_withdrawal"], "denied");
            assert_eq!(paths["fresh_tcp_and_udp_after_restart"], "denied");
            assert_eq!(paths["retained_tcp_and_udp"], "delivered");
        }
        let times = [
            report["issuer_decision_observation_window_ms"]
                .as_u64()
                .unwrap(),
            receiver["decision_to_ack_ms"].as_u64().unwrap(),
            receiver["decision_to_established_denial_ms"]
                .as_u64()
                .unwrap(),
            receiver["decision_to_ipv6_established_denial_ms"]
                .as_u64()
                .unwrap(),
            receiver["decision_to_fresh_denial_ms"].as_u64().unwrap(),
        ];
        assert!(times.windows(2).all(|pair| pair[0] <= pair[1]));
    }
    assert_eq!(
        receivers["5"]["older_continuity_restore_offline"],
        "approved_denies_restored_before_start"
    );
    assert!(
        receivers["5"]["decision_to_ack_ms"].as_u64().unwrap()
            >= receivers["1"]["decision_to_established_denial_ms"]
                .as_u64()
                .unwrap()
    );
    let partitioned = &receivers["5"];
    assert_eq!(partitioned["publisher_fetch_during_partition"], "failed");
    assert_eq!(partitioned["last_acknowledged_during_partition"], 2);
    assert_eq!(
        partitioned["established_and_new_access_during_partition"],
        "allowed"
    );
    assert!(
        partitioned["reconnect_to_established_denial_ms"]
            .as_u64()
            .unwrap()
            >= partitioned["reconnect_to_ack_ms"].as_u64().unwrap()
    );
    assert!(
        partitioned["reconnect_to_fresh_denial_ms"]
            .as_u64()
            .unwrap()
            >= partitioned["reconnect_to_established_denial_ms"]
                .as_u64()
                .unwrap()
    );
    assert_eq!(partitioned["new_access_after_reconnect"], "denied");
    let cold = &report["cold_receiver_provisioning"];
    assert_eq!(cold["stale_snapshot"], "rejected");
    assert_eq!(cold["generation_staged_before_start"], 3);
    assert_eq!(cold["withdrawn_client_at_first_start"], "denied");
    assert_eq!(cold["retained_client_at_first_start"], "allowed");
    assert_eq!(cold["live_reload_acknowledged"], false);
    let recovered = &cold["lost_state_recovery"];
    assert_eq!(recovered["surviving_fragment_preserved"], true);
    assert_eq!(
        recovered["fresh_access_after_recovery"],
        "withdrawn_denied_retained_allowed"
    );
    assert_eq!(recovered["live_reload_acknowledged"], true);
    let fleet = &report["fleet_acknowledgements"];
    assert_eq!(fleet["partitioned_receiver"], "different_inventory");
    assert_eq!(fleet["missing_receiver"], "missing");
    let pending = &fleet["pending_after_restart"];
    assert_eq!(pending["receiver-1"], "wrong_collection");
    assert_eq!(pending["receiver-5"], "reload_unconfirmed");
    let restarted = &fleet["after_restart"];
    assert_eq!(restarted["generation"], 3);
    assert_eq!(restarted["complete"], true);
    assert_eq!(restarted["receivers"]["receiver-1"], "acknowledged");
    assert_eq!(restarted["receivers"]["receiver-5"], "acknowledged");
    let expiry = report["expiry_with_publisher_offline"].as_object().unwrap();
    assert_eq!(expiry.len(), 2);
    for name in ["1", "5"] {
        assert_eq!(expiry[name]["established_after_expiry"], "denied");
        assert_eq!(expiry[name]["new_access_after_restart"], "denied");
        assert_eq!(expiry[name]["unexpired_control"], "allowed");
    }
    let expiry_projection = &report["expiry_projected_from_signed_status"];
    assert!(
        expiry_projection["certificate_cutoff_lead_ms"]
            .as_u64()
            .unwrap()
            < 2000
    );
    assert_eq!(
        expiry_projection["same_manifest_after_cutoff"],
        "issuance_denied"
    );
    let rotation = report["ca_retirement"].as_object().unwrap();
    assert_eq!(rotation.len(), 2);
    for name in ["1", "5"] {
        assert_eq!(rotation[name]["old_ca_established"], "denied");
        assert_eq!(rotation[name]["old_ca_new_access"], "denied");
        assert_eq!(rotation[name]["renewed_client"], "allowed");
        assert_eq!(rotation[name]["renewal_only_fresh_access"], "allowed");
    }
    if simplex_dir.is_some() {
        let simplex = &report["simplex"];
        for phase in ["before-restart", "after-restart"] {
            for role in ["original", "additional"] {
                assert_eq!(
                    simplex["active_contacts"][phase][role],
                    "enabled_in_both_directions_at_both_endpoints"
                );
            }
        }
        let changed = &simplex["changed_app_key"];
        assert_eq!(changed["same_network_endpoint"], true);
        assert_eq!(changed["prior_verification_inherited"], false);
        assert_eq!(changed["prior_code_rejected_at_both_endpoints"], true);
        assert_eq!(changed["fresh_verification_preserved_after_restart"], true);
        assert_eq!(
            changed["direct_delivery_after_restart"],
            "delivered_both_directions"
        );
        let separate_group = &simplex["separate_group"];
        assert_eq!(separate_group["uninvited_join"], "rejected");
        assert_eq!(
            separate_group["private_delivery"],
            "delivered_both_directions"
        );
        assert_eq!(
            separate_group["private_delivery_to_uninvited_contact"],
            "not_observed_for_8_seconds"
        );
        assert_eq!(
            separate_group["other_group_delivery_to_contact"],
            "delivered"
        );
        assert_eq!(separate_group["direct_contact_delivery"], "delivered");
        let sender = &simplex["group_sender_attribution"];
        assert_eq!(sender["same_display_name"], true);
        assert_eq!(sender["separately_verified_contacts"], 2);
        assert_eq!(
            sender["identical_messages_attributed_to_distinct_group_members"],
            2
        );
        let replacement = &simplex["replacement_after_withdrawal"];
        for contact in [simplex, changed, replacement] {
            for phase in ["before-restart", "after-restart"] {
                assert_eq!(
                    contact["direct_ratchets"][phase],
                    "enabled_in_both_directions_at_both_endpoints"
                );
            }
        }
        assert_eq!(replacement["fresh_admission_at_both_receivers"], true);
        assert_eq!(
            replacement["withdrawn_device_still_denied_at_both_receivers"],
            true
        );
        assert_eq!(replacement["same_display_name_separate_contact"], true);
        assert_eq!(replacement["prior_verification_inherited"], false);
        assert_eq!(replacement["prior_contact_code"], "rejected");
        assert_eq!(
            replacement["replacement_contact_code"],
            "verified_on_both_endpoints"
        );
        assert_eq!(
            replacement["replacement_direct_delivery"],
            "delivered_both_directions"
        );
        assert_eq!(
            replacement["old_contact_delivery_to_replacement"],
            "not_observed_for_8_seconds"
        );
        assert_eq!(
            replacement["verification_preserved_after_client_restart"],
            true
        );
        assert_eq!(
            replacement["replacement_delivery_after_client_restart"],
            "delivered_both_directions"
        );
        assert_eq!(
            replacement["old_contact_delivery_after_client_restart"],
            "not_observed_for_8_seconds"
        );
        assert_eq!(simplex["previously_verified_contact"], true);
        let online = &simplex["group_removal_online"];
        let routed_outage = &simplex["group_removal_during_routed_outage"];
        let restarted_client = &routed_outage["removed_client_restart"];
        for group in [online, routed_outage] {
            assert_eq!(&group["sender_attribution"], sender);
            assert_eq!(group["all_members_received_before_removal"], true);
            assert_eq!(
                group["all_members_downloaded_attachment_before_removal"],
                true
            );
        }
        assert_eq!(restarted_client["direct_contact_code_preserved"], true);
        for (case, group) in [
            ("online", online),
            ("routed_outage", routed_outage),
            ("restarted_client", restarted_client),
        ] {
            assert_eq!(group["removed_member_group_send"], "rejected", "{case}");
            assert_eq!(
                group["retained_group_attachment_bytes_verified"], 131_072,
                "{case}"
            );
            assert_eq!(
                group["removed_member_direct_attachment_bytes_verified"], 131_072,
                "{case}"
            );
            assert_eq!(
                group["new_group_delivery_to_removed_member"], "not_observed_for_8_seconds",
                "{case}"
            );
            assert_eq!(
                group["new_group_attachment_offer_to_removed_member"], "not_observed_for_8_seconds",
                "{case}"
            );
            for field in [
                "remaining_members_group_delivery",
                "removed_member_direct_delivery",
            ] {
                assert_eq!(group[field], "delivered_both_directions", "{case}");
            }
        }
        assert_eq!(simplex["routed_member_verified_end_to_end"], true);
        let relay = &simplex["remote_relay_integrity"];
        assert_eq!(relay["verified_correspondents"], 2);
        assert_eq!(relay["corrupted_relay_attachment_rejected"], true);
        assert_eq!(relay["healthy_reply_bytes_verified"], 131_072);
        assert!(
            relay["relay_files_without_fixture_plaintext"]
                .as_u64()
                .unwrap()
                > 0
        );
        assert_eq!(
            simplex["routed_member_pending_delivery_observed_during_cut"],
            false
        );
        assert_eq!(simplex["routed_member_pending_delivered_after_heal"], true);
        assert_eq!(simplex["routed_member_cut_observation_seconds"], 5);
        assert_eq!(simplex["pre_withdrawal_direct_text"], "delivered");
        assert_eq!(simplex["pre_withdrawal_xftp_bytes_verified"], 131_072);
        assert!(
            simplex["relay_files_without_fixture_plaintext"]
                .as_u64()
                .unwrap()
                > 2
        );
        assert_eq!(simplex["other_contact_code"], "rejected_before_withdrawal");
        assert_eq!(
            simplex["withdrawn_sends"],
            "accepted_locally_delivery_not_observed"
        );
        assert_eq!(
            simplex["retained_messages_after_withdrawal"],
            "delivered_both_directions"
        );
        assert_eq!(
            simplex["retained_messages_after_restart"],
            "delivered_both_directions"
        );
        for phase in ["queued_xftp_after_withdrawal", "queued_xftp_after_restart"] {
            let xftp = &simplex[phase];
            assert_eq!(xftp["queued_download_requested"], true, "{phase}");
            assert_eq!(
                xftp["withdrawn_device_file_delivery"], "not_observed_for_8_seconds",
                "{phase}"
            );
            assert_eq!(
                xftp["retained_device_file_bytes_verified"], 131_072,
                "{phase}"
            );
        }
        assert_eq!(simplex["observation_seconds_per_phase"], 8);
        assert_eq!(simplex["underlay_app_ports"], "denied");
        assert_eq!(
            simplex["routed_egress"]["guard_controls"],
            "ipv4_and_ipv6_counted"
        );
        assert_eq!(simplex["routed_egress"]["unapproved_tcp_or_udp_packets"], 0);
        assert_eq!(
            simplex["retained_messages_after_ca_retirement"],
            "delivered_both_directions"
        );
    }
    println!("{report}");
}

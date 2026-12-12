//! The operator command produces the artifact the daemon already consumes.
#![cfg(all(feature = "daemon", feature = "admission-trust", unix, not(madsim)))]

use std::{fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

use prudent_mesh::trust::VcPresentation;

#[test]
fn cli_builds_the_locked_presentation_and_preserves_existing_output() {
    let bytes = include_bytes!(
        "../../../spec/vectors/admission-carriers/positive/vc-presentation-multihop.cbor"
    );
    let fixture = VcPresentation::decode(bytes).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let member = directory.path().join("member.cbor");
    fs::write(&member, fixture.vc_cbor).unwrap();
    let write_entries = |kind: &str, entries: Vec<Vec<u8>>| {
        entries
            .into_iter()
            .enumerate()
            .map(|(index, bytes)| {
                let path = directory.path().join(format!("{kind}-{index}.cbor"));
                fs::write(&path, bytes).unwrap();
                path
            })
            .collect::<Vec<_>>()
    };
    let chain = write_entries("chain", fixture.chain_cbor);
    let groups = write_entries("group", fixture.federation_groups_cbor);
    let run = |chain: &[std::path::PathBuf], output_path: &Path| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_prudent-meshd"));
        command
            .arg("build-credential-presentation")
            .arg("--member")
            .arg(&member)
            .arg("--out")
            .arg(output_path);
        for link in chain {
            command.arg("--chain").arg(link);
        }
        for group in &groups {
            command.arg("--group").arg(group);
        }
        command.output().unwrap()
    };
    let output_path = directory.path().join("recipient.cbor");
    let first = run(&chain, &output_path);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(first.stdout.is_empty());
    assert_eq!(fs::read(&output_path).unwrap(), bytes);
    assert_eq!(
        fs::metadata(&output_path).unwrap().permissions().mode() & 0o7777,
        0o600
    );

    let refused = run(&chain, &output_path);
    assert!(!refused.status.success());
    assert!(refused.stdout.is_empty());
    assert_eq!(fs::read(&output_path).unwrap(), bytes);

    let mut wrong_order = chain.clone();
    wrong_order.swap(0, 1);
    let invalid_output = directory.path().join("invalid.cbor");
    let rejected = run(&wrong_order, &invalid_output);
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("path is discontinuous"));
    assert!(!invalid_output.exists());
    let overlong = vec![chain[0].clone(); 33];
    let rejected = run(&overlong, &invalid_output);
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("count cap"));
    assert!(!invalid_output.exists());
}

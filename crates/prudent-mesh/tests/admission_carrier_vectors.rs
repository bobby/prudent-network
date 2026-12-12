//! Locked wire shapes; semantic authorization is tested through real carriers.
#![cfg(all(feature = "admission-trust", feature = "admission-bootstrap"))]
use prudent_mesh::{
    bootstrap::types::SignedBootstrapList,
    trust::{VcPresentation, VcResult},
};
use std::path::Path;
#[test]
fn locked_admission_carriers_reject_all_invalid_shapes_and_preserve_valid_bytes() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/admission-carriers");
    let mut checked = 0;
    for (dir, valid) in [("positive", true), ("negative", false)] {
        for item in std::fs::read_dir(root.join(dir)).unwrap() {
            let path = item.unwrap().path();
            let name = path.file_name().unwrap().to_str().unwrap();
            let bytes = std::fs::read(&path).unwrap();
            let roundtrip = if name.starts_with("vc-presentation-") {
                VcPresentation::decode(&bytes)
                    .and_then(|v| v.encode())
                    .map_err(|e| e.to_string())
            } else if name.starts_with("vc-result-") {
                VcResult::decode(&bytes)
                    .map(|v| v.encode())
                    .map_err(|e| e.to_string())
            } else if name.starts_with("signed-bootstrap-") {
                SignedBootstrapList::decode(&bytes)
                    .and_then(|v| v.encode())
                    .map_err(|e| e.to_string())
            } else {
                panic!("unknown fixture {name}")
            };
            if valid {
                assert_eq!(
                    roundtrip.unwrap_or_else(|e| panic!("{name}: {e}")),
                    bytes,
                    "{name}"
                );
            } else {
                assert!(roundtrip.is_err(), "accepted {name}");
            }
            checked += 1;
        }
    }
    assert_eq!(checked, 27, "corpus must be reviewed when changed");
}
#[test]
fn public_presentation_encoding_checks_count_field_and_aggregate_budgets() {
    use prudent_core::credentials::MAX_PRESENTED_CREDENTIAL_BYTES as LIMIT;
    let mut p = VcPresentation {
        vc_cbor: vec![0; LIMIT],
        chain_cbor: vec![],
        federation_groups_cbor: vec![],
    };
    assert!(p.encode().is_ok());
    p.vc_cbor.push(0);
    assert!(p.encode().is_err());
    p.vc_cbor.clear();
    p.chain_cbor = vec![vec![]; 32];
    p.federation_groups_cbor = vec![vec![]; 32];
    assert!(p.encode().is_ok());
    p.chain_cbor.push(vec![]);
    assert!(p.encode().is_err());
    p.chain_cbor.pop();
    p.federation_groups_cbor.push(vec![]);
    assert!(p.encode().is_err());
    p.federation_groups_cbor.clear();
    p.chain_cbor = vec![vec![0; LIMIT]; 8];
    assert!(
        p.encode().is_err(),
        "framing pushes exact raw budget over aggregate cap"
    );
    p.chain_cbor.pop();
    assert!(p.encode().is_ok());
    assert!(VcPresentation::decode(&vec![0; 512 * 1024 + 1]).is_err());
    assert!(
        VcResult::decode(&[0; prudent_mesh::trust::vc_present::MAX_VC_RESULT_BYTES + 1]).is_err()
    );
}
#[test]
fn credential_carrier_debug_does_not_dump_private_bundle_bytes() {
    let secret = b"PRIVATE-SYNTHETIC-CREDENTIAL";
    let p = VcPresentation {
        vc_cbor: secret.to_vec(),
        chain_cbor: vec![secret.to_vec()],
        federation_groups_cbor: vec![secret.to_vec()],
    };
    let debug = format!("{p:?}");
    assert!(!debug.contains("PRIVATE"));
    assert!(!debug.contains("80, 82, 73"));
    assert!(debug.contains("chain_entries: 1"));
    assert!(debug.contains("group_entries: 1"));
}

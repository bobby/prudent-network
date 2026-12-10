//! Reciprocal standard-note witnesses through production pinning/verification.
use prudent_admission::transparency::{verify_signed_checkpoint, PinnedContentLog};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Witness {
    name: String,
    verifier_key: String,
    expected_origin: String,
    note: String,
    log_id: String,
    root_hash: String,
    tree_size: u64,
    want_go_note: bool,
    want_pin: bool,
    want_checkpoint: bool,
}
const GO: &str = include_str!("../../../spec/vectors/checkpoint/go-witnesses.json");
const RUST: &str = include_str!("../../../spec/vectors/checkpoint/rust-witnesses.json");
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn check(raw: &str) {
    let fixtures: Vec<Witness> = serde_json::from_str(raw).expect("public fixture corpus");
    assert!(fixtures.len() <= 64);
    for w in fixtures {
        assert!(
            !w.want_checkpoint || w.want_go_note,
            "{}: positive must pass independent signature oracle",
            w.name
        );
        let pin = PinnedContentLog::new(w.expected_origin.clone(), w.verifier_key.clone());
        assert_eq!(pin.is_ok(), w.want_pin, "{}: pin result", w.name);
        if let Ok(pin) = pin {
            assert_eq!(hex(&pin.id().0), w.log_id, "{}: full log ID", w.name);
        }
        let result = verify_signed_checkpoint(
            w.note.as_bytes(),
            &w.verifier_key,
            Some(&w.expected_origin),
            1234,
        );
        assert_eq!(result.is_ok(), w.want_checkpoint, "{}: {result:?}", w.name);
        if let Ok(cp) = result {
            assert_eq!(cp.origin, w.expected_origin, "{}", w.name);
            assert_eq!(cp.tree_size, w.tree_size, "{}", w.name);
            assert_eq!(hex(&cp.root_hash), w.root_hash, "{}", w.name);
            assert_eq!(
                cp.note_bytes,
                w.note.as_bytes(),
                "{}: preserve exact note",
                w.name
            );
            assert_eq!(
                cp.observed_at, 1234,
                "{}: signed extensions do not set freshness",
                w.name
            );
        }
    }
}
#[test]
fn go_witnesses_through_production_verifier() {
    check(GO);
}
#[test]
fn rust_witnesses_through_production_verifier() {
    check(RUST);
}
#[test]
fn reciprocal_producers_are_byte_equal() {
    let go: Vec<Witness> = serde_json::from_str(GO).unwrap();
    let rust: Vec<Witness> = serde_json::from_str(RUST).unwrap();
    for r in rust {
        let g = go
            .iter()
            .find(|g| g.name == r.name)
            .expect("matching independent Go witness");
        assert!(g.verifier_key.splitn(3, '+').nth(2).unwrap().contains('+'));
        assert_eq!(r.verifier_key, g.verifier_key);
        assert_eq!(r.note.as_bytes(), g.note.as_bytes());
        assert_eq!(r.log_id, g.log_id);
    }
}

#[test]
fn resource_and_duplicate_failures_remain_distinct() {
    use prudent_admission::transparency::ProofError;
    let go: Vec<Witness> = serde_json::from_str(GO).unwrap();
    for name in [
        "too-many-signatures",
        "too-many-extensions",
        "line-over-limit",
        "duplicate-known-signer",
        "duplicate-unknown-signer",
        "key-name-256",
        "unknown-key-name-over-limit",
        "oversize-verifier-key",
    ] {
        let w = go.iter().find(|w| w.name == name).unwrap();
        let e = verify_signed_checkpoint(
            w.note.as_bytes(),
            &w.verifier_key,
            Some(&w.expected_origin),
            1234,
        )
        .unwrap_err();
        assert!(
            match name {
                "too-many-signatures" => matches!(e, ProofError::CheckpointTooManySignatures),
                "too-many-extensions" => matches!(e, ProofError::CheckpointTooManyExtensions),
                "line-over-limit" =>
                    matches!(e, ProofError::CheckpointFieldTooLarge { field: "line", .. }),
                "key-name-256" => matches!(
                    e,
                    ProofError::CheckpointFieldTooLarge {
                        field: "verifier name",
                        ..
                    }
                ),
                "unknown-key-name-over-limit" => matches!(
                    e,
                    ProofError::CheckpointFieldTooLarge {
                        field: "signer name",
                        ..
                    }
                ),
                "oversize-verifier-key" => matches!(e, ProofError::CheckpointVerifierTooLarge),
                _ => matches!(e, ProofError::CheckpointDuplicateSigner),
            },
            "{name}: {e:?}"
        );
    }
}

#![cfg(feature = "crypto")]
use prudent_core::{
    codec::{cose::HybridEnvelope44, CoseContext, CosePurpose},
    identity::{derive_keyset_from_seed, KeySetBytes},
    transparency::{
        AnchorEntropy, AnchorRequest, CommitmentError, CommitmentOpening, LogBinding,
        MAX_LOG_ARTIFACT_BYTES, MAX_REKOR_ENTRY_BYTES,
    },
};

fn artifact() -> (Vec<u8>, KeySetBytes) {
    let (pk, sk) = derive_keyset_from_seed([0x69; 32]);
    let env = HybridEnvelope44::sign(
        b"private synthetic membership assertion".to_vec(),
        CosePurpose::MemberVc,
        &sk.ed25519,
        &sk.mldsa,
    )
    .expect("sign");
    (env.encode().expect("encode"), (&pk).into())
}
#[test]
fn complete_artifact_and_expected_context_are_committed() {
    let (wire, issuer) = artifact();
    let opening = CommitmentOpening::new([0xa1; 32]);
    let log = [0x42; 32];
    let binding =
        LogBinding::new(&wire, CosePurpose::MemberVc, &issuer, &log, &opening).expect("binding");
    let request =
        AnchorRequest::prepare(&binding, AnchorEntropy::new([0xc1; 32])).expect("prepare");
    request.verify_for(&binding).expect("correct binding");
    assert_eq!(
        request,
        AnchorRequest::from_anchor(&binding, request.anchor()).expect("reconstruct")
    );
    let mut changed = wire.clone();
    let at = changed.len() - 1;
    changed[at] ^= 1;
    let other_opening = CommitmentOpening::new([0xa2; 32]);
    let other_log = [0x43; 32];
    let (other_issuer, _) = derive_keyset_from_seed([0x70; 32]);
    let other_issuer: KeySetBytes = (&other_issuer).into();
    let scoped =
        CoseContext::with_binding(CosePurpose::MemberVc, b"other network").expect("context");
    for alternative in [
        LogBinding::new(&changed, CosePurpose::MemberVc, &issuer, &log, &opening),
        LogBinding::new(&wire, CosePurpose::XSiteTrust, &issuer, &log, &opening),
        LogBinding::new(&wire, scoped, &issuer, &log, &opening),
        LogBinding::new(&wire, CosePurpose::MemberVc, &other_issuer, &log, &opening),
        LogBinding::new(&wire, CosePurpose::MemberVc, &issuer, &other_log, &opening),
        LogBinding::new(&wire, CosePurpose::MemberVc, &issuer, &log, &other_opening),
    ] {
        let alternative = alternative.expect("bounded");
        assert!(matches!(
            request.verify_for(&alternative),
            Err(CommitmentError::DigestMismatch)
        ));
        assert!(request.anchor().verify(&alternative).is_err());
    }
}
#[test]
fn public_entry_contains_no_private_preimage_and_has_bounded_real_json_shape() {
    let (wire, issuer) = artifact();
    let opening = CommitmentOpening::new([0xa1; 32]);
    let log = [0x42; 32];
    let binding =
        LogBinding::new(&wire, CosePurpose::MemberVc, &issuer, &log, &opening).expect("binding");
    let request =
        AnchorRequest::prepare(&binding, AnchorEntropy::new([0xc1; 32])).expect("prepare");
    for public in [request.canonicalized_body(), request.create_entry_request()] {
        assert!(public.len() <= MAX_REKOR_ENTRY_BYTES);
        let text = std::str::from_utf8(&public).expect("ASCII JSON");
        assert!(!text.contains("private synthetic membership assertion"));
        assert!(!text.contains("member-vc"));
        assert!(!public.windows(32).any(|w| w == opening.as_bytes()));
        assert!(text.contains("PKIX_ED25519_PH"));
    }
    let body = request.canonicalized_body();
    assert!(body.starts_with(b"{\"apiVersion\":\"0.0.2\",\"kind\":\"hashedrekord\""));
    assert_ne!(request.leaf_hash(), [0; 32]);
    assert!(!format!("{opening:?}").contains("161"));
}
#[test]
fn root_key_reuse_and_oversized_artifact_are_rejected() {
    let (wire, issuer) = artifact();
    let opening = CommitmentOpening::new([0xa1; 32]);
    let log = [0x42; 32];
    let binding =
        LogBinding::new(&wire, CosePurpose::MemberVc, &issuer, &log, &opening).expect("binding");
    let (_, root) = derive_keyset_from_seed([0x69; 32]);
    assert!(matches!(
        AnchorRequest::prepare(&binding, AnchorEntropy::new(root.ed25519.to_bytes())),
        Err(CommitmentError::AuthorityKeyReuse)
    ));
    for wire in [vec![], vec![0; MAX_LOG_ARTIFACT_BYTES + 1]] {
        assert!(matches!(
            LogBinding::new(&wire, CosePurpose::MemberVc, &issuer, &log, &opening),
            Err(CommitmentError::ArtifactSize { .. })
        ));
    }
}

#[test]
fn independent_go_and_rust_rekor_entry_witnesses_match_exactly() {
    use prudent_core::transparency::LogAnchor;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors");
    let dir = root.join("transparency");
    for producer in ["rust", "go"] {
        let manifest: serde_json::Value = serde_json::from_slice(
            &std::fs::read(dir.join(format!("{producer}-witness.json"))).expect("manifest"),
        )
        .expect("JSON");
        assert_eq!(manifest.as_object().expect("object").len(), 14);
        let text = |field: &str| manifest[field].as_str().expect("string field");
        let bytes = |field: &str| hex::decode(text(field)).expect("hex");
        let keys = bytes("issuer_keys");
        assert_eq!(keys.len(), 2560);
        let issuer = KeySetBytes {
            ed25519: keys[..32].try_into().expect("ed"),
            mldsa: keys[32..1344].to_vec(),
            x25519: keys[1344..1376].try_into().expect("x"),
            mlkem: keys[1376..].to_vec(),
        };
        assert_eq!(
            issuer
                .thumbprint()
                .expect("thumbprint")
                .as_bytes()
                .as_slice(),
            bytes("issuer_thumbprint")
        );
        let artifact = std::fs::read(root.join(text("artifact"))).expect("artifact");
        assert_eq!(text("purpose"), "member-vc");
        let scope = bytes("binding");
        let ctx = CoseContext::with_binding(CosePurpose::MemberVc, &scope).expect("context");
        let log: [u8; 32] = bytes("log_id").try_into().expect("log");
        let opening = CommitmentOpening::new(bytes("opening").try_into().expect("opening"));
        let binding = LogBinding::new(&artifact, ctx, &issuer, &log, &opening).expect("binding");
        assert_eq!(
            binding.digest().expect("digest").as_slice(),
            bytes("commitment")
        );
        let anchor = LogAnchor {
            public_key: bytes("anchor_public").try_into().expect("pub"),
            signature: bytes("anchor_signature").try_into().expect("sig"),
        };
        let request = AnchorRequest::from_anchor(&binding, anchor)
            .expect("independent Ed25519ph verification");
        assert_eq!(request.leaf_hash().as_slice(), bytes("leaf_hash"));
        let generated = AnchorRequest::prepare(
            &binding,
            AnchorEntropy::new(bytes("anchor_seed").try_into().expect("public test seed")),
        )
        .expect("regenerate");
        assert_eq!(
            generated, request,
            "deterministic signatures must agree with Go"
        );
        let body = std::fs::read(dir.join(text("entry"))).expect("entry");
        let http = std::fs::read(dir.join(text("request"))).expect("request");
        assert_eq!(request.canonicalized_body(), body);
        assert_eq!(request.create_entry_request(), http);
        let body: serde_json::Value = serde_json::from_slice(&body).expect("entry JSON");
        assert_eq!(
            body["spec"]["hashedRekordV002"]["data"]["algorithm"],
            "SHA2_512"
        );
        assert_eq!(
            body["spec"]["hashedRekordV002"]["signature"]["verifier"]["keyDetails"],
            "PKIX_ED25519_PH"
        );
    }
}

fn detached_fixture() -> (
    prudent_core::transparency::LoggedEnvelope44,
    KeySetBytes,
    [u8; 32],
) {
    use prudent_core::transparency::{
        CheckpointRef, ContentInclusion, LoggedEnvelope44, TransparencyReceipt,
    };
    let (wire, issuer) = artifact();
    let opening = CommitmentOpening::new([0xa1; 32]);
    let log = [0x42; 32];
    let binding =
        LogBinding::new(&wire, CosePurpose::MemberVc, &issuer, &log, &opening).expect("binding");
    let request =
        AnchorRequest::prepare(&binding, AnchorEntropy::new([0xc1; 32])).expect("request");
    let receipt = TransparencyReceipt {
        anchor: request.anchor(),
        inclusion: ContentInclusion {
            log_id: log,
            log_index: 0,
            merkle_path: vec![],
            checkpoint: CheckpointRef {
                tree_size: 1,
                root_hash: request.leaf_hash(),
            },
        },
    };
    (
        LoggedEnvelope44 {
            envelope: HybridEnvelope44::decode(&wire).expect("artifact"),
            opening,
            receipt,
        },
        issuer,
        log,
    )
}
#[test]
fn detached_bundle_roundtrip_and_expected_leaf_authentication() {
    use prudent_core::transparency::{BundleError, LoggedEnvelope44};
    let (bundle, issuer, log) = detached_fixture();
    let wire = bundle.encode().expect("bundle");
    let decoded = LoggedEnvelope44::decode(&wire).expect("decode");
    assert_eq!(decoded, bundle);
    assert_eq!(
        decoded
            .expected_leaf(CosePurpose::MemberVc, &issuer, &log)
            .expect("leaf"),
        decoded.receipt.inclusion.checkpoint.root_hash
    );
    assert!(matches!(
        decoded.expected_leaf(CosePurpose::MemberVc, &issuer, &[1; 32]),
        Err(BundleError::LogMismatch)
    ));
    assert!(decoded
        .expected_leaf(CosePurpose::XSiteTrust, &issuer, &log)
        .is_err());
    assert!(!format!("{decoded:?}").contains("private synthetic"));
    let mut modified = decoded;
    modified.envelope.payload.push(0);
    assert!(modified
        .expected_leaf(CosePurpose::MemberVc, &issuer, &log)
        .is_err());
}
#[test]
fn detached_bundle_rejects_extensions_noncanonical_and_proof_budgets() {
    use prudent_core::transparency::{BundleError, LoggedEnvelope44};
    let (mut bundle, _, _) = detached_fixture();
    let wire = bundle.encode().expect("bundle");
    let mut nonminimal = vec![0xb8, 0x04];
    nonminimal.extend_from_slice(&wire[1..]);
    assert!(LoggedEnvelope44::decode(&nonminimal).is_err());
    assert!(LoggedEnvelope44::decode_with_limit(&wire, wire.len() - 1).is_err());
    let cbor = prudent_core::codec::cbor::decode(&wire).expect("cbor");
    let dcbor::CBORCase::Map(mut m) = cbor.into_case() else {
        panic!("map")
    };
    m.insert(99u64, 0u64);
    assert!(LoggedEnvelope44::decode(&dcbor::CBOR::from(m).to_cbor_data()).is_err());
    bundle.receipt.inclusion.merkle_path = vec![[0; 32]; 33];
    assert!(matches!(
        bundle.encode(),
        Err(BundleError::ProofTooLong(33))
    ));
    bundle.receipt.inclusion.merkle_path.clear();
    bundle.receipt.inclusion.log_index = 1;
    assert!(matches!(bundle.encode(), Err(BundleError::Index { .. })));
}

#[test]
fn locked_detached_bundle_and_rejection_corpus_match_production_decoder() {
    use prudent_core::transparency::LoggedEnvelope44;
    let root =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/transparency");
    let bytes = std::fs::read(root.join("positive/rust-logged44.cbor")).expect("locked bundle");
    let bundle = LoggedEnvelope44::decode(&bytes).expect("positive");
    assert_eq!(bundle.encode().expect("encode"), bytes);
    let (_, issuer) = artifact();
    let context =
        CoseContext::with_binding(CosePurpose::MemberVc, b"expected community/network context")
            .expect("context");
    bundle
        .envelope
        .verify_bytes(context, &issuer.ed25519, &issuer.mldsa)
        .expect("actual authority signature");
    assert_eq!(
        bundle
            .expected_leaf(context, &issuer, &[0x42; 32])
            .expect("private binding"),
        bundle.receipt.inclusion.checkpoint.root_hash
    );
    let two_leaf = LoggedEnvelope44::decode(
        &std::fs::read(root.join("positive/rust-logged44-two-leaf.cbor"))
            .expect("two-leaf fixture"),
    )
    .expect("nonempty path");
    assert_eq!(
        two_leaf
            .expected_leaf(context, &issuer, &[0x42; 32])
            .expect("same committed artifact"),
        bundle
            .expected_leaf(context, &issuer, &[0x42; 32])
            .expect("leaf")
    );
    assert_eq!(two_leaf.receipt.inclusion.checkpoint.tree_size, 2);
    assert_eq!(two_leaf.receipt.inclusion.merkle_path.len(), 1);
    for name in [
        "missing-receipt",
        "bare-cose",
        "single-leg",
        "proof-too-long",
    ] {
        let bytes = std::fs::read(root.join(format!("negative/{name}.cbor"))).expect("negative");
        assert!(LoggedEnvelope44::decode(&bytes).is_err(), "{name} accepted");
    }
}

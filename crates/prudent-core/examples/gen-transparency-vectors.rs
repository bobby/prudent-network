//! Public synthetic independent transparency witnesses (ADR-0091).
use prudent_core::{
    codec::{CoseContext, CosePurpose},
    identity::{derive_keyset_from_seed, KeySetBytes},
    transparency::{AnchorEntropy, AnchorRequest, CommitmentOpening, LogBinding},
};
use std::{fs, path::Path};
fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}
fn main() {
    let root = Path::new("spec/vectors");
    let dir = root.join("transparency");
    fs::create_dir_all(&dir).expect("mkdir");
    let artifact_path = "cose/interop/rust-hybrid44-bound.cbor";
    let artifact = fs::read(root.join(artifact_path)).expect("artifact");
    let (issuer, _) = derive_keyset_from_seed([0x69; 32]);
    let issuer: KeySetBytes = (&issuer).into();
    let context_binding = b"expected community/network context";
    let ctx = CoseContext::with_binding(CosePurpose::MemberVc, context_binding).expect("context");
    let opening = CommitmentOpening::new([0xa1; 32]);
    let log_id = [0x42; 32];
    let anchor_seed = [0xc1; 32];
    let binding = LogBinding::new(&artifact, ctx, &issuer, &log_id, &opening).expect("binding");
    let request =
        AnchorRequest::prepare(&binding, AnchorEntropy::new(anchor_seed)).expect("prepare");
    fs::write(dir.join("rust-entry.json"), request.canonicalized_body()).expect("entry");
    fs::write(
        dir.join("rust-request.json"),
        request.create_entry_request(),
    )
    .expect("request");
    let anchor = request.anchor();
    let manifest = format!(
        concat!("{{\n",
      "  \"artifact\": \"{}\",\n  \"purpose\": \"member-vc\",\n  \"binding\": \"{}\",\n",
      "  \"issuer_keys\": \"{}\",\n  \"issuer_thumbprint\": \"{}\",\n  \"log_id\": \"{}\",\n",
      "  \"opening\": \"{}\",\n  \"anchor_seed\": \"{}\",\n  \"commitment\": \"{}\",\n",
      "  \"anchor_public\": \"{}\",\n  \"anchor_signature\": \"{}\",\n  \"leaf_hash\": \"{}\",\n",
      "  \"entry\": \"rust-entry.json\",\n  \"request\": \"rust-request.json\"\n}}\n"),
        artifact_path,
        hex(context_binding),
        hex(&issuer.four_pubkey_ikm().expect("keys")),
        hex(issuer.thumbprint().expect("thumbprint").as_bytes()),
        hex(&log_id),
        hex(opening.as_bytes()),
        hex(&anchor_seed),
        hex(request.digest()),
        hex(&anchor.public_key),
        hex(&anchor.signature),
        hex(&request.leaf_hash())
    );
    use dcbor::{ByteString, CBORCase, Map, CBOR};
    use prudent_core::{
        codec::cose::HybridEnvelope44,
        transparency::{CheckpointRef, ContentInclusion, LoggedEnvelope44, TransparencyReceipt},
    };
    let positive = dir.join("positive");
    let negative = dir.join("negative");
    fs::create_dir_all(&positive).expect("positive");
    fs::create_dir_all(&negative).expect("negative");
    let other_opening = CommitmentOpening::new([0xa2; 32]);
    let other_binding = LogBinding::new(&artifact, ctx, &issuer, &log_id, &other_opening)
        .expect("second entry binding");
    let other_request = AnchorRequest::prepare(&other_binding, AnchorEntropy::new([0xc2; 32]))
        .expect("second entry");
    let bundle = LoggedEnvelope44 {
        envelope: HybridEnvelope44::decode(&artifact).expect("COSE"),
        opening,
        receipt: TransparencyReceipt {
            anchor,
            inclusion: ContentInclusion {
                log_id,
                log_index: 0,
                merkle_path: vec![],
                checkpoint: CheckpointRef {
                    tree_size: 1,
                    root_hash: request.leaf_hash(),
                },
            },
        },
    };
    let wire = bundle.encode().expect("bundle");
    fs::write(positive.join("rust-logged44.cbor"), &wire).expect("locked bundle");
    use sha2::{Digest as _, Sha256};
    let mut two_leaf = bundle.clone();
    two_leaf.receipt.inclusion.merkle_path = vec![other_request.leaf_hash()];
    two_leaf.receipt.inclusion.checkpoint.tree_size = 2;
    let mut parent = Sha256::new();
    parent.update([1]);
    parent.update(request.leaf_hash());
    parent.update(other_request.leaf_hash());
    two_leaf.receipt.inclusion.checkpoint.root_hash = parent.finalize().into();
    fs::write(
        positive.join("rust-logged44-two-leaf.cbor"),
        two_leaf.encode().expect("two-leaf bundle"),
    )
    .expect("locked bundle");
    fn map(value: CBOR) -> Map {
        match value.into_case() {
            CBORCase::Map(map) => map,
            _ => panic!("fixture map"),
        }
    }
    let original = map(prudent_core::codec::cbor::decode(&wire).expect("decode"));
    let mut missing = Map::new();
    for key in 0u64..3 {
        missing.insert(key, original.get::<u64, CBOR>(key).expect("field"));
    }
    fs::write(
        negative.join("missing-receipt.cbor"),
        CBOR::from(missing).to_cbor_data(),
    )
    .expect("negative");
    fs::write(negative.join("bare-cose.cbor"), &artifact).expect("negative");
    let mut single = original.clone();
    single.insert(
        1u64,
        ByteString::from(
            fs::read(root.join("cose/interop/rust-sign1-bound.cbor")).expect("single leg"),
        ),
    );
    fs::write(
        negative.join("single-leg.cbor"),
        CBOR::from(single).to_cbor_data(),
    )
    .expect("negative");
    let mut receipt = map(original.get::<u64, CBOR>(3).expect("receipt"));
    let mut proof = map(receipt.get::<u64, CBOR>(2).expect("inclusion"));
    proof.insert(
        3u64,
        (0..33)
            .map(|_| ByteString::from([0; 32].as_slice()))
            .collect::<Vec<_>>(),
    );
    receipt.insert(2u64, proof);
    let mut long = original;
    long.insert(3u64, receipt);
    fs::write(
        negative.join("proof-too-long.cbor"),
        CBOR::from(long).to_cbor_data(),
    )
    .expect("negative");
    fs::write(dir.join("rust-witness.json"), manifest).expect("manifest");
}

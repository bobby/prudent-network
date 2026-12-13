use prudent_core::{
    codec::{cose_sign1::Ed25519Envelope, CosePurpose},
    credentials::DidUri,
    identity::{derive_keyset_from_seed, KeySetBytes},
    nebula_host_key, oid4vci,
};
use prudent_mobile::{EnrollmentSigner, EnrollmentSignerError};

const PUBLIC_PEM: &[u8] = concat!(
    "-----BEGIN NEBULA X25519 PUBLIC KEY-----\n",
    "MjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjI=\n",
    "-----END NEBULA X25519 PUBLIC KEY-----\n",
)
.as_bytes();

#[test]
fn one_native_signer_supplies_both_issuer_proofs() {
    let signer = EnrollmentSigner::new(vec![0x30; 32]).expect("fixture signer");
    let keys = signer.public_keys();
    let member = KeySetBytes {
        ed25519: keys.ed25519.try_into().expect("Ed25519"),
        mldsa: keys.mldsa,
        x25519: keys.x25519.try_into().expect("X25519"),
        mlkem: keys.mlkem,
    };
    let (typed, _) = derive_keyset_from_seed([0x30; 32]);
    assert_eq!(signer.thumbprint(), typed.thumbprint().0);
    assert_eq!(member, KeySetBytes::from(&typed));
    let site = DidUri::new("did:web:site.example").expect("DID");
    let proof = signer
        .credential_proof(site.as_str().into(), "synthetic-nonce".into())
        .expect("signed credential request");
    let proof = Ed25519Envelope::decode(&proof).expect("COSE");
    assert_eq!(
        proof.payload,
        oid4vci::proof_payload("synthetic-nonce", &site).expect("issuer challenge"),
    );
    proof
        .verify(CosePurpose::Oid4vciProof, &typed.ed25519)
        .expect("issuer can verify device proof");
    let authorization = signer
        .authorize_nebula_host(vec![0x31; 32], PUBLIC_PEM.to_vec())
        .expect("host authorization");
    assert_eq!(
        authorization,
        include_bytes!("../../../spec/vectors/nebula-host-key/authorization.cbor"),
    );
    assert_eq!(
        nebula_host_key::verify(&authorization, &[0x31; 32], &member).unwrap(),
        [0x32; 32],
    );
    assert!(nebula_host_key::verify(&authorization, &[0x33; 32], &member).is_err());
}

#[test]
fn native_inputs_use_the_same_bounded_profile() {
    assert!(matches!(
        EnrollmentSigner::new(vec![0x30; 31]),
        Err(EnrollmentSignerError::Seed),
    ));
    let signer = EnrollmentSigner::new(vec![0x30; 32]).unwrap();
    assert!(matches!(
        signer.credential_proof("issuer.example".into(), "test".into()),
        Err(EnrollmentSignerError::Issuer),
    ));
    assert!(matches!(
        signer.credential_proof(
            "did:web:site.example".into(),
            "n".repeat(oid4vci::MAX_OID4VCI_TOKEN_STRING_BYTES + 1),
        ),
        Err(EnrollmentSignerError::Proof),
    ));
    assert!(matches!(
        signer.authorize_nebula_host(vec![0x31; 31], PUBLIC_PEM.to_vec()),
        Err(EnrollmentSignerError::Deployment),
    ));
    assert!(matches!(
        signer.authorize_nebula_host(vec![0x31; 32], vec![0; 193]),
        Err(EnrollmentSignerError::HostKey),
    ));
}

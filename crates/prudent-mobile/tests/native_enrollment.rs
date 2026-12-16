use prudent_core::{
    codec::{cose_sign1::Ed25519Envelope, CosePurpose},
    credentials::{AdmissionAudience, DidUri},
    identity::{derive_keyset_from_seed, KeySetBytes, PubkeyThumbprint},
    nebula_host_key, oid4vci,
};
use prudent_mobile::{EnrollmentSigner, EnrollmentSignerError};

const PUBLIC_PEM: &[u8] = concat!(
    "-----BEGIN NEBULA X25519 PUBLIC KEY-----\n",
    "MjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjI=\n",
    "-----END NEBULA X25519 PUBLIC KEY-----\n",
)
.as_bytes();

const AUDIENCE: [u8; 32] = [0x31; 32];
// SHA-256 of the independently configured https://site.example/enroll/.
const ISSUER_BASE: [u8; 32] = [
    0x34, 0x3c, 0x51, 0x3b, 0xa6, 0x96, 0x3f, 0xf0, 0x6f, 0xd5, 0xbe, 0x11, 0x87, 0x38, 0xb0, 0x1c,
    0xff, 0x61, 0x2b, 0x37, 0xb2, 0x8a, 0xd8, 0x79, 0x2e, 0xa4, 0xab, 0x62, 0x8e, 0xc3, 0x23, 0x64,
];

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
        .credential_proof(
            site.as_str().into(),
            "synthetic-nonce".into(),
            AUDIENCE.to_vec(),
            ISSUER_BASE.to_vec(),
        )
        .expect("signed credential request");
    #[cfg(not(madsim))]
    {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
        use prudent_admission::issuer::oid4vci::wallet::DeviceEnrollment;

        let (_, keys) = derive_keyset_from_seed([0x30; 32]);
        let request = DeviceEnrollment::new(&site, &keys)
            .credential_request_for_deployment(
                "synthetic-nonce",
                "https://site.example/enroll".parse().unwrap(),
                &AdmissionAudience::new(AUDIENCE).unwrap(),
            )
            .unwrap();
        assert_eq!(
            proof,
            URL_SAFE_NO_PAD.decode(request.proof.cose_sign1).unwrap()
        );
    }
    let proof = Ed25519Envelope::decode(&proof).expect("COSE");
    assert_eq!(
        proof.payload,
        oid4vci::proof_payload("synthetic-nonce", &site).expect("issuer challenge"),
    );
    let audience = AdmissionAudience::new(AUDIENCE).unwrap();
    let binding = oid4vci::DeploymentProofBinding::new(&audience, &typed.thumbprint(), ISSUER_BASE);
    proof
        .verify(binding.context(), &typed.ed25519)
        .expect("issuer can verify the scoped device proof");
    assert!(proof
        .verify(CosePurpose::Oid4vciProof, &typed.ed25519)
        .is_err());
    let foreign = AdmissionAudience::new([0x32; 32]).unwrap();
    for wrong in [
        oid4vci::DeploymentProofBinding::new(&foreign, &typed.thumbprint(), ISSUER_BASE),
        oid4vci::DeploymentProofBinding::new(&audience, &PubkeyThumbprint([0x32; 32]), ISSUER_BASE),
        oid4vci::DeploymentProofBinding::new(&audience, &typed.thumbprint(), [0x33; 32]),
    ] {
        assert!(proof.verify(wrong.context(), &typed.ed25519).is_err());
    }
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
        signer.credential_proof(
            "issuer.example".into(),
            "test".into(),
            AUDIENCE.to_vec(),
            ISSUER_BASE.to_vec()
        ),
        Err(EnrollmentSignerError::Issuer),
    ));
    assert!(matches!(
        signer.credential_proof(
            "did:web:site.example".into(),
            "n".repeat(oid4vci::MAX_OID4VCI_TOKEN_STRING_BYTES + 1),
            AUDIENCE.to_vec(),
            ISSUER_BASE.to_vec(),
        ),
        Err(EnrollmentSignerError::Proof),
    ));
    for invalid in [vec![0; 32], vec![0x31; 31]] {
        assert!(matches!(
            signer.credential_proof(
                "did:web:site.example".into(),
                "test".into(),
                invalid,
                ISSUER_BASE.to_vec()
            ),
            Err(EnrollmentSignerError::Deployment),
        ));
    }
    assert!(matches!(
        signer.credential_proof(
            "did:web:site.example".into(),
            "test".into(),
            AUDIENCE.to_vec(),
            vec![0; 31]
        ),
        Err(EnrollmentSignerError::IssuerBase),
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

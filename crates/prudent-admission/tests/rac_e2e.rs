//! End-to-end coverage for the RAC challenge-response server +
//! verifier integration (Phase 1B.1, ADR-0018).
//!
//! Each test drives the three-message flow through `RacServer` and
//! `Verifier::verify_rac`. Positive paths exercise the happy round
//! trip; negative paths exercise one specific attack class per test.

use std::sync::Arc;

use ed25519_dalek::{Signer, SigningKey};
use flate2::write::GzEncoder;
use flate2::Compression;
use prudent_admission::issuer::rac::{
    InMemoryChallengeStore, InMemoryMemberKeyStore, IssuedRac, MemberKeyEntry, NonceMaterial,
    RacError, RacServer,
};
use prudent_admission::transparency::{LogId, MemorySTHCache, STHCache};
use prudent_admission::verifier::status::{InMemoryStatusProvider, StatusBucketProvider};
use prudent_admission::verifier::{
    InMemoryRawStatusProvider, SignedStatusProvider, TrustedRoot, Verifier, VerifierError,
};
use prudent_core::codec::cose_sign1::Ed25519Envelope;
use prudent_core::credentials::{DidUri, StatusListRef};
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes, KeySetTyped, PubkeyThumbprint};
use prudent_core::reaffirmation::{
    proof_signing_input, ReAffirmChallenge, ReAffirmProof, ReAffirmRequest,
};
use prudent_core::status_list::StatusListBucket;
use std::io::Write;

const NOW_MS: u64 = 1_700_500_000_000;

fn gzip_bitstring(size: u32, revoked: &[u32]) -> Vec<u8> {
    let bytes_needed = (size as usize).div_ceil(8);
    let mut bits = vec![0u8; bytes_needed];
    for idx in revoked {
        let byte = (*idx / 8) as usize;
        let bit_in_byte = 7 - (*idx % 8) as u8;
        bits[byte] |= 1 << bit_in_byte;
    }
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&bits).expect("encode");
    enc.finish().expect("gzip finalise")
}

/// Site or member with deterministic Ed25519 + four-keyset keys.
#[allow(dead_code)]
struct Party {
    did: DidUri,
    site_signing: SigningKey,
    typed: KeySetTyped,
    bytes: KeySetBytes,
}

impl Party {
    fn new(seed: u8, host: &str) -> Self {
        let (typed, secret) = derive_keyset_from_seed([seed; 32]);
        let bytes = KeySetBytes::from(&typed);
        let did = DidUri::new(format!("did:web:{host}")).expect("valid DID");
        // Use the same ed25519 signing key from the four-keyset
        // pipeline so the site root sig and the member key share
        // the byte representation already enforced by L15 / L10
        // tests.
        let site_signing = secret.ed25519.clone();
        Self {
            did,
            site_signing,
            typed,
            bytes,
        }
    }

    fn thumbprint(&self) -> PubkeyThumbprint {
        self.typed.thumbprint()
    }
}

/// Build a `RacServer` with deterministic site key + an empty
/// in-memory member key store + in-memory challenge store.
fn build_server_with_member(
    site: &Party,
    member_vc_id: [u8; 16],
    member: &Party,
    bucket_url: &str,
    bucket_index: u32,
) -> (RacServer, Arc<InMemoryMemberKeyStore>) {
    let member_store = Arc::new(InMemoryMemberKeyStore::new());
    member_store.insert(
        member_vc_id,
        MemberKeyEntry {
            member_ed25519_pub: member.typed.ed25519,
            status_list_ref: StatusListRef::new(bucket_url.to_string(), 0, bucket_index)
                .expect("URL within cap"),
            subject_pubkey_thumbprint: member.thumbprint(),
        },
    );
    let server = RacServer::new(
        site.did.clone(),
        site.site_signing.clone(),
        Arc::new(InMemoryChallengeStore::new()),
        member_store.clone(),
    );
    (server, member_store)
}

/// Build a Message 3 that the test member signs over the canonical
/// SHA-256 input.
fn build_proof(
    member: &Party,
    site: &Party,
    challenge: &ReAffirmChallenge,
    vc_id: [u8; 16],
) -> ReAffirmProof {
    let signing_input = proof_signing_input(
        &challenge.nonce,
        challenge.site_timestamp,
        &vc_id,
        &site.did,
    );
    let sig_bytes = member.site_signing.sign(&signing_input).to_bytes();
    let mut member_sig = [0u8; 64];
    member_sig.copy_from_slice(&sig_bytes);
    ReAffirmProof {
        challenge_id: challenge.challenge_id,
        nonce_echo: challenge.nonce,
        site_timestamp_echo: challenge.site_timestamp,
        vc_id,
        member_sig,
    }
}

// --- positive paths -----------------------------------------------------

#[test]
fn accepts_full_round_trip() {
    let site = Party::new(0x10, "site.example");
    let member = Party::new(0x20, "member.example");
    let vc_id = [0x11u8; 16];
    let (server, _) = build_server_with_member(
        &site,
        vc_id,
        &member,
        "https://site.example/status/0.cbor",
        7,
    );

    // Message 1.
    let req = ReAffirmRequest {
        vc_id,
        subject_pubkey_thumbprint: member.thumbprint(),
        member_timestamp: NOW_MS,
        target_site_did: site.did.clone(),
    };
    let challenge_envelope = server
        .handle_request(
            &req.encode(),
            NonceMaterial {
                nonce: [0xCC; 16],
                challenge_id: [0xDD; 16],
            },
            NOW_MS,
        )
        .expect("Message 1 accepted");
    let challenge =
        ReAffirmChallenge::decode_from_envelope(&challenge_envelope).expect("Message 2 decodes");
    assert_eq!(challenge.challenge_id, [0xDD; 16]);
    assert_eq!(challenge.nonce, [0xCC; 16]);

    // Message 3.
    let proof = build_proof(&member, &site, &challenge, vc_id);
    let IssuedRac { rac, envelope: _ } = server
        .handle_proof(&proof.encode(), NOW_MS + 1_000, [0xEE; 16])
        .expect("Message 3 accepted");
    assert_eq!(rac.vc_id_ref, vc_id);
    assert_eq!(rac.rac_id, [0xEE; 16]);
    assert_eq!(rac.issuer_did, site.did);
}

#[test]
fn verifier_accepts_issued_rac() {
    let site = Party::new(0x30, "site2.example");
    let member = Party::new(0x40, "member2.example");
    let vc_id = [0x22u8; 16];
    let (server, _) = build_server_with_member(
        &site,
        vc_id,
        &member,
        "https://site2.example/status/0.cbor",
        0,
    );
    // Drive the flow.
    let req = ReAffirmRequest {
        vc_id,
        subject_pubkey_thumbprint: member.thumbprint(),
        member_timestamp: NOW_MS,
        target_site_did: site.did.clone(),
    };
    let challenge_envelope = server
        .handle_request(
            &req.encode(),
            NonceMaterial {
                nonce: [0x33; 16],
                challenge_id: [0x44; 16],
            },
            NOW_MS,
        )
        .unwrap();
    let challenge = ReAffirmChallenge::decode_from_envelope(&challenge_envelope).unwrap();
    let proof = build_proof(&member, &site, &challenge, vc_id);
    let issued = server
        .handle_proof(&proof.encode(), NOW_MS + 100, [0x55; 16])
        .unwrap();

    // Verifier consumes the RAC envelope.
    let sth_cache = Arc::new(MemorySTHCache::new());
    let status = Arc::new(InMemoryStatusProvider::new());
    let verifier = Verifier::new(
        vec![TrustedRoot {
            site: site.did.clone(),
            root_pubkeys: site.bytes.clone(),
        }],
        status as Arc<dyn StatusBucketProvider>,
        sth_cache as Arc<dyn STHCache>,
        LogId([0u8; 32]),
    );
    let verified = verifier
        .verify_rac(&issued.envelope, &vc_id, &site.did, NOW_MS + 200)
        .expect("verify_rac");
    assert_eq!(verified.rac_id, [0x55; 16]);
}

#[test]
fn vc_liveness_check_with_status_provider_accepts_unrevoked() {
    let site = Party::new(0x50, "site3.example");
    let member = Party::new(0x60, "member3.example");
    let vc_id = [0x33u8; 16];
    let bucket_url = "https://site3.example/status/0.cbor";
    let (server, _) = build_server_with_member(&site, vc_id, &member, bucket_url, 5);
    let provider = Arc::new(InMemoryStatusProvider::new());
    provider.insert(
        bucket_url,
        StatusListBucket {
            bucket: 0,
            bucket_url: bucket_url.to_string(),
            issuer_did: site.did.clone(),
            size: 128,
            frozen: false,
            issued_at: NOW_MS,
            bitstring: gzip_bitstring(128, &[]),
        },
    );
    let server = server.with_status_provider(provider as Arc<dyn StatusBucketProvider>);
    let req = ReAffirmRequest {
        vc_id,
        subject_pubkey_thumbprint: member.thumbprint(),
        member_timestamp: NOW_MS,
        target_site_did: site.did.clone(),
    };
    server
        .handle_request(
            &req.encode(),
            NonceMaterial {
                nonce: [0x77; 16],
                challenge_id: [0x88; 16],
            },
            NOW_MS,
        )
        .expect("liveness check passes for unrevoked VC");
}

// --- negative paths -----------------------------------------------------

#[test]
fn rejects_timestamp_out_of_tolerance() {
    let site = Party::new(0x70, "site4.example");
    let member = Party::new(0x80, "member4.example");
    let vc_id = [0x44u8; 16];
    let (server, _) =
        build_server_with_member(&site, vc_id, &member, "https://site4.example/0.cbor", 0);
    let req = ReAffirmRequest {
        vc_id,
        subject_pubkey_thumbprint: member.thumbprint(),
        member_timestamp: NOW_MS,
        target_site_did: site.did.clone(),
    };
    // Server's now is 5 minutes off — well past the ±60s window.
    let now = NOW_MS + 5 * 60 * 1000;
    let err = server
        .handle_request(
            &req.encode(),
            NonceMaterial {
                nonce: [0; 16],
                challenge_id: [0; 16],
            },
            now,
        )
        .unwrap_err();
    assert!(matches!(err, RacError::TimestampOutOfTolerance { .. }));
}

#[test]
fn rejects_target_site_mismatch() {
    let site = Party::new(0x90, "site5.example");
    let member = Party::new(0xA0, "member5.example");
    let vc_id = [0x55u8; 16];
    let (server, _) =
        build_server_with_member(&site, vc_id, &member, "https://site5.example/0.cbor", 0);
    let req = ReAffirmRequest {
        vc_id,
        subject_pubkey_thumbprint: member.thumbprint(),
        member_timestamp: NOW_MS,
        target_site_did: DidUri::new("did:web:other.example").unwrap(),
    };
    let err = server
        .handle_request(
            &req.encode(),
            NonceMaterial {
                nonce: [0; 16],
                challenge_id: [0; 16],
            },
            NOW_MS,
        )
        .unwrap_err();
    assert!(matches!(err, RacError::TargetSiteMismatch { .. }));
}

#[test]
fn rejects_unknown_member() {
    let site = Party::new(0xB0, "site6.example");
    let server = RacServer::new(
        site.did.clone(),
        site.site_signing.clone(),
        Arc::new(InMemoryChallengeStore::new()),
        Arc::new(InMemoryMemberKeyStore::new()), // empty
    );
    let req = ReAffirmRequest {
        vc_id: [0xFF; 16],
        subject_pubkey_thumbprint: PubkeyThumbprint([0; 32]),
        member_timestamp: NOW_MS,
        target_site_did: site.did.clone(),
    };
    let err = server
        .handle_request(
            &req.encode(),
            NonceMaterial {
                nonce: [0; 16],
                challenge_id: [0; 16],
            },
            NOW_MS,
        )
        .unwrap_err();
    assert!(matches!(err, RacError::MemberNotKnown));
}

#[test]
fn rejects_subject_thumbprint_mismatch() {
    let site = Party::new(0xC0, "site7.example");
    let member = Party::new(0xD0, "member7.example");
    let vc_id = [0x66u8; 16];
    let (server, _) =
        build_server_with_member(&site, vc_id, &member, "https://site7.example/0.cbor", 0);
    let req = ReAffirmRequest {
        vc_id,
        subject_pubkey_thumbprint: PubkeyThumbprint([0xFF; 32]), // wrong
        member_timestamp: NOW_MS,
        target_site_did: site.did.clone(),
    };
    let err = server
        .handle_request(
            &req.encode(),
            NonceMaterial {
                nonce: [0; 16],
                challenge_id: [0; 16],
            },
            NOW_MS,
        )
        .unwrap_err();
    assert!(matches!(err, RacError::SubjectThumbprintMismatch));
}

#[test]
fn rejects_revoked_vc_at_request_time() {
    let site = Party::new(0xE0, "site8.example");
    let member = Party::new(0xF0, "member8.example");
    let vc_id = [0x77u8; 16];
    let bucket_url = "https://site8.example/0.cbor";
    let (server, _) = build_server_with_member(&site, vc_id, &member, bucket_url, 9);
    let provider = Arc::new(InMemoryStatusProvider::new());
    provider.insert(
        bucket_url,
        StatusListBucket {
            bucket: 0,
            bucket_url: bucket_url.to_string(),
            issuer_did: site.did.clone(),
            size: 128,
            frozen: false,
            issued_at: NOW_MS,
            bitstring: gzip_bitstring(128, &[9]), // bit 9 set
        },
    );
    let server = server.with_status_provider(provider as Arc<dyn StatusBucketProvider>);
    let req = ReAffirmRequest {
        vc_id,
        subject_pubkey_thumbprint: member.thumbprint(),
        member_timestamp: NOW_MS,
        target_site_did: site.did.clone(),
    };
    let err = server
        .handle_request(
            &req.encode(),
            NonceMaterial {
                nonce: [0; 16],
                challenge_id: [0; 16],
            },
            NOW_MS,
        )
        .unwrap_err();
    assert!(matches!(err, RacError::VcRevoked));
}

#[test]
fn rejects_replayed_proof_via_single_use() {
    let site = Party::new(0x11, "site9.example");
    let member = Party::new(0x12, "member9.example");
    let vc_id = [0x88u8; 16];
    let (server, _) =
        build_server_with_member(&site, vc_id, &member, "https://site9.example/0.cbor", 0);
    let req = ReAffirmRequest {
        vc_id,
        subject_pubkey_thumbprint: member.thumbprint(),
        member_timestamp: NOW_MS,
        target_site_did: site.did.clone(),
    };
    let challenge_envelope = server
        .handle_request(
            &req.encode(),
            NonceMaterial {
                nonce: [0x99; 16],
                challenge_id: [0xAA; 16],
            },
            NOW_MS,
        )
        .unwrap();
    let challenge = ReAffirmChallenge::decode_from_envelope(&challenge_envelope).unwrap();
    let proof = build_proof(&member, &site, &challenge, vc_id);
    // First redemption succeeds.
    server
        .handle_proof(&proof.encode(), NOW_MS + 10, [0xBB; 16])
        .unwrap();
    // Second redemption of the same challenge_id is single-use rejected.
    let err = server
        .handle_proof(&proof.encode(), NOW_MS + 20, [0xCC; 16])
        .unwrap_err();
    assert!(matches!(err, RacError::ChallengeNotFound));
}

#[test]
fn rejects_expired_challenge_in_proof() {
    let site = Party::new(0x21, "site10.example");
    let member = Party::new(0x22, "member10.example");
    let vc_id = [0x99u8; 16];
    let (server, _) =
        build_server_with_member(&site, vc_id, &member, "https://site10.example/0.cbor", 0);
    let req = ReAffirmRequest {
        vc_id,
        subject_pubkey_thumbprint: member.thumbprint(),
        member_timestamp: NOW_MS,
        target_site_did: site.did.clone(),
    };
    let challenge_envelope = server
        .handle_request(
            &req.encode(),
            NonceMaterial {
                nonce: [0xDE; 16],
                challenge_id: [0xAD; 16],
            },
            NOW_MS,
        )
        .unwrap();
    let challenge = ReAffirmChallenge::decode_from_envelope(&challenge_envelope).unwrap();
    let proof = build_proof(&member, &site, &challenge, vc_id);
    // Now is past challenge.valid_until.
    let too_late = challenge.valid_until + 1;
    let err = server
        .handle_proof(&proof.encode(), too_late, [0xEF; 16])
        .unwrap_err();
    assert!(matches!(err, RacError::ChallengeExpired { .. }));
}

#[test]
fn rejects_nonce_echo_mismatch() {
    let site = Party::new(0x31, "site11.example");
    let member = Party::new(0x32, "member11.example");
    let vc_id = [0xAAu8; 16];
    let (server, _) =
        build_server_with_member(&site, vc_id, &member, "https://site11.example/0.cbor", 0);
    let req = ReAffirmRequest {
        vc_id,
        subject_pubkey_thumbprint: member.thumbprint(),
        member_timestamp: NOW_MS,
        target_site_did: site.did.clone(),
    };
    let challenge_envelope = server
        .handle_request(
            &req.encode(),
            NonceMaterial {
                nonce: [0xAB; 16],
                challenge_id: [0xCD; 16],
            },
            NOW_MS,
        )
        .unwrap();
    let challenge = ReAffirmChallenge::decode_from_envelope(&challenge_envelope).unwrap();
    let mut proof = build_proof(&member, &site, &challenge, vc_id);
    // Tamper with the nonce echo.
    proof.nonce_echo = [0xFF; 16];
    let err = server
        .handle_proof(&proof.encode(), NOW_MS + 10, [0; 16])
        .unwrap_err();
    assert!(matches!(err, RacError::NonceEchoMismatch));
}

#[test]
fn rejects_member_signature_failure() {
    let site = Party::new(0x41, "site12.example");
    let member = Party::new(0x42, "member12.example");
    let other = Party::new(0x43, "other12.example");
    let vc_id = [0xBBu8; 16];
    let (server, _) =
        build_server_with_member(&site, vc_id, &member, "https://site12.example/0.cbor", 0);
    let req = ReAffirmRequest {
        vc_id,
        subject_pubkey_thumbprint: member.thumbprint(),
        member_timestamp: NOW_MS,
        target_site_did: site.did.clone(),
    };
    let challenge_envelope = server
        .handle_request(
            &req.encode(),
            NonceMaterial {
                nonce: [0x12; 16],
                challenge_id: [0x34; 16],
            },
            NOW_MS,
        )
        .unwrap();
    let challenge = ReAffirmChallenge::decode_from_envelope(&challenge_envelope).unwrap();
    // Build proof with the WRONG signing party.
    let proof = build_proof(&other, &site, &challenge, vc_id);
    let err = server
        .handle_proof(&proof.encode(), NOW_MS + 10, [0; 16])
        .unwrap_err();
    assert!(matches!(err, RacError::MemberSignatureFailed));
}

// --- verifier-side negatives --------------------------------------------

#[test]
fn verifier_rejects_rac_with_wrong_vc_id() {
    let site = Party::new(0x51, "vsite1.example");
    let member = Party::new(0x52, "vmember1.example");
    let vc_id = [0xCCu8; 16];
    let (server, _) =
        build_server_with_member(&site, vc_id, &member, "https://vsite1.example/0.cbor", 0);
    let req = ReAffirmRequest {
        vc_id,
        subject_pubkey_thumbprint: member.thumbprint(),
        member_timestamp: NOW_MS,
        target_site_did: site.did.clone(),
    };
    let challenge_envelope = server
        .handle_request(
            &req.encode(),
            NonceMaterial {
                nonce: [0x56; 16],
                challenge_id: [0x78; 16],
            },
            NOW_MS,
        )
        .unwrap();
    let challenge = ReAffirmChallenge::decode_from_envelope(&challenge_envelope).unwrap();
    let proof = build_proof(&member, &site, &challenge, vc_id);
    let issued = server
        .handle_proof(&proof.encode(), NOW_MS + 10, [0x99; 16])
        .unwrap();
    let sth_cache = Arc::new(MemorySTHCache::new());
    let status = Arc::new(InMemoryStatusProvider::new());
    let verifier = Verifier::new(
        vec![TrustedRoot {
            site: site.did.clone(),
            root_pubkeys: site.bytes.clone(),
        }],
        status as Arc<dyn StatusBucketProvider>,
        sth_cache as Arc<dyn STHCache>,
        LogId([0u8; 32]),
    );
    let err = verifier
        .verify_rac(&issued.envelope, &[0xFF; 16], &site.did, NOW_MS + 100)
        .unwrap_err();
    assert!(matches!(err, VerifierError::RacWrongVcId));
}

#[test]
fn verifier_rejects_rac_from_untrusted_issuer() {
    let site = Party::new(0x61, "vsite2.example");
    let member = Party::new(0x62, "vmember2.example");
    let other = Party::new(0x63, "other-trust.example");
    let vc_id = [0xDDu8; 16];
    let (server, _) =
        build_server_with_member(&site, vc_id, &member, "https://vsite2.example/0.cbor", 0);
    let req = ReAffirmRequest {
        vc_id,
        subject_pubkey_thumbprint: member.thumbprint(),
        member_timestamp: NOW_MS,
        target_site_did: site.did.clone(),
    };
    let challenge_envelope = server
        .handle_request(
            &req.encode(),
            NonceMaterial {
                nonce: [0x77; 16],
                challenge_id: [0x66; 16],
            },
            NOW_MS,
        )
        .unwrap();
    let challenge = ReAffirmChallenge::decode_from_envelope(&challenge_envelope).unwrap();
    let proof = build_proof(&member, &site, &challenge, vc_id);
    let issued = server
        .handle_proof(&proof.encode(), NOW_MS + 10, [0xAB; 16])
        .unwrap();
    // Verifier trusts `other`, not `site`.
    let sth_cache = Arc::new(MemorySTHCache::new());
    let status = Arc::new(InMemoryStatusProvider::new());
    let verifier = Verifier::new(
        vec![TrustedRoot {
            site: other.did.clone(),
            root_pubkeys: other.bytes.clone(),
        }],
        status as Arc<dyn StatusBucketProvider>,
        sth_cache as Arc<dyn STHCache>,
        LogId([0u8; 32]),
    );
    // Asking for verification against `site.did` fires
    // `IssuerPubkeysUnauthenticated` because the verifier has no
    // pinned root for that DID.
    let err = verifier
        .verify_rac(&issued.envelope, &vc_id, &site.did, NOW_MS + 100)
        .unwrap_err();
    assert!(matches!(err, VerifierError::IssuerPubkeysUnauthenticated));
}

#[test]
fn verifier_rejects_expired_rac() {
    let site = Party::new(0x71, "vsite3.example");
    let member = Party::new(0x72, "vmember3.example");
    let vc_id = [0xEEu8; 16];
    let (server, _) =
        build_server_with_member(&site, vc_id, &member, "https://vsite3.example/0.cbor", 0);
    let req = ReAffirmRequest {
        vc_id,
        subject_pubkey_thumbprint: member.thumbprint(),
        member_timestamp: NOW_MS,
        target_site_did: site.did.clone(),
    };
    let challenge_envelope = server
        .handle_request(
            &req.encode(),
            NonceMaterial {
                nonce: [0x88; 16],
                challenge_id: [0x99; 16],
            },
            NOW_MS,
        )
        .unwrap();
    let challenge = ReAffirmChallenge::decode_from_envelope(&challenge_envelope).unwrap();
    let proof = build_proof(&member, &site, &challenge, vc_id);
    let issued = server
        .handle_proof(&proof.encode(), NOW_MS + 10, [0xCD; 16])
        .unwrap();
    let sth_cache = Arc::new(MemorySTHCache::new());
    let status = Arc::new(InMemoryStatusProvider::new());
    let verifier = Verifier::new(
        vec![TrustedRoot {
            site: site.did.clone(),
            root_pubkeys: site.bytes.clone(),
        }],
        status as Arc<dyn StatusBucketProvider>,
        sth_cache as Arc<dyn STHCache>,
        LogId([0u8; 32]),
    );
    // 2 hours later — past the 1-hour RAC validity.
    let err = verifier
        .verify_rac(
            &issued.envelope,
            &vc_id,
            &site.did,
            NOW_MS + 2 * 60 * 60 * 1000 + 1,
        )
        .unwrap_err();
    assert!(matches!(err, VerifierError::RacExpired { .. }));
}

#[test]
fn verifier_rejects_rac_not_yet_valid() {
    // Symmetry with `verifier_rejects_expired_rac` — a `now_ms` in
    // the past relative to `rac.issued_at` (caller's clock badly
    // skewed or fabricated timestamp).
    let site = Party::new(0x73, "vsite4.example");
    let member = Party::new(0x74, "vmember4.example");
    let vc_id = [0xDDu8; 16];
    let (server, _) =
        build_server_with_member(&site, vc_id, &member, "https://vsite4.example/0.cbor", 0);
    let req = ReAffirmRequest {
        vc_id,
        subject_pubkey_thumbprint: member.thumbprint(),
        member_timestamp: NOW_MS,
        target_site_did: site.did.clone(),
    };
    let challenge_envelope = server
        .handle_request(
            &req.encode(),
            NonceMaterial {
                nonce: [0x77; 16],
                challenge_id: [0x66; 16],
            },
            NOW_MS,
        )
        .unwrap();
    let challenge = ReAffirmChallenge::decode_from_envelope(&challenge_envelope).unwrap();
    let proof = build_proof(&member, &site, &challenge, vc_id);
    let issued = server
        .handle_proof(&proof.encode(), NOW_MS + 10, [0xAB; 16])
        .unwrap();
    let sth_cache = Arc::new(MemorySTHCache::new());
    let status = Arc::new(InMemoryStatusProvider::new());
    let verifier = Verifier::new(
        vec![TrustedRoot {
            site: site.did.clone(),
            root_pubkeys: site.bytes.clone(),
        }],
        status as Arc<dyn StatusBucketProvider>,
        sth_cache as Arc<dyn STHCache>,
        LogId([0u8; 32]),
    );
    // 1 hour BEFORE issuance — verifier's clock is behind.
    let now_in_past = issued.rac.issued_at.saturating_sub(60 * 60 * 1000);
    let err = verifier
        .verify_rac(&issued.envelope, &vc_id, &site.did, now_in_past)
        .unwrap_err();
    assert!(matches!(err, VerifierError::RacNotYetValid { .. }));
}

// --- silence the linter on unused test helpers --------------------------

#[allow(dead_code)]
fn _signed_status_helper(
    site: &Party,
    bucket: &StatusListBucket,
) -> SignedStatusProvider<InMemoryRawStatusProvider> {
    let payload = bucket.encode_payload();
    let sig = site.site_signing.sign(&payload).to_bytes();
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig);
    let envelope = Ed25519Envelope {
        payload,
        signature: sig_arr,
    };
    let raw = InMemoryRawStatusProvider::new();
    raw.insert("https://x/0.cbor", envelope);
    let mut keys = std::collections::HashMap::new();
    keys.insert(site.did.clone(), site.typed.ed25519);
    SignedStatusProvider::new(raw, keys)
}

#[test]
fn configured_rac_liveness_rejects_foreign_issuer_list_or_number() {
    use prudent_admission::verifier::StatusError;
    use prudent_core::codec::CosePurpose;
    use std::collections::HashMap;
    let site = Party::new(0x98, "site-reference.example");
    let member = Party::new(0x99, "member-reference.example");
    let url = "https://site-reference.example/status/0.cbor";
    let id = [0x98; 16];
    for failure in ["issuer", "url", "number"] {
        let (server, _) = build_server_with_member(&site, id, &member, url, 0);
        let foreign = DidUri::new("did:web:foreign-reference.example").unwrap();
        let bucket = StatusListBucket {
            bucket: if failure == "number" { 1 } else { 0 },
            bucket_url: if failure == "url" {
                "https://site-reference.example/other/0.cbor"
            } else {
                url
            }
            .into(),
            issuer_did: if failure == "issuer" {
                foreign.clone()
            } else {
                site.did.clone()
            },
            size: 8,
            frozen: false,
            issued_at: NOW_MS,
            bitstring: gzip_bitstring(8, &[]),
        };
        let raw = InMemoryRawStatusProvider::new();
        raw.insert(
            url,
            Ed25519Envelope::sign(
                bucket.encode_payload(),
                CosePurpose::StatusBucket,
                &site.site_signing,
            )
            .unwrap(),
        );
        let roots = HashMap::from([
            (site.did.clone(), site.typed.ed25519),
            (foreign, site.typed.ed25519),
        ]);
        let server = server.with_status_provider(Arc::new(SignedStatusProvider::new(raw, roots)));
        let request = ReAffirmRequest {
            vc_id: id,
            subject_pubkey_thumbprint: member.thumbprint(),
            member_timestamp: NOW_MS,
            target_site_did: site.did.clone(),
        };
        let nonce = NonceMaterial {
            nonce: [0x98; 16],
            challenge_id: [0x99; 16],
        };
        let error = server
            .handle_request(&request.encode(), nonce, NOW_MS)
            .unwrap_err();
        assert!(match error {
            RacError::StatusFetch(StatusError::IssuerMismatch { .. }) => failure == "issuer",
            RacError::StatusFetch(StatusError::BucketUrlMismatch { .. }) => failure == "url",
            RacError::StatusFetch(StatusError::BucketMismatch { .. }) => failure == "number",
            _ => false,
        });
    }
}

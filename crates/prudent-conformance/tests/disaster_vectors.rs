//! Conformance-level smoke tests for the disaster wire types
//! (Phase 1B.4, ADR-0021).
//!
//! The per-type round-trip + negative coverage lives in the
//! `prudent_core::disaster::*` unit tests (36 tests covering officer
//! set decode, authorization decode, log entry decode, batch decode,
//! quorum boundaries, log chain breaks). This file exists to exercise
//! the cross-cutting interaction: build a multi-entry hash-chained
//! log including an officer-co-signed authorization, encode it into
//! a batch, decode the batch, and validate the chain + quorum
//! independently. If any of the four wire types breaks its canonical
//! encoding contract these tests will fail.

use ed25519_dalek::SigningKey;
use prudent_core::capability::ScopeSet;
use prudent_core::credentials::DidUri;
use prudent_core::crypto::primitives::sign_ed25519;
use prudent_core::disaster::{
    chain::sign_entries, officer_signing_input, verify_log_chain, verify_officer_quorum,
    DisasterAuthorization, DisasterBatch, DisasterLogEntry, DisasterOfficerSet, EntryType,
    IssuanceTarget, Officer, OfficerSig,
};
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes};

const NOW_MS: u64 = 1_700_500_000_000;

fn site_keys() -> (DidUri, ed25519_dalek::VerifyingKey, SigningKey) {
    let (ks, sks) = derive_keyset_from_seed([0x77; 32]);
    (
        DidUri::new("did:web:site.example").unwrap(),
        ks.ed25519,
        sks.ed25519.clone(),
    )
}

fn build_quorum_authorized_round() -> (DisasterOfficerSet, Vec<DisasterLogEntry>, [u8; 32]) {
    // 3 officers, 2-of-3 quorum.
    let (a_ks, a_sks) = derive_keyset_from_seed([0x01; 32]);
    let (b_ks, b_sks) = derive_keyset_from_seed([0x02; 32]);
    let (c_ks, _c_sks) = derive_keyset_from_seed([0x03; 32]);

    let officer_set = DisasterOfficerSet {
        site_did: DidUri::new("did:web:site.example").unwrap(),
        officers: vec![
            Officer {
                officer_id: "alice".to_string(),
                ed25519_pub: a_ks.ed25519.to_bytes(),
                valid_from: 1_700_000_000_000,
                valid_until: 1_900_000_000_000,
            },
            Officer {
                officer_id: "bob".to_string(),
                ed25519_pub: b_ks.ed25519.to_bytes(),
                valid_from: 1_700_000_000_000,
                valid_until: 1_900_000_000_000,
            },
            Officer {
                officer_id: "carol".to_string(),
                ed25519_pub: c_ks.ed25519.to_bytes(),
                valid_from: 1_700_000_000_000,
                valid_until: 1_900_000_000_000,
            },
        ],
        quorum_m: 3,
        quorum_n: 2,
        issued_at: 1_700_000_000_000,
    };

    // Build the authorization.
    let (subj_ks, _) = derive_keyset_from_seed([0xFF; 32]);
    let subj_bytes: KeySetBytes = (&subj_ks).into();
    let mut auth = DisasterAuthorization {
        issuance_id: [0x55; 16],
        target: IssuanceTarget {
            subject_pubkey_thumbprint: *subj_ks.thumbprint().as_bytes(),
            subject_keys: subj_bytes,
            capabilities: ScopeSet::from_strings(vec!["mesh.peer".to_string()]).unwrap(),
            valid_from: NOW_MS,
            valid_until: NOW_MS + 7 * 24 * 60 * 60 * 1000, // 7 days
        },
        site_did: DidUri::new("did:web:site.example").unwrap(),
        round_id: [0xAA; 8],
        officer_signatures: vec![],
        site_root_sig: None,
    };
    let signing_input = officer_signing_input(&auth);
    auth.officer_signatures = vec![
        OfficerSig {
            officer_id: "alice".to_string(),
            ed25519_sig: sign_ed25519(&a_sks.ed25519, &signing_input),
        },
        OfficerSig {
            officer_id: "bob".to_string(),
            ed25519_sig: sign_ed25519(&b_sks.ed25519, &signing_input),
        },
    ];

    let auth_bytes = auth.encode_payload();

    // Build a three-entry log: open → issuance → close.
    let mut prev_hash = DisasterLogEntry::genesis_prev_hash();
    let e_open = DisasterLogEntry {
        seq: 0,
        prev_hash,
        round_id: [0xAA; 8],
        timestamp: NOW_MS - 1000,
        roughtime_proof: vec![0xCC; 64],
        entry_type: EntryType::RoundOpen,
        payload: vec![],
    };
    prev_hash = e_open.canonical_hash();
    let e_issue = DisasterLogEntry {
        seq: 1,
        prev_hash,
        round_id: [0xAA; 8],
        timestamp: NOW_MS,
        roughtime_proof: vec![0xCC; 64],
        entry_type: EntryType::Issuance,
        payload: auth_bytes,
    };
    prev_hash = e_issue.canonical_hash();
    let e_close = DisasterLogEntry {
        seq: 2,
        prev_hash,
        round_id: [0xAA; 8],
        timestamp: NOW_MS + 1000,
        roughtime_proof: vec![0xCC; 64],
        entry_type: EntryType::RoundClose,
        payload: vec![],
    };
    let head_hash = e_close.canonical_hash();

    (officer_set, vec![e_open, e_issue, e_close], head_hash)
}

#[test]
fn end_to_end_round_with_quorum_and_chain_verifies() {
    let (site_did, site_pk, site_sk) = site_keys();
    let (officer_set, entries, head_hash) = build_quorum_authorized_round();
    let (entries, envelopes) = sign_entries(entries, &site_sk).expect("sign test chain");

    // 1. Chain verifies.
    verify_log_chain(&entries, &envelopes, &site_pk).expect("chain must verify");

    // 2. The issuance entry decodes back to the quorum-signed
    //    authorization; quorum verifies.
    let auth = entries[1]
        .decode_issuance()
        .expect("issuance entry decodes to auth");
    verify_officer_quorum(&auth, &officer_set, NOW_MS).expect("quorum must verify");

    // 3. Round-trip through a DisasterBatch.
    let batch = DisasterBatch {
        site_did,
        round_id: [0xAA; 8],
        round_opened_at: NOW_MS - 1000,
        round_closed_at: NOW_MS + 1000,
        log_entries: envelopes
            .iter()
            .map(prudent_core::disaster::DisasterLogRecord::from_envelope)
            .collect::<Result<_, _>>()
            .expect("retain records"),
        log_head_hash: head_hash,
    };
    let bytes = batch.encode_payload().expect("bounded fixture");
    let decoded = DisasterBatch::decode_payload(&bytes).expect("batch round-trips");
    assert_eq!(decoded, batch);
    assert_eq!(decoded.log_entries.len(), 3);

    // 4. Re-verify the chain on the decoded batch — defensive check
    //    that batch encode/decode preserves canonical encoding of
    //    each entry (any drift would surface here, not as a
    //    DisasterBatch failure).
    verify_log_chain(
        &decoded
            .log_entries
            .iter()
            .map(|r| r.entry().clone())
            .collect::<Vec<_>>(),
        &decoded
            .log_entries
            .iter()
            .map(|r| r.envelope().clone())
            .collect::<Vec<_>>(),
        &site_pk,
    )
    .expect("decoded chain verifies");
}

#[test]
fn tampered_issuance_in_batch_breaks_quorum() {
    let (_, _, site_sk) = site_keys();
    let (officer_set, mut entries, _) = build_quorum_authorized_round();

    // Flip the auth target's valid_until inside the issuance entry's
    // payload bytes — the auth that decodes will be different from
    // the one the officers signed, so quorum must fail.
    let mut auth = entries[1].decode_issuance().expect("auth decodes");
    auth.target.valid_until += 1; // 1 ms shift breaks the signing input
    entries[1].payload = auth.encode_payload();

    let (entries, _) = sign_entries(entries, &site_sk).expect("sign test chain");
    let auth = entries[1].decode_issuance().expect("modified auth decodes");
    let err = verify_officer_quorum(&auth, &officer_set, NOW_MS).unwrap_err();
    assert!(matches!(
        err,
        prudent_core::disaster::DisasterError::OfficerSignatureFailed { .. }
    ));
}

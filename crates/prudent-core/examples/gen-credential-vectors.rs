//! One-off generator for the locked credential conformance vectors
//! (Phase 1D.0 per ADR-0030).
//!
//! Runs as a standalone binary (not part of the `prudent-core` library):
//!
//! ```bash
//! cargo run --example gen-credential-vectors
//! ```
//!
//! Writes positive vectors to `spec/vectors/credentials/positive/` and
//! negative vectors to `spec/vectors/credentials/negative/`. Six wire
//! types are covered: `member-vc`, `x-site-tc`, `federation-group`,
//! `capability-delta`, `rac`, `offline-offer`. The vectors are checked
//! in verbatim and serve as the byte-equality gate (L5); re-running
//! the generator on the same pinned seeds MUST produce identical
//! bytes.
//!
//! All seeds, timestamps, IDs, and field contents are pinned `const`
//! values below so the output is reproducible across machines and
//! toolchain versions. Round-trips through the production
//! `encode_to_envelope` API per L12.

use std::fs;
use std::path::Path;

use prudent_core::capability::ScopeSet;

use prudent_core::credentials::{
    CapabilityDelta, DidUri, FederationGroup, InclusionProof, MemberVC, OfflineCredentialOffer,
    Rac, StatusListRef, SthRef, XSiteTC,
};
use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes};

// --- Pinned seeds ---------------------------------------------------------
//
// Each fixture has a unique seed so the derived keysets (and thus the
// thumbprints, IIDs, and signing keys) are stable across runs but
// distinct across fixtures.

const SEED_MEMBER_001: [u8; 32] = [0x40; 32];
const SEED_MEMBER_002: [u8; 32] = [0x41; 32];
const SEED_MEMBER_003: [u8; 32] = [0x42; 32];
const SEED_MEMBER_004: [u8; 32] = [0x43; 32];
const SEED_MEMBER_005: [u8; 32] = [0x44; 32];
const SEED_MEMBER_006: [u8; 32] = [0x45; 32];
const SEED_MEMBER_007: [u8; 32] = [0x46; 32];
const SEED_MEMBER_008: [u8; 32] = [0x47; 32];
const SEED_MEMBER_009: [u8; 32] = [0x48; 32];
const SEED_MEMBER_010: [u8; 32] = [0x49; 32];

const SEED_ISSUER_A: [u8; 32] = [0x50; 32];
const SEED_ISSUER_B: [u8; 32] = [0x51; 32];
const SEED_ISSUER_C: [u8; 32] = [0x52; 32];

// XSiteTC subject seeds (each subject Site needs its own keyset).
const SEED_XSITE_SUBJ_001: [u8; 32] = [0x60; 32];
const SEED_XSITE_SUBJ_002: [u8; 32] = [0x61; 32];
const SEED_XSITE_SUBJ_003: [u8; 32] = [0x62; 32];
const SEED_XSITE_SUBJ_004: [u8; 32] = [0x63; 32];
const SEED_XSITE_SUBJ_005: [u8; 32] = [0x64; 32];
const SEED_XSITE_SUBJ_006: [u8; 32] = [0x65; 32];
const SEED_XSITE_SUBJ_007: [u8; 32] = [0x66; 32];
const SEED_XSITE_SUBJ_008: [u8; 32] = [0x67; 32];
const SEED_XSITE_SUBJ_009: [u8; 32] = [0x68; 32];
const SEED_XSITE_SUBJ_010: [u8; 32] = [0x69; 32];

// Negative-vector signers — distinct keysets so a stripping fixture
// can't accidentally collide with a positive fixture's signature.
const SEED_NEG_ISSUER: [u8; 32] = [0x70; 32];
const SEED_NEG_SUBJ: [u8; 32] = [0x71; 32];

// Wall-clock anchor; every "now" reference times itself off this so
// the corpus is internally consistent.
const T0: u64 = 1_700_000_000_000;
const ONE_DAY_MS: u64 = 24 * 60 * 60 * 1000;
const ONE_HOUR_MS: u64 = 60 * 60 * 1000;
const ONE_YEAR_MS: u64 = 365 * ONE_DAY_MS;

fn main() {
    let positive_dir = Path::new("spec/vectors/credentials/positive");
    let negative_dir = Path::new("spec/vectors/credentials/negative");
    fs::create_dir_all(positive_dir).expect("mkdir positive");
    fs::create_dir_all(negative_dir).expect("mkdir negative");

    write_positive_member_vcs(positive_dir);
    write_positive_x_site_tcs(positive_dir);
    write_positive_federation_groups(positive_dir);
    write_positive_capability_deltas(positive_dir);
    write_positive_racs(positive_dir);
    write_positive_offline_offers(positive_dir);

    write_negative_member_vcs(negative_dir);
    write_negative_x_site_tcs(negative_dir);
    write_negative_federation_groups(negative_dir);

    println!("\nGenerated credential conformance vectors under spec/vectors/credentials/");
}

// --- positive member-vc ---------------------------------------------------

fn write_positive_member_vcs(dir: &Path) {
    let issuer_a = DidUri::new("did:web:site-a.example").unwrap();
    let issuer_b = DidUri::new("did:web:site-b.example").unwrap();
    let issuer_c = DidUri::new("did:web:site-c.example").unwrap();
    let (issuer_a_ks, issuer_a_sks) = derive_keyset_from_seed(SEED_ISSUER_A);
    let (issuer_b_ks, issuer_b_sks) = derive_keyset_from_seed(SEED_ISSUER_B);
    let (issuer_c_ks, issuer_c_sks) = derive_keyset_from_seed(SEED_ISSUER_C);
    let _ = (issuer_a_ks, issuer_b_ks, issuer_c_ks); // pubkeys captured via secret bundle

    // 001 — typical 1-year member VC, single scope.
    write_member_vc(
        dir,
        "member-vc-001.cbor",
        SEED_MEMBER_001,
        &issuer_a,
        &issuer_a_sks,
        T0,
        T0 + ONE_YEAR_MS,
        &["mesh.peer"],
        "https://site-a.example/status/0.cbor",
        42,
        100,
        &[[0xAA; 32], [0xBB; 32]],
    );
    // 002 — multi-scope, mid-cycle issuance.
    write_member_vc(
        dir,
        "member-vc-002.cbor",
        SEED_MEMBER_002,
        &issuer_a,
        &issuer_a_sks,
        T0 + 90 * ONE_DAY_MS,
        T0 + 90 * ONE_DAY_MS + ONE_YEAR_MS,
        &["mesh.peer", "admission.member", "transparency.audit"],
        "https://site-a.example/status/1.cbor",
        7,
        4096,
        &[[0xCC; 32]],
    );
    // 003 — second issuer Site, empty scope set (verifier admits no
    // capabilities until a delta widens them).
    write_member_vc(
        dir,
        "member-vc-003.cbor",
        SEED_MEMBER_003,
        &issuer_b,
        &issuer_b_sks,
        T0,
        T0 + ONE_YEAR_MS,
        &[],
        "https://site-b.example/status/0.cbor",
        0,
        1,
        &[],
    );
    // 004 — long merkle path (8 entries) — covers L7 cap exercise.
    write_member_vc(
        dir,
        "member-vc-004.cbor",
        SEED_MEMBER_004,
        &issuer_b,
        &issuer_b_sks,
        T0,
        T0 + ONE_YEAR_MS,
        &["mesh.peer"],
        "https://site-b.example/status/0.cbor",
        12345,
        65536,
        &[
            [0x10; 32], [0x11; 32], [0x12; 32], [0x13; 32], [0x14; 32], [0x15; 32], [0x16; 32],
            [0x17; 32],
        ],
    );
    // 005 — third issuer, single scope, mid-window.
    write_member_vc(
        dir,
        "member-vc-005.cbor",
        SEED_MEMBER_005,
        &issuer_c,
        &issuer_c_sks,
        T0 + 30 * ONE_DAY_MS,
        T0 + 30 * ONE_DAY_MS + ONE_YEAR_MS,
        &["admission.member"],
        "https://site-c.example/status/0.cbor",
        99,
        500,
        &[[0xDD; 32], [0xEE; 32], [0xFF; 32]],
    );
    // 006 — typical with high bucket_index (exercises u32 encoding).
    write_member_vc(
        dir,
        "member-vc-006.cbor",
        SEED_MEMBER_006,
        &issuer_a,
        &issuer_a_sks,
        T0,
        T0 + ONE_YEAR_MS,
        &["mesh.peer"],
        "https://site-a.example/status/15.cbor",
        131_071,
        9000,
        &[[0x77; 32]],
    );
    // 007 — six scopes (mid-range population).
    write_member_vc(
        dir,
        "member-vc-007.cbor",
        SEED_MEMBER_007,
        &issuer_a,
        &issuer_a_sks,
        T0,
        T0 + ONE_YEAR_MS,
        &[
            "mesh.peer",
            "admission.member",
            "admission.officer",
            "transparency.audit",
            "transparency.witness",
            "mesh.bootstrap",
        ],
        "https://site-a.example/status/0.cbor",
        88,
        2500,
        &[[0x88; 32], [0x99; 32]],
    );
    // 008 — short validity (24h re-affirmation window).
    write_member_vc(
        dir,
        "member-vc-008.cbor",
        SEED_MEMBER_008,
        &issuer_b,
        &issuer_b_sks,
        T0,
        T0 + ONE_DAY_MS,
        &["mesh.peer"],
        "https://site-b.example/status/0.cbor",
        15,
        2,
        &[],
    );
    // 009 — issued late in epoch — exercises full u64 timestamp encoding.
    write_member_vc(
        dir,
        "member-vc-009.cbor",
        SEED_MEMBER_009,
        &issuer_c,
        &issuer_c_sks,
        T0 + 350 * ONE_DAY_MS,
        T0 + 350 * ONE_DAY_MS + ONE_YEAR_MS,
        &["mesh.peer", "mesh.bootstrap"],
        "https://site-c.example/status/2.cbor",
        4096,
        77777,
        &[[0xAB; 32]],
    );
    // 010 — Site C, max-len DID-shaped URL (still well under the
    // MAX_DID_URI_LEN cap, but a longer-than-default URL exercise).
    write_member_vc(
        dir,
        "member-vc-010.cbor",
        SEED_MEMBER_010,
        &issuer_c,
        &issuer_c_sks,
        T0,
        T0 + ONE_YEAR_MS,
        &["transparency.audit"],
        "https://site-c.example.org/admission/status-list/bucket-0.cbor",
        500,
        1024,
        &[[0xBE; 32], [0xEF; 32]],
    );
}

#[allow(clippy::too_many_arguments)]
fn write_member_vc(
    dir: &Path,
    name: &str,
    subject_seed: [u8; 32],
    issuer: &DidUri,
    issuer_sks: &prudent_core::identity::SecretKeyBundle,
    valid_from: u64,
    valid_until: u64,
    scopes: &[&str],
    bucket_url: &str,
    bucket_index: u32,
    log_index: u64,
    merkle_path: &[[u8; 32]],
) {
    let (subj_ks, _subj_sks) = derive_keyset_from_seed(subject_seed);
    let subject_keys: KeySetBytes = (&subj_ks).into();
    let thumb = subj_ks.thumbprint();
    let vc = MemberVC {
        vc_id: vc_id_from_seed(subject_seed),
        issuer: issuer.clone(),
        subject_pubkey_thumbprint: thumb,
        subject_keys,
        capabilities: ScopeSet::from_strings(scopes.iter().copied()).unwrap(),
        valid_from,
        valid_until,
        status_list_ref: StatusListRef::new(bucket_url, bucket_index).unwrap(),
        transparency_proof: locked_inclusion_proof(log_index, merkle_path, valid_from),
    };
    let payload = vc.encode_payload();

    let sig = prudent_core::codec::cose::HybridEnvelope44::sign(
        payload.to_vec(),
        prudent_core::codec::CosePurpose::MemberVc,
        &issuer_sks.ed25519,
        &issuer_sks.mldsa,
    )
    .expect("COSE payload must fit the profile")
    .signature;
    let env = vc.encode_to_envelope(sig);
    let bytes = env.encode().expect("encode hybrid envelope");
    write_bytes(dir, name, &bytes);
}

// --- positive x-site-tc ---------------------------------------------------

fn write_positive_x_site_tcs(dir: &Path) {
    let issuer_a = DidUri::new("did:web:site-a.example").unwrap();
    let issuer_b = DidUri::new("did:web:site-b.example").unwrap();
    let issuer_c = DidUri::new("did:web:site-c.example").unwrap();
    let (_a_ks, a_sks) = derive_keyset_from_seed(SEED_ISSUER_A);
    let (_b_ks, b_sks) = derive_keyset_from_seed(SEED_ISSUER_B);
    let (_c_ks, c_sks) = derive_keyset_from_seed(SEED_ISSUER_C);

    let subjects = [
        (
            "did:web:peer-001.example",
            SEED_XSITE_SUBJ_001,
            vec!["mesh.peer"],
        ),
        (
            "did:web:peer-002.example",
            SEED_XSITE_SUBJ_002,
            vec!["mesh.peer", "admission.member"],
        ),
        (
            "did:web:peer-003.example",
            SEED_XSITE_SUBJ_003,
            vec!["transparency.audit"],
        ),
        (
            "did:web:peer-004.example",
            SEED_XSITE_SUBJ_004,
            vec!["mesh.peer", "mesh.bootstrap"],
        ),
        (
            "did:web:peer-005.example",
            SEED_XSITE_SUBJ_005,
            vec!["admission.officer"],
        ),
        (
            "did:web:peer-006.example",
            SEED_XSITE_SUBJ_006,
            vec!["mesh.peer"],
        ),
        (
            "did:web:peer-007.example",
            SEED_XSITE_SUBJ_007,
            vec!["mesh.peer", "transparency.audit", "transparency.witness"],
        ),
        (
            "did:web:peer-008.example",
            SEED_XSITE_SUBJ_008,
            vec!["mesh.peer", "admission.member"],
        ),
        (
            "did:web:peer-009.example",
            SEED_XSITE_SUBJ_009,
            vec!["mesh.peer"],
        ),
        (
            "did:web:peer-010.example",
            SEED_XSITE_SUBJ_010,
            vec!["mesh.peer", "mesh.bootstrap", "admission.member"],
        ),
    ];

    for (i, (subject_did, subj_seed, scopes)) in subjects.iter().enumerate() {
        // Rotate through issuer Sites A/B/C so the corpus exercises
        // multiple signer identities.
        let (issuer, sks) = match i % 3 {
            0 => (&issuer_a, &a_sks),
            1 => (&issuer_b, &b_sks),
            _ => (&issuer_c, &c_sks),
        };
        let subject_keys: KeySetBytes = {
            let (typed, _) = derive_keyset_from_seed(*subj_seed);
            (&typed).into()
        };
        let valid_from = T0 + (i as u64) * ONE_DAY_MS;
        let tc = XSiteTC {
            tc_id: vc_id_from_seed(*subj_seed),
            issuer: issuer.clone(),
            subject: DidUri::new(*subject_did).unwrap(),
            subject_root_pubkeys: subject_keys,
            recognised_capabilities: ScopeSet::from_strings(scopes.iter().copied()).unwrap(),
            valid_from,
            valid_until: valid_from + 2 * ONE_YEAR_MS,
            status_list_ref: StatusListRef::new(
                format!(
                    "https://{}/tc-status/0.cbor",
                    issuer.as_str().strip_prefix("did:web:").unwrap()
                ),
                i as u32,
            )
            .unwrap(),
            transparency_proof: locked_inclusion_proof(
                1000 + (i as u64),
                &[[0xA0 + (i as u8); 32]],
                valid_from,
            ),
        };
        let payload = tc.encode_payload();

        let sig = prudent_core::codec::cose::HybridEnvelope44::sign(
            payload.to_vec(),
            prudent_core::codec::CosePurpose::XSiteTrust,
            &sks.ed25519,
            &sks.mldsa,
        )
        .expect("COSE payload must fit the profile")
        .signature;
        let env = tc.encode_to_envelope(sig);
        let bytes = env.encode().expect("encode x-site-tc envelope");
        write_bytes(dir, &format!("x-site-tc-{:03}.cbor", i + 1), &bytes);
    }
}

// --- positive federation-group --------------------------------------------

fn write_positive_federation_groups(dir: &Path) {
    let admin_a = DidUri::new("did:web:admin-a.example").unwrap();
    let (_admin_ks, admin_sks) = derive_keyset_from_seed(SEED_ISSUER_A);

    let groups: [(&str, Vec<&str>, Vec<&str>, u64); 5] = [
        (
            "federation-group-001.cbor",
            vec![
                "did:web:m1.example",
                "did:web:m2.example",
                "did:web:m3.example",
            ],
            vec!["mesh.peer"],
            T0,
        ),
        (
            "federation-group-002.cbor",
            vec!["did:web:m4.example", "did:web:m5.example"],
            vec!["mesh.peer", "admission.member"],
            T0 + ONE_DAY_MS,
        ),
        (
            "federation-group-003.cbor",
            vec![
                "did:web:m6.example",
                "did:web:m7.example",
                "did:web:m8.example",
                "did:web:m9.example",
                "did:web:m10.example",
            ],
            vec!["transparency.audit"],
            T0 + 7 * ONE_DAY_MS,
        ),
        (
            "federation-group-004.cbor",
            vec!["did:web:solo.example"],
            vec!["mesh.peer"],
            T0 + 30 * ONE_DAY_MS,
        ),
        (
            "federation-group-005.cbor",
            vec![
                "did:web:m11.example",
                "did:web:m12.example",
                "did:web:m13.example",
            ],
            vec!["mesh.peer", "mesh.bootstrap", "admission.member"],
            T0 + 60 * ONE_DAY_MS,
        ),
    ];

    for (i, (name, members, scopes, valid_from)) in groups.iter().enumerate() {
        let group = FederationGroup {
            group_id: vc_id_from_seed([0x80u8 + i as u8; 32]),
            member_sites: members.iter().map(|s| DidUri::new(*s).unwrap()).collect(),
            unified_capabilities: ScopeSet::from_strings(scopes.iter().copied()).unwrap(),
            valid_from: *valid_from,
            valid_until: *valid_from + ONE_YEAR_MS,
            issuer: admin_a.clone(),
            transparency_proof: locked_inclusion_proof(
                2000 + i as u64,
                &[[0xB0 + i as u8; 32]],
                *valid_from,
            ),
        };
        let payload = group.encode_payload();

        let sig = prudent_core::codec::cose::HybridEnvelope44::sign(
            payload.to_vec(),
            prudent_core::codec::CosePurpose::FederationGroup,
            &admin_sks.ed25519,
            &admin_sks.mldsa,
        )
        .expect("COSE payload must fit the profile")
        .signature;
        let env = group.encode_to_envelope(sig);
        let bytes = env.encode().expect("encode federation-group");
        write_bytes(dir, name, &bytes);
    }
}

// --- positive capability-delta --------------------------------------------

#[allow(clippy::type_complexity)]
fn write_positive_capability_deltas(dir: &Path) {
    let issuer_a = DidUri::new("did:web:site-a.example").unwrap();
    let (_ks, sks) = derive_keyset_from_seed(SEED_ISSUER_A);

    let deltas: [(&str, Vec<&str>, Vec<&str>, [u8; 16]); 5] = [
        (
            "capability-delta-001.cbor",
            vec!["mesh.bootstrap"],
            vec![],
            [0xD1; 16],
        ),
        (
            "capability-delta-002.cbor",
            vec![],
            vec!["mesh.peer"],
            [0xD2; 16],
        ),
        (
            "capability-delta-003.cbor",
            vec!["transparency.audit", "transparency.witness"],
            vec!["admission.officer"],
            [0xD3; 16],
        ),
        (
            "capability-delta-004.cbor",
            vec!["admission.member"],
            vec![],
            [0xD4; 16],
        ),
        (
            "capability-delta-005.cbor",
            vec!["mesh.peer", "mesh.bootstrap"],
            vec!["transparency.audit"],
            [0xD5; 16],
        ),
    ];

    for (i, (name, added, removed, delta_id)) in deltas.iter().enumerate() {
        let valid_from = T0 + (i as u64) * ONE_DAY_MS;
        let delta = CapabilityDelta {
            delta_id: *delta_id,
            vc_id_ref: [0xAB; 16],
            added_capabilities: ScopeSet::from_strings(added.iter().copied()).unwrap(),
            removed_capabilities: ScopeSet::from_strings(removed.iter().copied()).unwrap(),
            valid_from,
            valid_until: valid_from + 30 * ONE_DAY_MS,
            issuer: issuer_a.clone(),
            transparency_proof: locked_inclusion_proof(
                3000 + i as u64,
                &[[0xC0 + i as u8; 32]],
                valid_from,
            ),
        };
        let payload = delta.encode_payload();

        let sig = prudent_core::codec::cose::HybridEnvelope44::sign(
            payload.to_vec(),
            prudent_core::codec::CosePurpose::CapabilityDelta,
            &sks.ed25519,
            &sks.mldsa,
        )
        .expect("COSE payload must fit the profile")
        .signature;
        let env = delta.encode_to_envelope(sig);
        let bytes = env.encode().expect("encode capability-delta");
        write_bytes(dir, name, &bytes);
    }
}

// --- positive rac ---------------------------------------------------------

fn write_positive_racs(dir: &Path) {
    let issuer_a = DidUri::new("did:web:site-a.example").unwrap();
    let (_ks, sks) = derive_keyset_from_seed(SEED_ISSUER_A);

    for i in 0..5 {
        let issued_at = T0 + (i as u64) * ONE_HOUR_MS;
        let rac = Rac {
            rac_id: [0xE0 + i as u8; 16],
            vc_id_ref: [0x01 + i as u8; 16],
            issued_at,
            valid_until: issued_at + ONE_HOUR_MS,
            issuer_did: issuer_a.clone(),
        };
        let payload = rac.encode_payload();
        // Sign the L25 domain-separated signing input (ADR-0038).

        let sig = prudent_core::codec::cose_sign1::Ed25519Envelope::sign(
            payload.to_vec(),
            prudent_core::codec::CosePurpose::Reaffirmation,
            &sks.ed25519,
        )
        .expect("COSE payload must fit the profile")
        .signature;
        let env = rac.encode_to_envelope(sig);
        let bytes = env.encode().expect("encode rac envelope");
        write_bytes(dir, &format!("rac-{:03}.cbor", i + 1), &bytes);
    }
}

// --- positive offline-offer ----------------------------------------------

fn write_positive_offline_offers(dir: &Path) {
    let issuer_a = DidUri::new("did:web:site-a.example").unwrap();
    let (_ks, sks) = derive_keyset_from_seed(SEED_ISSUER_A);

    // Re-use member-vc-001's bytes as the embedded credential so the
    // offer corpus is self-contained but anchored against the
    // positive member-vc corpus. We re-derive the envelope here rather
    // than reading from disk so this binary stays a clean producer.
    let embedded_001 = {
        let (subj_ks, _) = derive_keyset_from_seed(SEED_MEMBER_001);
        let subject_keys: KeySetBytes = (&subj_ks).into();
        let vc = MemberVC {
            vc_id: vc_id_from_seed(SEED_MEMBER_001),
            issuer: DidUri::new("did:web:site-a.example").unwrap(),
            subject_pubkey_thumbprint: subj_ks.thumbprint(),
            subject_keys,
            capabilities: ScopeSet::from_strings(["mesh.peer"]).unwrap(),
            valid_from: T0,
            valid_until: T0 + ONE_YEAR_MS,
            status_list_ref: StatusListRef::new("https://site-a.example/status/0.cbor", 42)
                .unwrap(),
            transparency_proof: locked_inclusion_proof(100, &[[0xAA; 32], [0xBB; 32]], T0),
        };
        let payload = vc.encode_payload();

        let (_, issuer_sks) = derive_keyset_from_seed(SEED_ISSUER_A);
        let sig = prudent_core::codec::cose::HybridEnvelope44::sign(
            payload.to_vec(),
            prudent_core::codec::CosePurpose::MemberVc,
            &issuer_sks.ed25519,
            &issuer_sks.mldsa,
        )
        .expect("COSE payload must fit the profile")
        .signature;
        vc.encode_to_envelope(sig)
            .encode()
            .expect("embed member-vc-001")
    };

    for i in 0..5 {
        let expires_at = T0 + (i as u64) * ONE_HOUR_MS + 24 * ONE_HOUR_MS;
        let offer = OfflineCredentialOffer {
            issuer_did: issuer_a.clone(),
            credential: embedded_001.clone(),
            offer_id: [0xF0 + i as u8; 16],
            expires_at,
        };
        let canonical = offer.encode_payload();
        // Use the strict RFC COSE signing/verification API with the operation-selected
        // expected purpose/context (PROTOCOLS §3.1 / ADR-0090).

        let sig = prudent_core::codec::cose_sign1::Ed25519Envelope::sign(
            canonical.to_vec(),
            prudent_core::codec::CosePurpose::OfflineOffer,
            &sks.ed25519,
        )
        .expect("COSE payload must fit the profile")
        .signature;
        let env = offer.encode_to_envelope(sig);
        let bytes = env.encode().expect("encode offline-offer");
        write_bytes(dir, &format!("offline-offer-{:03}.cbor", i + 1), &bytes);
    }
}

// --- negative member-vc ---------------------------------------------------

fn write_negative_member_vcs(dir: &Path) {
    use coset::CborSerializable;

    let issuer = DidUri::new("did:web:site-a.example").unwrap();
    let (_issuer_ks, issuer_sks) = derive_keyset_from_seed(SEED_NEG_ISSUER);

    // Build a valid baseline VC, then mutate.
    let baseline_vc = canonical_baseline_vc(&issuer, SEED_NEG_SUBJ);
    let payload = baseline_vc.encode_payload();

    let sig = prudent_core::codec::cose::HybridEnvelope44::sign(
        payload.to_vec(),
        prudent_core::codec::CosePurpose::MemberVc,
        &issuer_sks.ed25519,
        &issuer_sks.mldsa,
    )
    .expect("COSE payload must fit the profile")
    .signature;

    // 001 — stripping: COSE_Sign1 carrying only the Ed25519 sig (drops
    // ML-DSA). The verifier MUST reject as `WrongSignatureCount(1)`.
    {
        let mut cs = coset::CoseSign::from_slice(
            &prudent_core::codec::cose::HybridEnvelope44 {
                payload: payload.clone(),
                signature: sig.clone(),
            }
            .encode()
            .expect("encode valid baseline"),
        )
        .expect("parse for mutation");
        cs.signatures.pop(); // remove ML-DSA leaf
        let bytes = cs.to_vec().expect("strip-mldsa");
        write_bytes(dir, "stripping-cose-sign1-member-001.cbor", &bytes);
    }

    // 002 — expired temporal: VC with `valid_until < T0`. Decode
    // succeeds (well-formed); the verifier rejects as `Expired { … }`.
    {
        let mut vc = baseline_vc.clone();
        vc.valid_from = T0 - ONE_YEAR_MS;
        vc.valid_until = T0 - 1; // strictly before "now"
        let payload2 = vc.encode_payload();

        let sig2 = prudent_core::codec::cose::HybridEnvelope44::sign(
            payload2.to_vec(),
            prudent_core::codec::CosePurpose::MemberVc,
            &issuer_sks.ed25519,
            &issuer_sks.mldsa,
        )
        .expect("COSE payload must fit the profile")
        .signature;
        let env = vc.encode_to_envelope(sig2);
        let bytes = env.encode().expect("expired-temporal encode");
        write_bytes(dir, "expired-temporal-member-001.cbor", &bytes);
    }

    // 003 — thumbprint–keyset mismatch: the credential's
    // `subject_pubkey_thumbprint` is well-formed but NOT the SHA-256
    // over `subject_keys`. The decoder catches this at L15 enforcement
    // time per ADR-0014.
    {
        let mut vc = baseline_vc.clone();
        // Flip the thumbprint to all-0xFF so it can't match the
        // keyset SHA-256.
        vc.subject_pubkey_thumbprint = prudent_core::identity::PubkeyThumbprint([0xFF; 32]);
        let payload2 = vc.encode_payload();

        let sig2 = prudent_core::codec::cose::HybridEnvelope44::sign(
            payload2.to_vec(),
            prudent_core::codec::CosePurpose::MemberVc,
            &issuer_sks.ed25519,
            &issuer_sks.mldsa,
        )
        .expect("COSE payload must fit the profile")
        .signature;
        let env = vc.encode_to_envelope(sig2);
        let bytes = env.encode().expect("thumbprint-mismatch encode");
        write_bytes(dir, "thumbprint-mismatch-member-001.cbor", &bytes);
    }
}

// --- negative x-site-tc ---------------------------------------------------

fn write_negative_x_site_tcs(dir: &Path) {
    use coset::CborSerializable;

    let issuer = DidUri::new("did:web:site-a.example").unwrap();
    let subject = DidUri::new("did:web:peer-neg.example").unwrap();
    let (_issuer_ks, issuer_sks) = derive_keyset_from_seed(SEED_NEG_ISSUER);
    let (subj_ks, _) = derive_keyset_from_seed(SEED_NEG_SUBJ);
    let subject_keys: KeySetBytes = (&subj_ks).into();
    let tc = XSiteTC {
        tc_id: [0xCD; 16],
        issuer: issuer.clone(),
        subject,
        subject_root_pubkeys: subject_keys,
        recognised_capabilities: ScopeSet::from_strings(["mesh.peer"]).unwrap(),
        valid_from: T0,
        valid_until: T0 + 2 * ONE_YEAR_MS,
        status_list_ref: StatusListRef::new("https://site-a.example/tc-status/0.cbor", 0).unwrap(),
        transparency_proof: locked_inclusion_proof(9999, &[[0x9F; 32]], T0),
    };
    let payload = tc.encode_payload();

    let sig = prudent_core::codec::cose::HybridEnvelope44::sign(
        payload.to_vec(),
        prudent_core::codec::CosePurpose::XSiteTrust,
        &issuer_sks.ed25519,
        &issuer_sks.mldsa,
    )
    .expect("COSE payload must fit the profile")
    .signature;

    // 001 — stripping ML-DSA leaf.
    {
        let mut cs = coset::CoseSign::from_slice(
            &prudent_core::codec::cose::HybridEnvelope44 {
                payload: payload.clone(),
                signature: sig.clone(),
            }
            .encode()
            .expect("encode valid baseline"),
        )
        .expect("parse for mutation");
        cs.signatures.pop();
        let bytes = cs.to_vec().expect("strip-mldsa x-site-tc");
        write_bytes(dir, "stripping-cose-sign1-xsite-001.cbor", &bytes);
    }

    // 002 — chain-break: `recognised_capabilities` claims a scope
    // (`admission.officer`) that the issuer's own credentials wouldn't
    // carry. The wire decode succeeds (well-formed) but a verifier
    // walking the chain with the issuer's parent scope set MUST reject
    // as `RecognisedCapabilitiesNotSubset` (L8). We embed a marker
    // scope so the harness can identify the intended-overreach case.
    {
        let mut bad_tc = tc.clone();
        bad_tc.recognised_capabilities =
            ScopeSet::from_strings(["mesh.peer", "admission.officer"]).unwrap();
        let payload2 = bad_tc.encode_payload();

        let sig2 = prudent_core::codec::cose::HybridEnvelope44::sign(
            payload2.to_vec(),
            prudent_core::codec::CosePurpose::XSiteTrust,
            &issuer_sks.ed25519,
            &issuer_sks.mldsa,
        )
        .expect("COSE payload must fit the profile")
        .signature;
        let env = bad_tc.encode_to_envelope(sig2);
        let bytes = env.encode().expect("chain-break encode");
        write_bytes(dir, "chain-break-xsite-001.cbor", &bytes);
    }
}

// --- negative federation-group --------------------------------------------

fn write_negative_federation_groups(dir: &Path) {
    let admin = DidUri::new("did:web:admin-a.example").unwrap();
    let (_ks, sks) = derive_keyset_from_seed(SEED_NEG_ISSUER);

    // 001 — temporal: valid_until in the past.
    let group = FederationGroup {
        group_id: [0xF0; 16],
        member_sites: vec![DidUri::new("did:web:m-expired.example").unwrap()],
        unified_capabilities: ScopeSet::from_strings(["mesh.peer"]).unwrap(),
        valid_from: T0 - 2 * ONE_YEAR_MS,
        valid_until: T0 - 1,
        issuer: admin,
        transparency_proof: locked_inclusion_proof(9_998, &[[0x88; 32]], T0 - 2 * ONE_YEAR_MS),
    };
    let payload = group.encode_payload();

    let sig = prudent_core::codec::cose::HybridEnvelope44::sign(
        payload.to_vec(),
        prudent_core::codec::CosePurpose::FederationGroup,
        &sks.ed25519,
        &sks.mldsa,
    )
    .expect("COSE payload must fit the profile")
    .signature;
    let env = group.encode_to_envelope(sig);
    let bytes = env.encode().expect("federation-group expired encode");
    write_bytes(dir, "expired-temporal-fg-001.cbor", &bytes);
}

// --- helpers -------------------------------------------------------------

/// Deterministic vc_id from a seed — first 16 bytes of the seed.
fn vc_id_from_seed(seed: [u8; 32]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out.copy_from_slice(&seed[..16]);
    out
}

/// Build a locked InclusionProof. The merkle path and STH are
/// deterministic functions of the supplied inputs; the verifier
/// validates the proof structurally (L7 size caps) but cryptographic
/// SHA-256 verification is the transparency module's job — at
/// vector-generation time we record whatever bytes the spec accepts.
fn locked_inclusion_proof(
    log_index: u64,
    merkle_path: &[[u8; 32]],
    sth_timestamp: u64,
) -> InclusionProof {
    InclusionProof {
        log_id: [0x55; 32],
        log_index,
        merkle_path: merkle_path.to_vec(),
        sth_ref: SthRef {
            tree_size: log_index + 1,
            root_hash: [0x66; 32],
            timestamp: sth_timestamp,
            sig: vec![0x77; 64],
        },
    }
}

/// Baseline VC reused by the negative-vector mutators.
fn canonical_baseline_vc(issuer: &DidUri, subj_seed: [u8; 32]) -> MemberVC {
    let (subj_ks, _) = derive_keyset_from_seed(subj_seed);
    let subject_keys: KeySetBytes = (&subj_ks).into();
    MemberVC {
        vc_id: [0xBC; 16],
        issuer: issuer.clone(),
        subject_pubkey_thumbprint: subj_ks.thumbprint(),
        subject_keys,
        capabilities: ScopeSet::from_strings(["mesh.peer"]).unwrap(),
        valid_from: T0,
        valid_until: T0 + ONE_YEAR_MS,
        status_list_ref: StatusListRef::new("https://site-a.example/status/0.cbor", 1).unwrap(),
        transparency_proof: locked_inclusion_proof(1, &[[0xA1; 32]], T0),
    }
}

fn write_bytes(dir: &Path, name: &str, bytes: &[u8]) {
    let path = dir.join(name);
    fs::write(&path, bytes).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
    println!("wrote {} ({} bytes)", path.display(), bytes.len());
}

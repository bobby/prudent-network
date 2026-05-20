//! Issuer-side helper for building a signed [`HybridEnvelope44`]
//! around a [`FederationGroup`] credential.
//!
//! Federation Group semantics per `ADMISSION.md §5.2`: the group
//! admin Site declares "Sites {A, B, C, …} collectively form a
//! transitive federation with unified scope {x, y, z}". The verifier
//! consumes this as a **one-way declaration** — there's no
//! counter-signed acknowledgement from each member; the unified
//! scope is honoured only after intersection with each member's own
//! credential scope, so a hostile admin can't widen anyone's scope
//! beyond what they themselves grant.
//!
//! # Why no L8 subset check on `unified_capabilities`
//!
//! Unlike X-Site TC (where `recognised_capabilities ⊆ issuer_parent_caps`
//! is load-bearing because the issuer claims to recognise the
//! subject's scope), the federation group's `unified_capabilities`
//! is **not** bounded by the admin's own scope. A federation
//! including Sites that grant different scopes legitimately has
//! `unified_capabilities` exceeding any single member's grant — the
//! intersection at the verifier (see
//! [`verifier::federation::expand_groups`](crate::verifier::federation::expand_groups))
//! ensures the group can't widen a member's effective scope past what
//! their own credentials carry. The admin's role here is *enumerative*,
//! not authoritative-over-scope.
//!
//! # Pre-sign gates
//!
//! 1. **Positive validity window** — `valid_until > valid_from`
//! 2. **Non-empty member list** — a zero-member federation has no
//!    semantic content; refuse pre-sign so a caller bug surfaces
//!    loudly
//! 3. **Member count cap** — `member_sites.len() <= MAX_GROUP_MEMBERS`
//!    (mirrors the wire-decoder L7 cap so a caller who fabricates a
//!    too-large list gets an issuer-side rejection)
//! 4. **No duplicate members** — mirrors the
//!    `CredentialError::DuplicateGroupMember` wire-decoder check
//!
//! # Signing input
//!
//! The hybrid signature is computed over the L25 domain-separated
//! signing input produced by
//! [`prudent_core::credentials::federation_group_signing_input`] (per
//! ADR-0033) — same `DOMAIN_TAG ‖ len_be(payload) ‖ payload` SHA-256
//! shape used for [`MemberVC`](prudent_core::credentials::MemberVC),
//! [`XSiteTC`](prudent_core::credentials::XSiteTC), and
//! [`CapabilityDelta`](prudent_core::credentials::CapabilityDelta).

use prudent_core::capability::ScopeSet;
use prudent_core::codec::cose::HybridEnvelope44;
use prudent_core::credentials::{
    federation_group::MAX_GROUP_MEMBERS, federation_group_signing_input, DidUri, FederationGroup,
    InclusionProof,
};
use prudent_core::crypto::hybrid::sign_hybrid_44;
use prudent_core::identity::SecretKeyBundle;

use super::error::FederationGroupIssueError;

/// Inputs to [`build_federation_group`]. Grouped into a struct to
/// avoid positional-swap mistakes on `valid_from` / `valid_until`.
#[derive(Clone, Debug)]
pub struct FederationGroupIssuanceInput {
    /// UUIDv7 identifying this group credential. Caller-supplied
    /// (L26 — no internal RNG).
    pub group_id: [u8; 16],
    /// Group admin Site DID (the issuer; will sign).
    pub admin_did: DidUri,
    /// Site DIDs forming the transitive federation. Must be
    /// non-empty, ≤ `MAX_GROUP_MEMBERS`, and unique.
    pub member_sites: Vec<DidUri>,
    /// Unified capability scope exposed by the group. NOT bounded
    /// by the admin's own scope (see module docs).
    pub unified_capabilities: ScopeSet,
    /// Validity window.
    pub valid_from: u64,
    pub valid_until: u64,
    /// Rekor v2 inclusion proof (caller obtains via the
    /// transparency client).
    pub transparency_proof: InclusionProof,
}

/// Issued credential — the typed [`FederationGroup`] + its envelope.
#[derive(Clone, Debug)]
pub struct IssuedFederationGroup {
    pub group: FederationGroup,
    pub envelope: HybridEnvelope44,
}

/// Sign a [`FederationGroup`] using the admin Site's root
/// [`SecretKeyBundle`]. Enforces four pre-sign gates before
/// computing the hybrid signature.
pub fn build_federation_group(
    input: FederationGroupIssuanceInput,
    admin_root_secret: &SecretKeyBundle,
) -> Result<IssuedFederationGroup, FederationGroupIssueError> {
    // 1. Positive validity window.
    if input.valid_until <= input.valid_from {
        return Err(FederationGroupIssueError::InvalidValidityWindow {
            valid_from: input.valid_from,
            valid_until: input.valid_until,
        });
    }

    // 2. Non-empty member list.
    if input.member_sites.is_empty() {
        return Err(FederationGroupIssueError::EmptyMemberList);
    }

    // 3. Member count cap.
    if input.member_sites.len() > MAX_GROUP_MEMBERS {
        return Err(FederationGroupIssueError::TooManyMembers {
            actual: input.member_sites.len(),
            max: MAX_GROUP_MEMBERS,
        });
    }

    // 4. No duplicate members. O(n²) is fine — n ≤ 64.
    for (i, did) in input.member_sites.iter().enumerate() {
        if input.member_sites[..i].iter().any(|prior| prior == did) {
            return Err(FederationGroupIssueError::DuplicateMember {
                did: did.as_str().to_string(),
            });
        }
    }

    // 5. Build the typed credential.
    let group = FederationGroup {
        group_id: input.group_id,
        member_sites: input.member_sites,
        unified_capabilities: input.unified_capabilities,
        valid_from: input.valid_from,
        valid_until: input.valid_until,
        issuer: input.admin_did,
        transparency_proof: input.transparency_proof,
    };

    // 6. Sign the L25 domain-separated signing input (ADR-0033).
    let payload = group.encode_payload();
    let signing_input = federation_group_signing_input(&payload);
    let signature = sign_hybrid_44(
        &admin_root_secret.ed25519,
        &admin_root_secret.mldsa,
        &signing_input,
    );
    let envelope = HybridEnvelope44 { payload, signature };

    Ok(IssuedFederationGroup { group, envelope })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verifier::chain::TrustedRoot;
    use crate::verifier::federation::expand_groups;
    use prudent_core::credentials::SthRef;
    use prudent_core::crypto::hybrid::verify_hybrid_44;
    use prudent_core::identity::derive_keyset_from_seed;

    const T0: u64 = 1_700_000_000_000;
    const ONE_YEAR_MS: u64 = 365 * 24 * 60 * 60 * 1000;

    fn locked_proof() -> InclusionProof {
        InclusionProof {
            log_id: [0x33; 32],
            log_index: 555,
            merkle_path: vec![[0x44; 32]],
            sth_ref: SthRef {
                tree_size: 1_000,
                root_hash: [0x55; 32],
                timestamp: T0 + 100,
                sig: vec![0x66; 64],
            },
        }
    }

    fn admin_secrets() -> (prudent_core::identity::KeySetTyped, SecretKeyBundle) {
        derive_keyset_from_seed([0x22; 32])
    }

    fn three_member_input() -> FederationGroupIssuanceInput {
        FederationGroupIssuanceInput {
            group_id: [0xFE; 16],
            admin_did: DidUri::new("did:web:admin.example").unwrap(),
            member_sites: vec![
                DidUri::new("did:web:a.example").unwrap(),
                DidUri::new("did:web:b.example").unwrap(),
                DidUri::new("did:web:c.example").unwrap(),
            ],
            unified_capabilities: ScopeSet::from_strings(["mesh.peer", "transparency.audit"])
                .unwrap(),
            valid_from: T0,
            valid_until: T0 + ONE_YEAR_MS,
            transparency_proof: locked_proof(),
        }
    }

    #[test]
    fn happy_path_signs_round_trips_and_expands_at_verifier() {
        let (admin_ks, secrets) = admin_secrets();
        let issued = build_federation_group(three_member_input(), &secrets).expect("happy path");
        // Envelope re-encodes byte-identically.
        let bytes = issued.envelope.encode().expect("envelope encode");
        let reparsed = HybridEnvelope44::decode(&bytes).expect("decode envelope");
        assert_eq!(reparsed.encode().unwrap(), bytes);
        // Typed credential decodes back identically.
        let decoded = FederationGroup::decode_from_envelope(&reparsed).expect("group decode");
        assert_eq!(decoded, issued.group);
        // Hybrid signature verifies against admin pubkeys, over the
        // L25 domain-separated signing input (ADR-0033).
        let signing_input = federation_group_signing_input(&reparsed.payload);
        verify_hybrid_44(
            &admin_ks.ed25519,
            &admin_ks.mldsa,
            &signing_input,
            &reparsed.signature,
        )
        .expect("hybrid-44 verify");
        // Verifier-side expand_groups recognises this credential's
        // scope intersection.
        let trusted = [TrustedRoot {
            site: decoded.issuer.clone(),
            root_pubkeys: (&admin_ks).into(),
        }];
        let member_claim_scope =
            ScopeSet::from_strings(["mesh.peer", "admission.member"]).unwrap();
        let effective = expand_groups(
            &DidUri::new("did:web:a.example").unwrap(),
            &member_claim_scope,
            std::slice::from_ref(&decoded),
            &trusted,
            T0 + ONE_YEAR_MS / 2,
        );
        // Intersection of {mesh.peer, admission.member} with
        // {mesh.peer, transparency.audit} = {mesh.peer}.
        assert_eq!(effective.len(), 1);
        assert_eq!(effective.as_slice()[0].as_string(), "mesh.peer");
    }

    #[test]
    fn empty_member_list_rejects() {
        let (_admin_ks, secrets) = admin_secrets();
        let mut input = three_member_input();
        input.member_sites = vec![];
        let err = build_federation_group(input, &secrets).expect_err("must reject");
        assert!(matches!(err, FederationGroupIssueError::EmptyMemberList));
    }

    #[test]
    fn too_many_members_rejects_at_max_plus_one() {
        let (_admin_ks, secrets) = admin_secrets();
        let mut input = three_member_input();
        input.member_sites = (0..=MAX_GROUP_MEMBERS)
            .map(|i| DidUri::new(format!("did:web:m{i}.example")).unwrap())
            .collect();
        let err = build_federation_group(input, &secrets).expect_err("must reject");
        assert!(
            matches!(
                err,
                FederationGroupIssueError::TooManyMembers {
                    actual,
                    max: MAX_GROUP_MEMBERS
                } if actual == MAX_GROUP_MEMBERS + 1
            ),
            "expected TooManyMembers, got {err:?}"
        );
    }

    #[test]
    fn at_max_members_is_legal() {
        // Boundary: exactly MAX_GROUP_MEMBERS must succeed.
        let (_admin_ks, secrets) = admin_secrets();
        let mut input = three_member_input();
        input.member_sites = (0..MAX_GROUP_MEMBERS)
            .map(|i| DidUri::new(format!("did:web:m{i}.example")).unwrap())
            .collect();
        let issued = build_federation_group(input, &secrets).expect("boundary case legal");
        assert_eq!(issued.group.member_sites.len(), MAX_GROUP_MEMBERS);
    }

    #[test]
    fn duplicate_member_rejects() {
        let (_admin_ks, secrets) = admin_secrets();
        let mut input = three_member_input();
        input
            .member_sites
            .push(DidUri::new("did:web:a.example").unwrap()); // duplicate of position 0
        let err = build_federation_group(input, &secrets).expect_err("must reject");
        assert!(
            matches!(
                err,
                FederationGroupIssueError::DuplicateMember { ref did }
                if did == "did:web:a.example"
            ),
            "expected DuplicateMember, got {err:?}"
        );
    }

    #[test]
    fn inverted_validity_window_rejects() {
        let (_admin_ks, secrets) = admin_secrets();
        let mut input = three_member_input();
        input.valid_from = T0 + ONE_YEAR_MS;
        input.valid_until = T0;
        let err = build_federation_group(input, &secrets).expect_err("must reject");
        assert!(matches!(
            err,
            FederationGroupIssueError::InvalidValidityWindow { .. }
        ));
    }

    #[test]
    fn admin_can_be_listed_as_member_too() {
        // Per ADR-0032 §"Residual risk", the issuer does NOT reject
        // `member_sites.contains(&admin_did)`. A Site that admins its
        // own federation AND lists itself is semantically valid — the
        // member's own credentials carry whatever scope they carry,
        // and `expand_groups` intersects accordingly. Lock the
        // legality so a future tightening must take a deliberate ADR.
        let (_admin_ks, secrets) = admin_secrets();
        let admin_did = DidUri::new("did:web:admin.example").unwrap();
        let input = FederationGroupIssuanceInput {
            group_id: [0xEE; 16],
            admin_did: admin_did.clone(),
            member_sites: vec![
                admin_did.clone(),
                DidUri::new("did:web:peer.example").unwrap(),
            ],
            unified_capabilities: ScopeSet::from_strings(["mesh.peer"]).unwrap(),
            valid_from: T0,
            valid_until: T0 + ONE_YEAR_MS,
            transparency_proof: locked_proof(),
        };
        let issued =
            build_federation_group(input, &secrets).expect("admin-as-member is legal");
        assert_eq!(issued.group.member_sites.len(), 2);
        assert_eq!(issued.group.member_sites[0], admin_did);
    }

    #[test]
    fn pre_sign_gates_run_before_signing() {
        // Bug-shape check: passing a duplicate member must not produce
        // any signature bytes. Result::Err carries no envelope.
        let (_admin_ks, secrets) = admin_secrets();
        let mut input = three_member_input();
        input
            .member_sites
            .push(DidUri::new("did:web:b.example").unwrap()); // dup of position 1
        let result = build_federation_group(input, &secrets);
        assert!(matches!(
            result,
            Err(FederationGroupIssueError::DuplicateMember { .. })
        ));
    }
}

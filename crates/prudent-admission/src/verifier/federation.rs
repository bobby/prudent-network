//! Federation Group transitive-trust expansion (`ADMISSION.md §5.2`).
//!
//! A `FederationGroup` credential enumerates member Sites + a unified
//! capability scope. Phase 1B applies the **one-way declaration**
//! semantics locked in this planning round: the group admin Site
//! publishes the group; the verifier honours the unified scope
//! without requiring counter-signed acknowledgement from each member.
//!
//! Risk: a hostile admin Site could declare unwilling Sites as
//! members. Mitigation: each member's *own* X-Site TCs still gate
//! their actual issued credentials; the group declaration only
//! affects the unified-scope read.
//!
//! # Verifier integration
//!
//! [`expand_groups`] returns the *intersection* of the credential's
//! declared capabilities with the unified scope of every group whose
//! admin is a trusted root AND that lists the credential's issuer as
//! a member. The intersection ensures the group can't widen any
//! member's scope beyond what the credential itself declared.
//!
//! If multiple groups match, the result is the intersection across
//! all of them.

use prudent_core::capability::ScopeSet;
use prudent_core::credentials::{DidUri, FederationGroup};

use super::chain::TrustedRoot;

/// Compute the effective scope after applying every relevant
/// FederationGroup to `base_caps`.
///
/// `claim_issuer` is the credential's issuer DID. For each group:
///
/// - The group's `issuer` (the group admin) MUST be in
///   `trusted_roots`. Groups issued by untrusted Sites are silently
///   skipped (the verifier can't authenticate them; we don't error).
///   The caller is expected to have pre-verified each group's hybrid
///   signature against the admin's published pubkeys.
/// - `claim_issuer` MUST be listed in the group's `member_sites`.
///   Groups that don't list `claim_issuer` don't apply.
///
/// Returns the effective scope. If no groups match, the result is
/// `base_caps` unchanged.
pub fn expand_groups(
    claim_issuer: &DidUri,
    base_caps: &ScopeSet,
    groups: &[FederationGroup],
    trusted_roots: &[TrustedRoot],
    now_ms: u64,
) -> ScopeSet {
    let mut effective = base_caps.clone();
    for group in groups {
        // Group admin must be a trusted root.
        if !trusted_roots.iter().any(|r| r.site == group.issuer) {
            continue;
        }
        // Group temporal validity.
        if now_ms < group.valid_from || now_ms > group.valid_until {
            continue;
        }
        // Credential issuer must be listed.
        if !group.member_sites.iter().any(|m| m == claim_issuer) {
            continue;
        }
        effective = effective.intersect(&group.unified_capabilities);
    }
    effective
}

#[cfg(test)]
mod tests {
    use super::*;
    use prudent_core::credentials::{InclusionProof, SthRef};
    use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes};

    fn trusted_root(seed: u8, host: &str) -> TrustedRoot {
        let (typed, _) = derive_keyset_from_seed([seed; 32]);
        let bytes = KeySetBytes::from(&typed);
        TrustedRoot {
            site: DidUri::new(format!("did:web:{host}")).unwrap(),
            root_pubkeys: bytes,
        }
    }

    fn sample_group(
        admin_did: &str,
        members: &[&str],
        unified: &[&str],
        valid_from: u64,
        valid_until: u64,
    ) -> FederationGroup {
        FederationGroup {
            group_id: [0u8; 16],
            member_sites: members.iter().map(|m| DidUri::new(*m).unwrap()).collect(),
            unified_capabilities: ScopeSet::from_strings(unified.iter().copied()).unwrap(),
            valid_from,
            valid_until,
            issuer: DidUri::new(admin_did).unwrap(),
            transparency_proof: InclusionProof {
                log_id: [0u8; 32],
                log_index: 0,
                merkle_path: vec![],
                sth_ref: SthRef {
                    tree_size: 1,
                    root_hash: [0u8; 32],
                    timestamp: 0,
                    sig: vec![],
                },
            },
        }
    }

    #[test]
    fn no_groups_returns_base_unchanged() {
        let base = ScopeSet::from_strings(["mesh.peer", "audit.read"]).unwrap();
        let issuer = DidUri::new("did:web:member.example").unwrap();
        let out = expand_groups(&issuer, &base, &[], &[], 1_000);
        assert_eq!(out, base);
    }

    #[test]
    fn matching_group_intersects_with_unified_caps() {
        let admin = trusted_root(0x10, "admin.example");
        let issuer = DidUri::new("did:web:member.example").unwrap();
        let base = ScopeSet::from_strings(["mesh.peer", "audit.read", "service.host"]).unwrap();
        let group = sample_group(
            admin.site.as_str(),
            &["did:web:member.example"],
            &["mesh.peer", "audit.read"],
            0,
            10_000,
        );
        let out = expand_groups(&issuer, &base, &[group], &[admin], 1_000);
        // service.host is in base but NOT in the group's unified
        // scope — intersection drops it.
        assert_eq!(
            out,
            ScopeSet::from_strings(["mesh.peer", "audit.read"]).unwrap()
        );
    }

    #[test]
    fn group_with_untrusted_admin_skipped() {
        let trusted = trusted_root(0x20, "trusted.example");
        let untrusted_admin = "did:web:untrusted.example";
        let issuer = DidUri::new("did:web:member.example").unwrap();
        let base = ScopeSet::from_strings(["mesh.peer", "admin.site"]).unwrap();
        let group = sample_group(
            untrusted_admin,
            &["did:web:member.example"],
            &["mesh.peer"], // would restrict scope
            0,
            10_000,
        );
        let out = expand_groups(&issuer, &base, &[group], &[trusted], 1_000);
        // Group admin not trusted → group skipped → base unchanged.
        assert_eq!(out, base);
    }

    #[test]
    fn group_not_listing_claim_issuer_skipped() {
        let admin = trusted_root(0x30, "admin.example");
        let issuer = DidUri::new("did:web:not-a-member.example").unwrap();
        let base = ScopeSet::from_strings(["mesh.peer", "admin.site"]).unwrap();
        let group = sample_group(
            admin.site.as_str(),
            &["did:web:member.example"], // claim issuer NOT in this list
            &["mesh.peer"],
            0,
            10_000,
        );
        let out = expand_groups(&issuer, &base, &[group], &[admin], 1_000);
        assert_eq!(out, base);
    }

    #[test]
    fn expired_group_skipped() {
        let admin = trusted_root(0x40, "admin.example");
        let issuer = DidUri::new("did:web:member.example").unwrap();
        let base = ScopeSet::from_strings(["mesh.peer", "admin.site"]).unwrap();
        let group = sample_group(
            admin.site.as_str(),
            &["did:web:member.example"],
            &["mesh.peer"],
            0,
            500, // expires before `now`
        );
        let out = expand_groups(&issuer, &base, &[group], &[admin], 1_000);
        assert_eq!(out, base);
    }

    #[test]
    fn multiple_matching_groups_intersect_successively() {
        let admin = trusted_root(0x50, "admin.example");
        let issuer = DidUri::new("did:web:member.example").unwrap();
        let base = ScopeSet::from_strings(["mesh.peer", "audit.read", "service.host"]).unwrap();
        // Group A: allows mesh.peer + audit.read
        let g1 = sample_group(
            admin.site.as_str(),
            &["did:web:member.example"],
            &["mesh.peer", "audit.read"],
            0,
            10_000,
        );
        // Group B: allows audit.read + service.host
        let g2 = sample_group(
            admin.site.as_str(),
            &["did:web:member.example"],
            &["audit.read", "service.host"],
            0,
            10_000,
        );
        let out = expand_groups(&issuer, &base, &[g1, g2], &[admin], 1_000);
        // Intersection of {mesh.peer, audit.read} and {audit.read,
        // service.host} = {audit.read}. Base also restricted to it.
        assert_eq!(out, ScopeSet::from_strings(["audit.read"]).unwrap());
    }
}

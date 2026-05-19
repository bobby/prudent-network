//! Cross-Site Trust Credential chain walker (L8 enforcement).
//!
//! Given a chain `[tc_1, tc_2, …, tc_N]` where `tc_1.issuer` is a
//! Site the verifier trusts and `tc_N.subject` is the credential
//! issuer, verify that:
//!
//! 1. **Composition.** `tc_i.subject == tc_{i+1}.issuer` for every
//!    adjacent pair. The chain is a sequence, not a bag.
//! 2. **Signatures.** Each `tc_i` is hybrid-signed by
//!    `tc_{i-1}.subject_root_pubkeys` (the prior hop's recognised
//!    keys for the issuing Site). `tc_1` is signed by the verifier's
//!    trusted-root pubkeys.
//! 3. **Capability subsetting (L8).** For every i ≥ 2,
//!    `tc_i.recognised_capabilities ⊆ tc_{i-1}.recognised_capabilities`.
//!    No hop widens scope it received.
//! 4. **Temporal validity.** Every hop is within
//!    `[valid_from, valid_until]` at `now`.
//!
//! Returns the chain's effective recognised-capabilities set — the
//! intersection of all hops' recognised_capabilities — for the
//! caller's capability check. (Sequence-of-subsets means the
//! intersection equals the final hop's set, but expressing it that
//! way keeps the contract explicit.)
//!
//! # What this walker does NOT do
//!
//! - **No transparency-proof verification on each TC.** Each TC
//!   embeds an `InclusionProof`; verifying them is the caller's job
//!   via the transparency client. Reason: the chain walker is sync /
//!   deterministic; the inclusion-proof verifier needs the Rekor
//!   client + cache, which are owned at the verifier-engine layer.
//! - **No status-list check on each TC.** Same rationale —
//!   `StatusBucketProvider` is at the engine layer.
//! - **No chain discovery.** The caller presents the chain;
//!   discovery (walking did:web service entries) is Phase 1B.

use prudent_core::capability::ScopeSet;
use prudent_core::codec::cose::HybridEnvelope44;
use prudent_core::credentials::{DidUri, XSiteTC};
use prudent_core::crypto::hybrid::verify_hybrid_44_bytes;
use prudent_core::identity::KeySetBytes;

use super::error::VerifierError;

/// A trusted-root entry: a Site DID + that Site's hybrid root keys.
/// The verifier is constructed with a `Vec<TrustedRoot>` — the set
/// of Sites whose root keys it accepts as chain anchors.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrustedRoot {
    pub site: DidUri,
    pub root_pubkeys: KeySetBytes,
}

/// One link of an X-Site TC chain, paired with the envelope it was
/// presented inside so the signature verifier can re-check the
/// hybrid sig over the original payload bytes.
#[derive(Clone, Debug)]
pub struct ChainLink {
    pub tc: XSiteTC,
    pub envelope: HybridEnvelope44,
}

/// Result of a successful chain walk: the cumulative recognised
/// capabilities and the final hop's `subject_root_pubkeys` (which
/// the engine then authenticates the credential's issuer against).
#[derive(Clone, Debug)]
pub struct ChainOutcome {
    /// Effective recognised capabilities at the chain tail. Because
    /// of the subset-at-every-hop invariant, this equals the last
    /// hop's `recognised_capabilities`.
    pub effective_capabilities: ScopeSet,
    /// The credential issuer's root pubkeys, as recognised by the
    /// last hop. The engine verifies the credential's hybrid sig
    /// against these.
    pub issuer_root_pubkeys: KeySetBytes,
    /// The credential issuer DID (last hop's `subject`).
    pub issuer: DidUri,
}

/// Walk the chain. `now` is epoch milliseconds (credential validity
/// is in ms per `ADMISSION.md §3.2`).
pub fn walk_chain(
    chain: &[ChainLink],
    trusted_roots: &[TrustedRoot],
    now_ms: u64,
) -> Result<ChainOutcome, VerifierError> {
    if chain.is_empty() {
        return Err(VerifierError::ChainBreak(
            "empty chain presented".to_string(),
        ));
    }

    // Step 1: the first hop's issuer must be a trusted root, and the
    // first hop's signature must verify against that root's pubkeys.
    let root = trusted_roots
        .iter()
        .find(|r| r.site == chain[0].tc.issuer)
        .ok_or_else(|| {
            VerifierError::ChainBreak(format!(
                "first hop issuer {} not in trusted-root set",
                chain[0].tc.issuer.as_str()
            ))
        })?;

    let mut prior_subject_pubkeys: KeySetBytes = root.root_pubkeys.clone();

    for (idx, link) in chain.iter().enumerate() {
        // Temporal.
        if now_ms < link.tc.valid_from || now_ms > link.tc.valid_until {
            return Err(VerifierError::ChainTemporal { hop: idx });
        }

        // Composition: issuer of this hop must equal the prior hop's
        // subject. (Skip the very first hop; we handled it via the
        // trusted-root lookup.)
        if idx > 0 && link.tc.issuer != chain[idx - 1].tc.subject {
            return Err(VerifierError::ChainDiscontinuity { hop: idx });
        }

        // Signature.
        verify_hop_signature(link, &prior_subject_pubkeys, idx)?;

        // L8 capability subset: for hop ≥ 1, recognised_capabilities
        // must be a subset of the prior hop's recognised_capabilities.
        if idx > 0 {
            let prior_caps = &chain[idx - 1].tc.recognised_capabilities;
            if !link.tc.recognised_capabilities.is_subset_of(prior_caps) {
                return Err(VerifierError::L8SubsetViolation { hop: idx });
            }
        }

        // Carry forward this hop's subject_root_pubkeys as the
        // signing authority for the next hop.
        prior_subject_pubkeys = link.tc.subject_root_pubkeys.clone();
    }

    let tail = chain.last().expect("chain non-empty guard above");
    Ok(ChainOutcome {
        effective_capabilities: tail.tc.recognised_capabilities.clone(),
        issuer_root_pubkeys: tail.tc.subject_root_pubkeys.clone(),
        issuer: tail.tc.subject.clone(),
    })
}

fn verify_hop_signature(
    link: &ChainLink,
    signer_pubkeys: &KeySetBytes,
    hop: usize,
) -> Result<(), VerifierError> {
    verify_hybrid_44_bytes(
        &signer_pubkeys.ed25519,
        &signer_pubkeys.mldsa,
        &link.envelope.payload,
        &link.envelope.signature,
    )
    .map_err(|_| VerifierError::ChainSignature { hop })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use prudent_core::capability::ScopeSet;
    use prudent_core::credentials::{InclusionProof, StatusListRef, SthRef};
    use prudent_core::crypto::hybrid::sign_hybrid_44;
    use prudent_core::identity::{derive_keyset_from_seed, KeySetTyped, SecretKeyBundle};

    fn sample_proof() -> InclusionProof {
        InclusionProof {
            log_id: [0u8; 32],
            log_index: 0,
            merkle_path: vec![],
            sth_ref: SthRef {
                tree_size: 1,
                root_hash: [0u8; 32],
                timestamp: 1_700_000_000_000,
                sig: vec![],
            },
        }
    }

    fn build_tc(
        issuer: &str,
        subject: &str,
        subject_keys: &KeySetBytes,
        caps: ScopeSet,
        valid_until: u64,
        signer: &SecretKeyBundle,
    ) -> ChainLink {
        let tc = XSiteTC {
            tc_id: [0u8; 16],
            issuer: DidUri::new(issuer).unwrap(),
            subject: DidUri::new(subject).unwrap(),
            subject_root_pubkeys: subject_keys.clone(),
            recognised_capabilities: caps,
            valid_from: 1_700_000_000_000,
            valid_until,
            status_list_ref: StatusListRef::new("https://x.example/0.cbor", 0).unwrap(),
            transparency_proof: sample_proof(),
        };
        let payload = tc.encode_payload();
        let sig = sign_hybrid_44(&signer.ed25519, &signer.mldsa, &payload);
        let envelope = HybridEnvelope44 {
            payload,
            signature: sig,
        };
        ChainLink { tc, envelope }
    }

    fn site(seed: u8) -> (DidUri, KeySetTyped, SecretKeyBundle, KeySetBytes) {
        let (typed, secret) = derive_keyset_from_seed([seed; 32]);
        let bytes = KeySetBytes::from(&typed);
        let did = DidUri::new(format!("did:web:site-{seed:02x}.example")).unwrap();
        (did, typed, secret, bytes)
    }

    fn trusted_root(site: &DidUri, keys: &KeySetBytes) -> TrustedRoot {
        TrustedRoot {
            site: site.clone(),
            root_pubkeys: keys.clone(),
        }
    }

    #[test]
    fn empty_chain_rejected() {
        let err = walk_chain(&[], &[], 1_700_000_000_000).unwrap_err();
        assert!(matches!(err, VerifierError::ChainBreak(_)));
    }

    #[test]
    fn single_hop_chain_terminates_at_trusted_root() {
        let (did_a, _t_a, sec_a, keys_a) = site(0xA1);
        let (did_b, _t_b, _sec_b, keys_b) = site(0xB2);
        let caps = ScopeSet::from_strings(["mesh.peer"]).unwrap();
        let link = build_tc(
            did_a.as_str(),
            did_b.as_str(),
            &keys_b,
            caps.clone(),
            1_800_000_000_000,
            &sec_a,
        );

        let outcome =
            walk_chain(&[link], &[trusted_root(&did_a, &keys_a)], 1_700_500_000_000).expect("walk");
        assert_eq!(outcome.effective_capabilities, caps);
        assert_eq!(outcome.issuer, did_b);
        assert_eq!(outcome.issuer_root_pubkeys, keys_b);
    }

    #[test]
    fn two_hop_chain_with_subset_capabilities() {
        let (did_a, _t_a, sec_a, keys_a) = site(0x10);
        let (did_b, _t_b, sec_b, keys_b) = site(0x20);
        let (did_c, _t_c, _sec_c, keys_c) = site(0x30);
        let caps_ab = ScopeSet::from_strings(["mesh.peer", "audit.read", "service.host"]).unwrap();
        let caps_bc = ScopeSet::from_strings(["mesh.peer", "audit.read"]).unwrap();
        let l_ab = build_tc(
            did_a.as_str(),
            did_b.as_str(),
            &keys_b,
            caps_ab,
            1_800_000_000_000,
            &sec_a,
        );
        let l_bc = build_tc(
            did_b.as_str(),
            did_c.as_str(),
            &keys_c,
            caps_bc.clone(),
            1_800_000_000_000,
            &sec_b,
        );

        let outcome = walk_chain(
            &[l_ab, l_bc],
            &[trusted_root(&did_a, &keys_a)],
            1_700_500_000_000,
        )
        .expect("walk");
        assert_eq!(outcome.effective_capabilities, caps_bc);
        assert_eq!(outcome.issuer, did_c);
    }

    #[test]
    fn chain_rejects_l8_subset_violation() {
        let (did_a, _t_a, sec_a, keys_a) = site(0x40);
        let (did_b, _t_b, sec_b, keys_b) = site(0x50);
        let (did_c, _t_c, _sec_c, keys_c) = site(0x60);
        let caps_ab = ScopeSet::from_strings(["mesh.peer"]).unwrap();
        // Widens scope — B grants C "admin.site" which A never gave B.
        let caps_bc = ScopeSet::from_strings(["mesh.peer", "admin.site"]).unwrap();
        let l_ab = build_tc(
            did_a.as_str(),
            did_b.as_str(),
            &keys_b,
            caps_ab,
            1_800_000_000_000,
            &sec_a,
        );
        let l_bc = build_tc(
            did_b.as_str(),
            did_c.as_str(),
            &keys_c,
            caps_bc,
            1_800_000_000_000,
            &sec_b,
        );

        let err = walk_chain(
            &[l_ab, l_bc],
            &[trusted_root(&did_a, &keys_a)],
            1_700_500_000_000,
        )
        .unwrap_err();
        assert!(matches!(err, VerifierError::L8SubsetViolation { hop: 1 }));
    }

    #[test]
    fn chain_rejects_when_first_hop_issuer_not_trusted() {
        let (did_a, _, sec_a, _keys_a) = site(0x70);
        let (did_b, _, _, keys_b) = site(0x80);
        let (did_c, _, _, keys_c) = site(0x90); // unrelated trusted root
        let caps = ScopeSet::from_strings(["mesh.peer"]).unwrap();
        let link = build_tc(
            did_a.as_str(),
            did_b.as_str(),
            &keys_b,
            caps,
            1_800_000_000_000,
            &sec_a,
        );
        let err =
            walk_chain(&[link], &[trusted_root(&did_c, &keys_c)], 1_700_500_000_000).unwrap_err();
        assert!(matches!(err, VerifierError::ChainBreak(_)));
    }

    #[test]
    fn chain_rejects_discontinuity() {
        let (did_a, _, sec_a, keys_a) = site(0xA0);
        let (did_b, _, _sec_b, keys_b) = site(0xB0);
        let (did_c, _, sec_c, _keys_c) = site(0xC0);
        let (did_d, _, _, keys_d) = site(0xD0);
        let caps = ScopeSet::from_strings(["mesh.peer"]).unwrap();
        let l_ab = build_tc(
            did_a.as_str(),
            did_b.as_str(),
            &keys_b,
            caps.clone(),
            1_800_000_000_000,
            &sec_a,
        );
        // Discontinuity: hop 2 says issuer = C (not B). We need C to
        // actually sign so the signature step is the discontinuity
        // failure path, not the signature path.
        let l_cd = build_tc(
            did_c.as_str(),
            did_d.as_str(),
            &keys_d,
            caps,
            1_800_000_000_000,
            &sec_c,
        );
        let err = walk_chain(
            &[l_ab, l_cd],
            &[trusted_root(&did_a, &keys_a)],
            1_700_500_000_000,
        )
        .unwrap_err();
        assert!(matches!(err, VerifierError::ChainDiscontinuity { hop: 1 }));
    }

    #[test]
    fn chain_rejects_expired_hop() {
        let (did_a, _, sec_a, keys_a) = site(0x11);
        let (did_b, _, _, keys_b) = site(0x22);
        let caps = ScopeSet::from_strings(["mesh.peer"]).unwrap();
        let link = build_tc(
            did_a.as_str(),
            did_b.as_str(),
            &keys_b,
            caps,
            1_700_000_500_000, // expires before now
            &sec_a,
        );
        let err = walk_chain(
            &[link],
            &[trusted_root(&did_a, &keys_a)],
            1_800_000_000_000, // now > valid_until
        )
        .unwrap_err();
        assert!(matches!(err, VerifierError::ChainTemporal { hop: 0 }));
    }

    #[test]
    fn chain_rejects_bad_signature() {
        let (did_a, _, _sec_a, keys_a) = site(0x33);
        let (_did_b, _, _, keys_b) = site(0x44);
        let (_did_x, _, sec_x, _keys_x) = site(0x55); // forger
        let caps = ScopeSet::from_strings(["mesh.peer"]).unwrap();
        // Build a TC that *claims* issuer = A, but is signed by X's
        // keys instead of A's. Chain walker should reject with
        // ChainSignature at hop 0 (the trusted-root pubkeys are A's,
        // the envelope's hybrid sig is X's — verify fails).
        let link = build_tc(
            did_a.as_str(),
            "did:web:b.example",
            &keys_b,
            caps,
            1_800_000_000_000,
            &sec_x,
        );
        let err =
            walk_chain(&[link], &[trusted_root(&did_a, &keys_a)], 1_700_500_000_000).unwrap_err();
        assert!(matches!(err, VerifierError::ChainSignature { hop: 0 }));
    }
}

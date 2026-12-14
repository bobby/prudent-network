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
//! # Binding discipline
//!
//! Every authorisation-relevant field (`issuer`, `subject`,
//! `recognised_capabilities`, `subject_root_pubkeys`, `valid_from`,
//! `valid_until`) is decoded from the hop's *signed envelope
//! payload*, NOT taken from a caller-supplied typed value. A
//! presenter cannot pair a real `(envelope, sig)` from one X-Site
//! TC with a fabricated typed TC and have the walker authorise
//! against the fabricated values — the walker re-decodes the TC
//! from the bytes the signature actually covers.
//!
//! # What this walker does NOT do
//!
//! - **No admission decision.** Use [`super::Verifier::verify`] for
//!   authorization. Its deterministic engine MUST check every TC's own
//!   revocation status and issuer binding (ADR-0095), plus its detached
//!   content-bound receipt against a fresh checkpoint (ADR-0091).
//!   A successful signature-only walk cannot replace those checks.
//! - **No chain discovery.** The caller presents the chain;
//!   discovery (walking did:web service entries) is Phase 1B.

use prudent_core::capability::ScopeSet;
use prudent_core::clock::TimeInterval;
use prudent_core::credentials::{DidUri, XSiteTC};
use prudent_core::identity::KeySetBytes;
use prudent_core::transparency::LoggedEnvelope44;

use super::error::VerifierError;

/// Maximum number of hops the chain walker will iterate. L7 cap on
/// caller-controlled iteration cost. Mirrors
/// `prudent_core::credentials::MAX_MERKLE_PATH_LEN` for the same
/// rationale (a single Site's federation depth in any realistic
/// deployment is < 8; 32 leaves room for unusual topologies while
/// bounding adversarial cost).
pub const MAX_CHAIN_HOPS: usize = 32;

/// A trusted-root entry: a Site DID + that Site's hybrid root keys.
/// The verifier is constructed with a `Vec<TrustedRoot>` — the set
/// of Sites whose root keys it accepts as chain anchors.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrustedRoot {
    pub site: DidUri,
    pub root_pubkeys: KeySetBytes,
}

/// One link of an X-Site TC chain: the signed envelope.
///
/// The walker re-decodes the typed `XSiteTC` from the envelope's
/// payload on every walk. Earlier revisions of this type also
/// carried a `tc: XSiteTC` field; that was dropped because a caller
/// could pair a real `(envelope, sig)` with a fabricated typed TC,
/// and the walker would use the fabricated values for composition /
/// L8 / pubkey-carry-forward decisions while the signature check
/// passed against the unrelated envelope. Decoding the TC from the
/// signed bytes is the only correct discipline.
#[derive(Clone, Debug)]
pub struct ChainLink {
    pub envelope: LoggedEnvelope44,
}

impl ChainLink {
    /// Convenience: construct a link from an envelope.
    pub fn new(envelope: LoggedEnvelope44) -> Self {
        Self { envelope }
    }
}

/// Result of a successful chain walk: the cumulative recognised
/// capabilities and the final hop's `subject_root_pubkeys` (which
/// the engine then authenticates the credential's issuer against).
#[derive(Clone, Debug)]
pub struct ChainOutcome {
    /// Configured trusted root anchoring this particular path.
    pub anchor: DidUri,
    /// Authenticated Site path, including anchor and final subject. At most
    /// MAX_CHAIN_HOPS + 1 entries; used for explicit group authorization.
    pub path_sites: Vec<DidUri>,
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

/// Walk the chain. `now_ms` is epoch milliseconds (credential
/// validity is in ms per `ADMISSION.md §3.2`).
///
/// All authorisation-relevant fields are decoded from each hop's
/// signed envelope payload — the walker does not trust any
/// caller-supplied typed representation of a TC. See the binding-
/// discipline note in the module docstring.
///
/// This result is not an admission authorization: use [`super::Verifier::verify`]
/// to enforce per-link status and transparency as well.
pub fn walk_chain(
    chain: &[ChainLink],
    trusted_roots: &[TrustedRoot],
    now_ms: u64,
) -> Result<ChainOutcome, VerifierError> {
    walk_chain_interval(
        chain,
        trusted_roots,
        TimeInterval::at(now_ms),
        prudent_core::codec::CosePurpose::XSiteTrust.into(),
    )
}

pub(crate) fn walk_chain_interval(
    chain: &[ChainLink],
    trusted_roots: &[TrustedRoot],
    now: TimeInterval,
    context: prudent_core::codec::CoseContext<'_>,
) -> Result<ChainOutcome, VerifierError> {
    if chain.is_empty() {
        return Err(VerifierError::ChainBreak(
            "empty chain presented".to_string(),
        ));
    }
    if chain.len() > MAX_CHAIN_HOPS {
        return Err(VerifierError::ChainTooLong(chain.len()));
    }

    // Decode the first hop FROM ITS SIGNED ENVELOPE so we can name
    // its issuer to look up the trusted-root entry. (The decode
    // also re-runs L4 / L7 envelope discipline on the bytes.)
    let first_tc = decode_link(&chain[0], 0)?;
    let root = trusted_roots
        .iter()
        .find(|r| r.site == first_tc.issuer)
        .ok_or_else(|| {
            VerifierError::ChainBreak(format!(
                "first hop issuer {} not in trusted-root set",
                first_tc.issuer.as_str()
            ))
        })?;

    let mut prior_subject_pubkeys: KeySetBytes = root.root_pubkeys.clone();
    let mut prior_tc: Option<XSiteTC> = None;
    let mut tail_tc: Option<XSiteTC> = None;
    let mut path_sites = Vec::with_capacity(chain.len() + 1);
    path_sites.push(root.site.clone());

    for (idx, link) in chain.iter().enumerate() {
        // Re-decode each hop from the signed envelope. (At idx==0
        // we've decoded once above to find the issuer; re-decoding
        // is cheap and keeps the loop body uniform.)
        let tc = decode_link(link, idx)?;

        // Temporal.
        if now.earliest_ms() < tc.valid_from || now.latest_ms() > tc.valid_until {
            return Err(VerifierError::ChainTemporal { hop: idx });
        }

        // Composition: issuer of this hop must equal the prior hop's
        // subject. (Skip the very first hop; we handled it via the
        // trusted-root lookup.)
        if let Some(prior) = &prior_tc {
            if tc.issuer != prior.subject {
                return Err(VerifierError::ChainDiscontinuity { hop: idx });
            }
        }

        // Use the strict RFC COSE signing/verification API with the operation-selected
        // expected purpose/context (PROTOCOLS §3.1 / ADR-0090).

        (link.envelope.envelope)
            .verify_bytes(
                context,
                &prior_subject_pubkeys.ed25519,
                &prior_subject_pubkeys.mldsa,
            )
            .map_err(|_| VerifierError::ChainSignature { hop: idx })?;

        // L8 capability subset: for hop ≥ 1, recognised_capabilities
        // must be a subset of the prior hop's recognised_capabilities.
        if let Some(prior) = &prior_tc {
            if !tc
                .recognised_capabilities
                .is_subset_of(&prior.recognised_capabilities)
            {
                return Err(VerifierError::L8SubsetViolation { hop: idx });
            }
        }

        // Carry forward this hop's subject_root_pubkeys as the
        // signing authority for the next hop.
        prior_subject_pubkeys = tc.subject_root_pubkeys.clone();
        path_sites.push(tc.subject.clone());
        prior_tc = Some(tc.clone());
        tail_tc = Some(tc);
    }

    let tail = tail_tc.expect("chain non-empty guard above");
    Ok(ChainOutcome {
        anchor: root.site.clone(),
        path_sites,
        effective_capabilities: tail.recognised_capabilities,
        issuer_root_pubkeys: tail.subject_root_pubkeys,
        issuer: tail.subject,
    })
}

/// Decode a single hop's typed TC from its signed envelope. Wraps
/// the underlying credential decode error in a hop-tagged
/// [`VerifierError::ChainDecode`] for L11 visibility.
fn decode_link(link: &ChainLink, hop: usize) -> Result<XSiteTC, VerifierError> {
    XSiteTC::decode_from_envelope(&link.envelope.envelope)
        .map_err(|source| VerifierError::ChainDecode { hop, source })
}

#[cfg(test)]
use crate::content_test;
#[cfg(test)]
mod tests {
    use super::*;
    use prudent_core::capability::ScopeSet;
    use prudent_core::codec::cose::HybridEnvelope44;
    use prudent_core::credentials::StatusListRef;
    use prudent_core::crypto::hybrid::sign_hybrid_44;
    use prudent_core::identity::{derive_keyset_from_seed, KeySetTyped, SecretKeyBundle};

    fn build_link(
        issuer: &str,
        subject: &str,
        subject_keys: &KeySetBytes,
        caps: ScopeSet,
        valid_until: u64,
        signer: &SecretKeyBundle,
    ) -> (ChainLink, XSiteTC) {
        let tc = XSiteTC {
            tc_id: [0u8; 16],
            issuer: DidUri::new(issuer).unwrap(),
            subject: DidUri::new(subject).unwrap(),
            subject_root_pubkeys: subject_keys.clone(),
            recognised_capabilities: caps,
            valid_from: 1_700_000_000_000,
            valid_until,
            status_list_ref: StatusListRef::new("https://x.example/0.cbor", 0, 0).unwrap(),
        };
        let payload = tc.encode_payload();

        let sig = prudent_core::codec::cose::HybridEnvelope44::sign(
            payload.to_vec(),
            prudent_core::codec::CosePurpose::XSiteTrust,
            &signer.ed25519,
            &signer.mldsa,
        )
        .expect("COSE payload must fit the profile")
        .signature;
        let envelope = HybridEnvelope44 {
            payload,
            signature: sig,
        };
        (
            ChainLink {
                envelope: content_test::logged(
                    envelope,
                    prudent_core::codec::CosePurpose::XSiteTrust,
                    &KeySetBytes::from(&signer.public_keys()),
                    crate::transparency::LogId([0; 32]),
                ),
            },
            tc,
        )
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
    fn oversize_chain_rejected_with_cap_discriminator() {
        // Build a fake chain of MAX_CHAIN_HOPS + 1 links. The link
        // contents don't matter — the cap check fires before decode.
        let (did_a, _t_a, sec_a, keys_a) = site(0xAA);
        let (did_b, _t_b, _sec_b, keys_b) = site(0xBB);
        let caps = ScopeSet::from_strings(["mesh.peer"]).unwrap();
        let (link, _) = build_link(
            did_a.as_str(),
            did_b.as_str(),
            &keys_b,
            caps,
            1_800_000_000_000,
            &sec_a,
        );
        let chain: Vec<ChainLink> = std::iter::repeat_n(link, MAX_CHAIN_HOPS + 1).collect();
        let err =
            walk_chain(&chain, &[trusted_root(&did_a, &keys_a)], 1_700_500_000_000).unwrap_err();
        assert!(matches!(err, VerifierError::ChainTooLong(n) if n == MAX_CHAIN_HOPS + 1));
    }

    #[test]
    fn single_hop_chain_terminates_at_trusted_root() {
        let (did_a, _t_a, sec_a, keys_a) = site(0xA1);
        let (did_b, _t_b, _sec_b, keys_b) = site(0xB2);
        let caps = ScopeSet::from_strings(["mesh.peer"]).unwrap();
        let (link, _) = build_link(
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
        let (l_ab, _) = build_link(
            did_a.as_str(),
            did_b.as_str(),
            &keys_b,
            caps_ab,
            1_800_000_000_000,
            &sec_a,
        );
        let (l_bc, _) = build_link(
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
        let (l_ab, _) = build_link(
            did_a.as_str(),
            did_b.as_str(),
            &keys_b,
            caps_ab,
            1_800_000_000_000,
            &sec_a,
        );
        let (l_bc, _) = build_link(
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
        let (link, _) = build_link(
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
        let (l_ab, _) = build_link(
            did_a.as_str(),
            did_b.as_str(),
            &keys_b,
            caps.clone(),
            1_800_000_000_000,
            &sec_a,
        );
        // Discontinuity: hop 2 says issuer = C (not B). C signs its
        // own envelope so the signature check passes; the failure is
        // strictly the composition step.
        let (l_cd, _) = build_link(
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
        let (link, _) = build_link(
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

    /// Adversarial test: a presenter substitutes the envelope from a
    /// legitimate hop with envelope bytes signed under
    /// **different** keys. The composition / L8 / pubkey-carry-
    /// forward decisions are made against the decoded TC inside
    /// those substituted bytes, but the signature must verify
    /// against the *prior hop's* `subject_root_pubkeys`. Without
    /// the binding discipline (typed `tc` separate from envelope)
    /// a presenter could fake authorisation; with the discipline,
    /// the substitution must be detected by signature failure.
    #[test]
    fn chain_rejects_substituted_envelope_signed_under_unrelated_keys() {
        let (did_a, _, sec_a, keys_a) = site(0x33);
        let (did_b, _, _sec_b, keys_b) = site(0x44);
        let (did_attacker, _, sec_attacker, _keys_attacker) = site(0xEE);
        let caps = ScopeSet::from_strings(["mesh.peer"]).unwrap();
        // Build a legit hop A→B signed by A.
        let (legit_link, _) = build_link(
            did_a.as_str(),
            did_b.as_str(),
            &keys_b,
            caps.clone(),
            1_800_000_000_000,
            &sec_a,
        );
        // Build a "spoof" hop with the SAME issuer/subject/caps but
        // signed by an attacker. With the typed-tc-from-envelope
        // discipline, the walker decodes the spoof TC from the
        // signed bytes (good — issuer matches the trusted root)
        // and then tries to verify the attacker's signature against
        // the trusted root's pubkeys → ChainSignature failure.
        let (spoof_link, _) = build_link(
            did_a.as_str(), // claims same issuer
            did_attacker.as_str(),
            &keys_b,
            caps,
            1_800_000_000_000,
            &sec_attacker, // but signed by attacker's secret
        );
        let err = walk_chain(
            &[spoof_link],
            &[trusted_root(&did_a, &keys_a)],
            1_700_500_000_000,
        )
        .unwrap_err();
        assert!(matches!(err, VerifierError::ChainSignature { hop: 0 }));
        let _ = legit_link;
    }

    /// Adversarial test: present an envelope whose payload is NOT a
    /// well-formed XSiteTC. Decode fails with `ChainDecode`.
    #[test]
    fn chain_rejects_garbage_envelope_payload() {
        let (did_a, _, sec_a, keys_a) = site(0x55);
        let sig = sign_hybrid_44(&sec_a.ed25519, &sec_a.mldsa, b"not a TC");
        let envelope = HybridEnvelope44 {
            payload: b"not a TC".to_vec(),
            signature: sig,
        };
        let err = walk_chain(
            &[ChainLink {
                envelope: content_test::logged(
                    envelope,
                    prudent_core::codec::CosePurpose::XSiteTrust,
                    &keys_a,
                    crate::transparency::LogId([0; 32]),
                ),
            }],
            &[trusted_root(&did_a, &keys_a)],
            1_700_500_000_000,
        )
        .unwrap_err();
        assert!(matches!(err, VerifierError::ChainDecode { hop: 0, .. }));
    }
}

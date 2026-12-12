//! `verify_officer_quorum` — validates a [`DisasterAuthorization`]'s
//! officer signatures meet the N-of-M threshold per `ADMISSION.md §8.4`.

use alloc::collections::BTreeSet;

use ed25519_dalek::VerifyingKey;

use super::authorization::{officer_signing_input, DisasterAuthorization};
use super::officer_set::DisasterOfficerSet;
use super::{DisasterError, MAX_DISASTER_AUTH_VALIDITY_MS};
use crate::crypto::primitives::verify_ed25519;

/// Verify the officer-signature quorum on a [`DisasterAuthorization`].
///
/// Walks the auth's `officer_signatures` list in order, looking up
/// each by `officer_id` in the supplied `officer_set`. Each signature
/// is verified against the officer's pinned `ed25519_pub` using the
/// canonical signing input computed by [`officer_signing_input`].
///
/// Validation rules (each surfaces a discriminated error variant per
/// L11):
///
/// 1. The `auth.target.valid_until - valid_from` window must be ≤
///    [`MAX_DISASTER_AUTH_VALIDITY_MS`] (30 days). Empty/inverted
///    windows are rejected.
/// 2. Each `officer_id` in `officer_signatures` MUST be unique. A
///    duplicate is malformed (caller is trying to double-count the
///    same officer toward the threshold).
/// 3. Each `officer_id` MUST resolve to an officer in the set.
/// 4. The signing officer's validity window MUST include `now_ms`.
/// 5. The Ed25519 signature MUST verify against the officer's
///    pinned key.
/// 6. The count of valid signatures MUST be ≥ `officer_set.quorum_n`.
///
/// Note that rule (2) covers the "an attacker re-presents the same
/// officer's signature N times to fake N-of-M" attack class. Rule (4)
/// covers replay of a signature from an officer who has since rotated
/// out of the set.
pub fn verify_officer_quorum(
    auth: &DisasterAuthorization,
    officer_set: &DisasterOfficerSet,
    now_ms: u64,
) -> Result<(), DisasterError> {
    // Rule 1: 30-day validity ceiling.
    if auth.target.valid_until <= auth.target.valid_from {
        return Err(DisasterError::AuthValidityInverted);
    }
    let duration = auth.target.valid_until - auth.target.valid_from;
    if duration > MAX_DISASTER_AUTH_VALIDITY_MS {
        return Err(DisasterError::AuthValidityTooLong {
            duration_ms: duration,
            limit_ms: MAX_DISASTER_AUTH_VALIDITY_MS,
        });
    }

    let signing_input = officer_signing_input(auth);
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut valid_count: usize = 0;

    for sig in &auth.officer_signatures {
        // Rule 2: per-call dedup.
        if !seen.insert(sig.officer_id.as_str()) {
            return Err(DisasterError::DuplicateOfficerSignature(
                sig.officer_id.clone(),
            ));
        }

        // Rule 3: officer must be in the set.
        let officer = officer_set
            .find_officer(&sig.officer_id)
            .ok_or_else(|| DisasterError::UnknownOfficer(sig.officer_id.clone()))?;

        // Rule 4: officer activity window covers now.
        if now_ms < officer.valid_from || now_ms > officer.valid_until {
            return Err(DisasterError::OfficerNotActive {
                officer_id: officer.officer_id.clone(),
                now: now_ms,
                valid_from: officer.valid_from,
                valid_until: officer.valid_until,
            });
        }

        // Rule 5: Ed25519 signature verifies.
        let pk = VerifyingKey::from_bytes(&officer.ed25519_pub).map_err(|_| {
            DisasterError::OfficerSignatureFailed {
                officer_id: officer.officer_id.clone(),
            }
        })?;
        verify_ed25519(&pk, &signing_input, &sig.ed25519_sig).map_err(|_| {
            DisasterError::OfficerSignatureFailed {
                officer_id: officer.officer_id.clone(),
            }
        })?;
        valid_count += 1;
    }

    // Rule 6: threshold met.
    if valid_count < officer_set.quorum_n as usize {
        return Err(DisasterError::QuorumNotMet {
            valid: valid_count,
            threshold: officer_set.quorum_n as usize,
            set_size: officer_set.officers.len(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::ScopeSet;
    use crate::credentials::DidUri;
    use crate::crypto::primitives::sign_ed25519;
    use crate::disaster::authorization::{IssuanceTarget, OfficerSig};
    use crate::disaster::officer_set::Officer;
    use crate::identity::{derive_keyset_from_seed, KeySetBytes};

    const NOW_MS: u64 = 1_700_500_000_000;

    fn build(
        valid_from: u64,
        valid_until: u64,
    ) -> (DisasterOfficerSet, DisasterAuthorization, [SigningCtx; 3]) {
        // Three officers with deterministic Ed25519 keys.
        let (a_ks, a_sks) = derive_keyset_from_seed([0x01; 32]);
        let (b_ks, b_sks) = derive_keyset_from_seed([0x02; 32]);
        let (c_ks, c_sks) = derive_keyset_from_seed([0x03; 32]);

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

        let (subj_ks, _) = derive_keyset_from_seed([0xFF; 32]);
        let subj_bytes: KeySetBytes = (&subj_ks).into();
        let mut auth = DisasterAuthorization {
            issuance_id: [0x33; 16],
            target: IssuanceTarget {
                subject_pubkey_thumbprint: *subj_ks.thumbprint().as_bytes(),
                subject_keys: subj_bytes,
                capabilities: ScopeSet::from_strings(vec!["mesh.peer".to_string()]).unwrap(),
                valid_from,
                valid_until,
            },
            site_did: DidUri::new("did:web:site.example").unwrap(),
            round_id: [0xAA; 8],
            officer_signatures: vec![],
            site_root_sig: None,
        };

        let signing_input = officer_signing_input(&auth);
        let sig_alice = sign_ed25519(&a_sks.ed25519, &signing_input);
        let sig_bob = sign_ed25519(&b_sks.ed25519, &signing_input);
        let sig_carol = sign_ed25519(&c_sks.ed25519, &signing_input);

        auth.officer_signatures = vec![
            OfficerSig {
                officer_id: "alice".to_string(),
                ed25519_sig: sig_alice,
            },
            OfficerSig {
                officer_id: "bob".to_string(),
                ed25519_sig: sig_bob,
            },
        ];

        let ctx = [
            SigningCtx { sig: sig_alice },
            SigningCtx { sig: sig_bob },
            SigningCtx { sig: sig_carol },
        ];
        (officer_set, auth, ctx)
    }

    #[allow(dead_code)]
    struct SigningCtx {
        sig: [u8; 64],
    }

    #[test]
    fn happy_path_two_of_three() {
        let (set, auth, _) = build(NOW_MS - 1000, NOW_MS + 1_000_000);
        verify_officer_quorum(&auth, &set, NOW_MS).expect("quorum must pass");
    }

    #[test]
    fn rejects_retired_officer_signature_input() {
        let (set, mut auth, _) = build(NOW_MS - 1000, NOW_MS + 1_000_000);
        let (_, alice) = derive_keyset_from_seed([0x01; 32]);
        let old_digest = crate::codec::domain_separated_digest(
            b"prudent-disaster-auth-v1\0",
            &auth.officer_signing_payload(),
        );
        auth.officer_signatures[0].ed25519_sig = sign_ed25519(&alice.ed25519, &old_digest);

        assert!(matches!(
            verify_officer_quorum(&auth, &set, NOW_MS),
            Err(DisasterError::OfficerSignatureFailed { officer_id }) if officer_id == "alice"
        ));
    }

    #[test]
    fn rejects_below_threshold() {
        let (set, mut auth, _) = build(NOW_MS - 1000, NOW_MS + 1_000_000);
        // Drop bob → only alice signs (1 < 2).
        auth.officer_signatures.pop();
        let err = verify_officer_quorum(&auth, &set, NOW_MS).unwrap_err();
        assert!(matches!(
            err,
            DisasterError::QuorumNotMet {
                valid: 1,
                threshold: 2,
                ..
            }
        ));
    }

    #[test]
    fn rejects_duplicate_officer_signature() {
        let (set, mut auth, _) = build(NOW_MS - 1000, NOW_MS + 1_000_000);
        // Push the alice sig twice — duplicate.
        let alice_sig = auth.officer_signatures[0].clone();
        auth.officer_signatures = vec![alice_sig.clone(), alice_sig];
        let err = verify_officer_quorum(&auth, &set, NOW_MS).unwrap_err();
        assert!(matches!(err, DisasterError::DuplicateOfficerSignature(_)));
    }

    #[test]
    fn rejects_unknown_officer() {
        let (set, mut auth, _) = build(NOW_MS - 1000, NOW_MS + 1_000_000);
        auth.officer_signatures[0].officer_id = "eve".to_string();
        let err = verify_officer_quorum(&auth, &set, NOW_MS).unwrap_err();
        assert!(matches!(err, DisasterError::UnknownOfficer(_)));
    }

    #[test]
    fn rejects_officer_not_active() {
        let (mut set, auth, _) = build(NOW_MS - 1000, NOW_MS + 1_000_000);
        // Expire alice in the set.
        set.officers[0].valid_until = NOW_MS - 1;
        let err = verify_officer_quorum(&auth, &set, NOW_MS).unwrap_err();
        assert!(matches!(err, DisasterError::OfficerNotActive { .. }));
    }

    #[test]
    fn rejects_bad_signature() {
        let (set, mut auth, _) = build(NOW_MS - 1000, NOW_MS + 1_000_000);
        // Corrupt alice's signature.
        auth.officer_signatures[0].ed25519_sig[0] ^= 0x01;
        let err = verify_officer_quorum(&auth, &set, NOW_MS).unwrap_err();
        assert!(matches!(err, DisasterError::OfficerSignatureFailed { .. }));
    }

    #[test]
    fn rejects_validity_too_long() {
        let (set, auth, _) = build(NOW_MS, NOW_MS + MAX_DISASTER_AUTH_VALIDITY_MS + 1);
        let err = verify_officer_quorum(&auth, &set, NOW_MS).unwrap_err();
        assert!(matches!(err, DisasterError::AuthValidityTooLong { .. }));
    }

    #[test]
    fn rejects_inverted_validity() {
        let (set, auth, _) = build(NOW_MS + 1000, NOW_MS); // inverted
        let err = verify_officer_quorum(&auth, &set, NOW_MS).unwrap_err();
        assert!(matches!(err, DisasterError::AuthValidityInverted));
    }
}

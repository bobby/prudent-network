//! RAC issuance from full authenticated membership evidence (ADR-0100).
//! Time and entropy are supplied by the caller. No key-only registry exists.
use super::{
    error::RacError,
    store::{CachedChallenge, ChallengeStore},
};
use crate::verifier::{MembershipEvidence, Verifier};
use ed25519_dalek::{SigningKey, VerifyingKey};
use prudent_core::{
    clock::DecisionTime,
    codec::{cose_sign1::Ed25519Envelope, CosePurpose},
    credentials::{AdmissionAudience, DidUri, Rac},
    crypto::primitives::verify_ed25519,
    reaffirmation::{
        proof_signing_input_with_audience, ReAffirmProof, ReAffirmRequest,
        DEFAULT_CHALLENGE_VALIDITY_MS, DEFAULT_RAC_VALIDITY_MS, DEFAULT_TIMESTAMP_TOLERANCE_MS,
    },
};
use std::sync::Arc;
use subtle::ConstantTimeEq;

#[derive(zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct NonceMaterial {
    pub nonce: [u8; 16],
    pub challenge_id: [u8; 16],
}
#[derive(Debug)]
pub struct IssuedRac {
    pub rac: Rac,
    pub envelope: Ed25519Envelope,
}

#[derive(Clone)]
pub struct RacServer {
    site_did: DidUri,
    audience: AdmissionAudience,
    site_signing_key: Arc<SigningKey>,
    challenge_store: Arc<dyn ChallengeStore>,
    verifier: Verifier,
}
impl RacServer {
    /// The only trust root must be this issuing Site. Foreign home Sites
    /// consequently require a complete path from this Site; pinning a foreign
    /// key directly cannot silently bypass its TC status/transitivity checks.
    pub fn new(
        verifier: Verifier,
        site_signing_key: SigningKey,
        challenge_store: Arc<dyn ChallengeStore>,
    ) -> Result<Self, RacError> {
        let audience = *verifier
            .admission_audience()
            .ok_or(RacError::DeploymentPolicy)?;
        let [root] = verifier.trusted_roots() else {
            return Err(RacError::IssuerPolicy);
        };
        if root.root_pubkeys.ed25519.as_slice() != site_signing_key.verifying_key().as_bytes() {
            return Err(RacError::IssuerPolicy);
        }
        Ok(Self {
            site_did: root.site.clone(),
            audience,
            site_signing_key: Arc::new(site_signing_key),
            challenge_store,
            verifier,
        })
    }
    pub fn site_did(&self) -> &DidUri {
        &self.site_did
    }
    pub fn site_verifying_key(&self) -> VerifyingKey {
        self.site_signing_key.verifying_key()
    }

    /// Evidence may come from the bounded admission carrier or a local cache;
    /// it is re-authenticated on every call, never trusted as a key registration.
    pub fn handle_request(
        &self,
        request_bytes: &[u8],
        evidence: &MembershipEvidence,
        nonce: NonceMaterial,
        time: DecisionTime,
    ) -> Result<Ed25519Envelope, RacError> {
        let now_ms = time.now_ms()?;
        let request = ReAffirmRequest::decode(request_bytes).map_err(RacError::RequestDecode)?;
        if now_ms.abs_diff(request.member_timestamp) > DEFAULT_TIMESTAMP_TOLERANCE_MS {
            return Err(RacError::TimestampOutOfTolerance {
                now: now_ms,
                member_timestamp: request.member_timestamp,
            });
        }
        if request.target_site_did != self.site_did {
            return Err(RacError::TargetSiteMismatch);
        }
        let member = self.verifier.authenticate_member(evidence, time.clone())?;
        if request.vc_id != member.claim().vc_id
            || !bool::from(
                request
                    .credential_digest
                    .0
                    .ct_eq(&member.credential_digest().0),
            )
        {
            return Err(RacError::CredentialMismatch);
        }
        if request.subject_pubkey_thumbprint != member.claim().subject_pubkey_thumbprint {
            return Err(RacError::SubjectThumbprintMismatch);
        }
        let authority_valid_until = member.authority_valid_until();
        let now_ms = time.check_until(authority_valid_until)?;
        if now_ms.abs_diff(request.member_timestamp) > DEFAULT_TIMESTAMP_TOLERANCE_MS {
            return Err(RacError::TimestampOutOfTolerance {
                now: now_ms,
                member_timestamp: request.member_timestamp,
            });
        }
        let valid_until_ms = now_ms
            .checked_add(DEFAULT_CHALLENGE_VALIDITY_MS)
            .ok_or(RacError::DeadlineOverflow)?
            .min(authority_valid_until);
        if valid_until_ms <= now_ms {
            return Err(RacError::AuthorityExpired);
        }
        let cached = CachedChallenge {
            challenge_id: nonce.challenge_id,
            nonce: nonce.nonce,
            site_did: self.site_did.clone(),
            site_key: self.site_verifying_key().to_bytes(),
            audience: self.audience,
            site_timestamp_ms: now_ms,
            valid_until_ms,
            vc_id: request.vc_id,
            credential_digest: member.credential_digest(),
            authority_valid_until,
        };
        let envelope = Ed25519Envelope::sign(
            cached.challenge().encode_payload(),
            self.audience.context(CosePurpose::ReaffirmationChallenge),
            &self.site_signing_key,
        )?;
        self.challenge_store.insert(cached)?;
        let end = time.check_until(valid_until_ms)?;
        if end.abs_diff(request.member_timestamp) > DEFAULT_TIMESTAMP_TOLERANCE_MS {
            return Err(RacError::TimestampOutOfTolerance {
                now: end,
                member_timestamp: request.member_timestamp,
            });
        }
        Ok(envelope)
    }

    /// Validate current full membership and exact credential binding before
    /// signature verification, response preparation and conditional redemption.
    /// Failed authorization preserves the legitimate challenge.
    pub fn handle_proof(
        &self,
        proof_bytes: &[u8],
        evidence: &MembershipEvidence,
        time: DecisionTime,
        rac_id: [u8; 16],
    ) -> Result<IssuedRac, RacError> {
        time.now_ms()?;
        let proof = ReAffirmProof::decode(proof_bytes).map_err(RacError::ProofDecode)?;
        let snapshot = self
            .challenge_store
            .get(&proof.challenge_id)?
            .ok_or(RacError::ChallengeNotFound)?;
        let cached = &snapshot.cached;
        if cached.site_did != self.site_did
            || cached.site_key != self.site_verifying_key().to_bytes()
            || cached.audience != self.audience
        {
            return Err(RacError::ChallengeScopeMismatch);
        }
        let now_ms = time.now_ms()?;
        if now_ms < cached.site_timestamp_ms {
            return Err(RacError::ClockBeforeChallenge {
                now: now_ms,
                issued_at: cached.site_timestamp_ms,
            });
        }
        if now_ms >= cached.valid_until_ms {
            return Err(RacError::ChallengeExpired {
                now: now_ms,
                valid_until: cached.valid_until_ms,
            });
        }
        let member = self.verifier.authenticate_member(evidence, time.clone())?;
        if cached.vc_id != member.claim().vc_id
            || !bool::from(
                cached
                    .credential_digest
                    .0
                    .ct_eq(&member.credential_digest().0),
            )
        {
            return Err(RacError::CredentialMismatch);
        }
        let key = VerifyingKey::from_bytes(&member.claim().subject_keys.ed25519)
            .map_err(|_| RacError::MemberKeyInvalid)?;
        let input = zeroize::Zeroizing::new(proof_signing_input_with_audience(
            &cached.challenge(),
            &cached.site_key,
            &self.audience,
        ));
        verify_ed25519(&key, input.as_ref(), &proof.member_sig)
            .map_err(|_| RacError::MemberSignatureFailed)?;
        let now_ms = time.check_until(cached.valid_until_ms)?;
        member.check_time()?;
        let valid_until = now_ms
            .checked_add(DEFAULT_RAC_VALIDITY_MS)
            .ok_or(RacError::DeadlineOverflow)?
            .min(cached.authority_valid_until)
            .min(member.authority_valid_until());
        if valid_until <= now_ms {
            return Err(RacError::AuthorityExpired);
        }
        let rac = Rac {
            rac_id,
            vc_id_ref: cached.vc_id,
            credential_digest: cached.credential_digest,
            issued_at: now_ms,
            valid_until,
            issuer_did: self.site_did.clone(),
        };
        let envelope = Ed25519Envelope::sign(
            rac.encode_payload(),
            self.audience.context(CosePurpose::Reaffirmation),
            &self.site_signing_key,
        )?;
        let publication_deadline = valid_until.min(cached.valid_until_ms);
        time.check_until(publication_deadline)?;
        if !self.challenge_store.redeem(&snapshot, &time, valid_until)? {
            return Err(RacError::ChallengeChanged);
        }
        time.check_until(publication_deadline)?;
        Ok(IssuedRac { rac, envelope })
    }
    pub fn tick_evict(&self, now_ms: u64) -> Result<usize, RacError> {
        Ok(self.challenge_store.evict_expired(now_ms)?)
    }
}

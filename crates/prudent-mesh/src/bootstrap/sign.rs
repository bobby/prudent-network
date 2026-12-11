//! Bootstrap-list signer helper per ADR-0064.
//!
//! Operator tooling calls [`sign_bootstrap_list`] to produce a
//! [`SignedBootstrapList`] that the admission-served path consumer
//! ([`super::admission::fetch_signed_bootstrap_list`]) accepts. Not
//! invoked by the routing data-plane.
//!
//! # Discipline
//!
//! Use the strict RFC COSE signing/verification API with the operation-selected
//! expected purpose/context (PROTOCOLS §3.1 / ADR-0090).

use prudent_core::codec::cose::HybridEnvelope44;
use prudent_core::identity::SecretKeyBundle;
use prudent_core::transparency::LoggedEnvelope44;

use super::types::{
    BootstrapError, BootstrapList, SignedBootstrapList, MAX_BOOTSTRAP_LIST_BYTES,
    MAX_SIGNED_BOOTSTRAP_CHAIN_LEN, MAX_SIGNED_BOOTSTRAP_GROUPS,
};

/// Build a [`SignedBootstrapList`] from a `BootstrapList` payload.
///
/// - `payload` — the inner list. Its `valid_from` / `valid_until`
///   window is what the consumer will check against `now_ms`.
/// - `signer_secrets` — the signer's hybrid keypair (Ed25519 +
///   ML-DSA-44). Must correspond to the subject keys in
///   `signer_credential`.
/// - `signer_credential` — the signer's own `MemberVC` envelope,
///   carrying the `mesh.bootstrap` admission scope. Verifier runs the
///   admission 8-step pipeline against this before checking the
///   bootstrap envelope's signature.
/// - `chain` — X-Site TC envelopes for cross-Site signing. Pass an
///   empty `Vec` for the typical within-Site case. Capped at
///   [`MAX_SIGNED_BOOTSTRAP_CHAIN_LEN`] (L7).
///
/// - `federation_groups` — applicable logged Group credentials, capped at
///   [`MAX_SIGNED_BOOTSTRAP_GROUPS`]. Empty for within-Site trust.
///
/// Returns [`BootstrapError::ChainTooLong`] if the chain exceeds the
/// L7 cap, [`BootstrapError::InvalidValidityWindow`] if `payload`'s
/// validity window is degenerate, or other variants from `payload.validate()`.
///
/// Operator tooling owns the lifecycle of `signer_secrets`; the helper
/// borrows it only for the signing call. Per L10 the secrets are
/// already `ZeroizeOnDrop`.
pub fn sign_bootstrap_list(
    payload: &BootstrapList,
    signer_secrets: &SecretKeyBundle,
    signer_credential: LoggedEnvelope44,
    chain: Vec<LoggedEnvelope44>,
    federation_groups: Vec<LoggedEnvelope44>,
) -> Result<SignedBootstrapList, BootstrapError> {
    // Validate the payload + chain at the public boundary so a signer
    // never produces a SignedBootstrapList the verifier would reject
    // for L7 or shape reasons.
    payload.validate()?;
    if chain.len() > MAX_SIGNED_BOOTSTRAP_CHAIN_LEN {
        return Err(BootstrapError::ChainTooLong(chain.len()));
    }
    if federation_groups.len() > MAX_SIGNED_BOOTSTRAP_GROUPS {
        return Err(BootstrapError::GroupsTooLong(federation_groups.len()));
    }

    let payload_bytes = payload.encode();
    if payload_bytes.len() > MAX_BOOTSTRAP_LIST_BYTES {
        return Err(BootstrapError::TooLarge(payload_bytes.len()));
    }

    let signature = prudent_core::codec::cose::HybridEnvelope44::sign(
        payload_bytes.to_vec(),
        prudent_core::codec::CosePurpose::BootstrapList,
        &signer_secrets.ed25519,
        &signer_secrets.mldsa,
    )?
    .signature;

    let envelope = HybridEnvelope44 {
        payload: payload_bytes,
        signature,
    };

    let signed = SignedBootstrapList {
        version: 1,
        envelope,
        signer_credential,
        chain,
        federation_groups,
    };
    signed.validate()?;
    Ok(signed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bootstrap::types::BootstrapPeer;
    use prudent_core::address::NetworkGid;
    use prudent_core::crypto::hybrid::verify_hybrid_44_bytes;
    use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes, PubkeyThumbprint};

    fn fixture_peer() -> BootstrapPeer {
        BootstrapPeer {
            thumbprint: PubkeyThumbprint([0xAB; 32]),
            addresses: vec!["192.0.2.1:4242".parse().unwrap()],
            comment: None,
        }
    }

    fn fixture_payload() -> BootstrapList {
        BootstrapList {
            version: 1,
            network_gid: NetworkGid::new([0x01, 0x02, 0x03, 0x04, 0x05]),
            valid_from: 1_700_000_000_000,
            valid_until: 1_900_000_000_000,
            peers: vec![fixture_peer()],
        }
    }

    fn fixture_envelope(payload_byte: u8) -> HybridEnvelope44 {
        use prudent_core::crypto::hybrid::HybridSignature44;
        HybridEnvelope44 {
            payload: vec![payload_byte; 16],
            signature: HybridSignature44 {
                ed25519: [0u8; 64],
                mldsa: vec![0u8; 2420],
            },
        }
    }

    #[test]
    fn signed_envelope_verifies_against_signer_pubkeys() {
        let (typed, secrets) = derive_keyset_from_seed([0x42; 32]);
        let signer_keys: KeySetBytes = (&typed).into();
        let signer_cred =
            super::super::test_fixtures::fixture_logged_envelope(fixture_envelope(0xC1));

        let payload = fixture_payload();
        let signed = sign_bootstrap_list(&payload, &secrets, signer_cred.clone(), vec![], vec![])
            .expect("sign ok");

        // Verify the signature against the signer's pubkeys + the L25
        // signing input.

        (signed.envelope)
            .verify_bytes(
                prudent_core::codec::CosePurpose::BootstrapList,
                &signer_keys.ed25519,
                &signer_keys.mldsa,
            )
            .expect("hybrid sig verifies against signer pubkeys");

        // Decoded payload matches the original.
        let decoded = BootstrapList::decode(&signed.envelope.payload).expect("decode");
        assert_eq!(decoded, payload);
        // signer_credential threaded through.
        assert_eq!(signed.signer_credential, signer_cred);
    }

    #[test]
    fn signed_payload_is_signed_over_l25_input_not_bare_bytes() {
        // L25 regression guard: the signature MUST be over the
        // RFC COSE Sig_structure with authenticated purpose, not bare payload bytes.
        // If a future change signs bare bytes, this test fails.
        let (_, secrets) = derive_keyset_from_seed([0x43; 32]);
        let (typed, _) = derive_keyset_from_seed([0x43; 32]);
        let signer_keys: KeySetBytes = (&typed).into();

        let payload = fixture_payload();
        let signed = sign_bootstrap_list(
            &payload,
            &secrets,
            super::super::test_fixtures::fixture_logged_envelope(fixture_envelope(0xC1)),
            vec![],
            vec![],
        )
        .expect("sign ok");

        // Verify with the bare payload (no L25 framing) must FAIL.
        let bare_err = verify_hybrid_44_bytes(
            &signer_keys.ed25519,
            &signer_keys.mldsa,
            &signed.envelope.payload,
            &signed.envelope.signature,
        );
        assert!(
            bare_err.is_err(),
            "L25 regression: signature verified against bare payload — RFC signing structure was dropped",
        );

        signed
            .envelope
            .verify_bytes(
                prudent_core::codec::CosePurpose::BootstrapList,
                &signer_keys.ed25519,
                &signer_keys.mldsa,
            )
            .expect("correct COSE purpose");
        assert!(signed
            .envelope
            .verify_bytes(
                prudent_core::codec::CosePurpose::PeerAdvertisement,
                &signer_keys.ed25519,
                &signer_keys.mldsa,
            )
            .is_err());
    }

    #[test]
    fn rejects_chain_too_long() {
        let (_, secrets) = derive_keyset_from_seed([0x44; 32]);
        let payload = fixture_payload();
        let chain: Vec<_> = (0..=MAX_SIGNED_BOOTSTRAP_CHAIN_LEN)
            .map(|i| {
                super::super::test_fixtures::fixture_logged_envelope(fixture_envelope(i as u8))
            })
            .collect();
        let err = sign_bootstrap_list(
            &payload,
            &secrets,
            super::super::test_fixtures::fixture_logged_envelope(fixture_envelope(0xC1)),
            chain,
            vec![],
        )
        .unwrap_err();
        assert!(
            matches!(err, BootstrapError::ChainTooLong(_)),
            "got {err:?}"
        );
    }

    #[test]
    fn rejects_degenerate_validity_window() {
        let (_, secrets) = derive_keyset_from_seed([0x45; 32]);
        let mut payload = fixture_payload();
        payload.valid_until = payload.valid_from; // degenerate
        let err = sign_bootstrap_list(
            &payload,
            &secrets,
            super::super::test_fixtures::fixture_logged_envelope(fixture_envelope(0xC1)),
            vec![],
            vec![],
        )
        .unwrap_err();
        assert!(
            matches!(err, BootstrapError::InvalidValidityWindow { .. }),
            "got {err:?}"
        );
    }
}

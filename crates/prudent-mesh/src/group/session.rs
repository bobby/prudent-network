//! Minimal MLS group session over the hybrid provider (ADR-0078, M3.3a).
//!
//! Proves the [`PrudentGroupCipherSuite`](super::provider::PrudentGroupCipherSuite)
//! actually drives an `mls-rs` group: build clients, create a group, Add a
//! member via Commit + Welcome, and exchange an application message — all on the
//! **explicit-time** entry points (`Some(MlsTime)` / `commit_time` /
//! `process_incoming_message_with_time`), never the bare `commit()` /
//! `process_incoming_message()` wrappers that fall back to `MlsTime::now()`
//! (ADR-0078; L18/L26). The application-message AAD is the seam where a
//! `GroupFrame`'s [`authenticated_data`](prudent_core::routing::group::GroupFrame::authenticated_data)
//! binds (M3.3 proper).
//!
//! `BasicCredential` carries the member's `pubkey_thumbprint` here so the MLS
//! leaf identity is the L15 identity. (Production will validate that binding via
//! a custom `IdentityProvider`; `BasicIdentityProvider` accepts any basic
//! credential, which is the TOFU posture — ADR-0078 §4.)

use mls_rs::client_builder::MlsConfig;
use mls_rs::error::MlsError;
use mls_rs::identity::basic::{BasicCredential, BasicIdentityProvider};
use mls_rs::identity::SigningIdentity;
use mls_rs::{CipherSuite, CipherSuiteProvider, Client, CryptoProvider};

use super::provider::PrudentGroupCryptoProvider;
use super::PRUDENT_HYBRID_MLS_CIPHERSUITE;

/// The hybrid suite codepoint as an `mls-rs` [`CipherSuite`].
pub fn hybrid_cipher_suite() -> CipherSuite {
    CipherSuite::from(PRUDENT_HYBRID_MLS_CIPHERSUITE)
}

/// Build an `mls-rs` [`Client`] whose MLS leaf identity is `member_identity`
/// (the member's `pubkey_thumbprint`, L15) over a hybrid provider seeded by
/// `rng_seed` (L18/L26 — deterministic under a fixed seed).
///
/// The signature keypair is generated from the seeded provider, so the same
/// `rng_seed` reproduces the same client byte-for-byte.
pub fn build_client(
    member_identity: &[u8],
    rng_seed: [u8; 32],
) -> Result<Client<impl MlsConfig>, MlsError> {
    let crypto = PrudentGroupCryptoProvider::new(rng_seed);
    let suite = crypto
        .cipher_suite_provider(hybrid_cipher_suite())
        .expect("hybrid cipher-suite provider is always available");

    // Infallible: the seed is drawn from the provider's own RNG at the fixed
    // GENERATE_SEED_LEN, so the hybrid signer cannot reject it.
    let (secret, public) = suite
        .signature_key_generate()
        .expect("hybrid signature keygen is infallible for a correct-length seed");

    let credential = BasicCredential::new(member_identity.to_vec());
    let signing_identity = SigningIdentity::new(credential.into_credential(), public);

    Ok(Client::builder()
        .identity_provider(BasicIdentityProvider)
        .crypto_provider(crypto)
        .signing_identity(signing_identity, secret, hybrid_cipher_suite())
        .build())
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::time::Duration;
    use mls_rs::group::ReceivedMessage;
    use mls_rs::ExtensionList;
    use mls_rs_core::time::MlsTime;

    fn at(ms: u64) -> MlsTime {
        MlsTime::from_duration_since_epoch(Duration::from_millis(ms))
    }

    /// Full two-party flow over the hybrid provider, explicit time throughout.
    #[test]
    fn two_party_group_round_trips_with_explicit_time() {
        let alice = build_client(b"alice-thumbprint-0001", [0x11; 32]).unwrap();
        let bob = build_client(b"bob-thumbprint-0002", [0x22; 32]).unwrap();

        // Alice creates the group (explicit creation time).
        let mut alice_group = alice
            .create_group(ExtensionList::default(), Default::default(), Some(at(1000)))
            .unwrap();

        // Bob publishes a key package (explicit timestamp, not now()).
        let bob_kp = bob
            .generate_key_package_message(Default::default(), Default::default(), Some(at(1000)))
            .unwrap();

        // Alice commits Bob's Add via the explicit-time CommitBuilder path
        // (NOT the bare group.commit(), which would read MlsTime::now()).
        let commit = alice_group
            .commit_builder()
            .add_member(bob_kp)
            .unwrap()
            .commit_time(at(1001))
            .build()
            .unwrap();
        alice_group.apply_pending_commit().unwrap();

        // Bob joins via the Welcome (explicit time).
        let (mut bob_group, _info) = bob
            .join_group(None, &commit.welcome_messages[0], Some(at(1001)))
            .unwrap();

        // Alice → Bob application message; the AAD is the GroupFrame-binding seam.
        let aad = b"prudent-group-frame-aad-binding".to_vec();
        let ct = alice_group
            .encrypt_application_message(b"hello group channel", aad.clone())
            .unwrap();

        // Bob decrypts via the explicit-time processor (NOT the now() wrapper).
        let received = bob_group
            .process_incoming_message_with_time(ct, at(1002))
            .unwrap();

        match received {
            ReceivedMessage::ApplicationMessage(app) => {
                assert_eq!(app.data(), b"hello group channel");
                assert_eq!(
                    app.authenticated_data, aad,
                    "the group-frame AAD must survive the MLS round-trip"
                );
            }
            other => panic!("expected an application message, got {other:?}"),
        }
    }

    /// Determinism (L18/L26, ADR-0009): the same seeds + the same explicit
    /// times produce byte-identical Welcome messages. Because every randomized
    /// MLS operation draws from the seeded provider RNG (no OsRng), two runs of
    /// the identical script are reproducible — the property the madsim
    /// determinism-check lane relies on.
    #[test]
    fn identical_seeds_and_times_produce_identical_welcome() {
        fn run() -> Vec<u8> {
            let alice = build_client(b"alice-thumbprint-0001", [0x11; 32]).unwrap();
            let bob = build_client(b"bob-thumbprint-0002", [0x22; 32]).unwrap();
            let mut alice_group = alice
                .create_group(ExtensionList::default(), Default::default(), Some(at(1000)))
                .unwrap();
            let bob_kp = bob
                .generate_key_package_message(Default::default(), Default::default(), Some(at(1000)))
                .unwrap();
            let commit = alice_group
                .commit_builder()
                .add_member(bob_kp)
                .unwrap()
                .commit_time(at(1001))
                .build()
                .unwrap();
            commit.welcome_messages[0].to_bytes().unwrap()
        }
        assert_eq!(run(), run(), "identical seeds + times must be reproducible");
    }
}

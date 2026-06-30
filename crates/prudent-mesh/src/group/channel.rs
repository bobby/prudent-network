//! `GroupChannel` — the bridge between an `mls-rs` group and the
//! [`GroupFrame`](prudent_core::routing::group::GroupFrame) wire envelope
//! (ADR-0078, M3.3b).
//!
//! This is the stateful send/recv surface the rest of the mesh uses. On
//! **send**, an application payload is MLS-encrypted with the
//! [`GroupFrame`]'s domain-separated [`authenticated_data`](prudent_core::routing::group::GroupFrame::authenticated_data)
//! as the MLS AAD, then wrapped in a `GroupFrame` envelope (which becomes a
//! tag-`0x07` inter-peer frame). On **recv**, the envelope is decoded, the AAD
//! is reconstructed from its cleartext fields, the MLS ciphertext is decrypted
//! on the explicit-time entry point, and the decrypted message's
//! `authenticated_data` is checked against the reconstructed AAD — so a relay
//! that rewrites any cleartext envelope field (group_id / epoch /
//! sender_thumbprint / member_set_ref) is **detected** (the MLS-embedded AAD is
//! authentic; the tampered envelope reconstructs a different one). L15
//! domain-separation discipline, end to end.
//!
//! Delivery (tree-replicated fan-out across `direct_peers`) and the runner
//! `handle_frame` wiring are M3.3c; this module is the keyed transform.

use mls_rs::client_builder::MlsConfig;
use mls_rs::error::MlsError;
use mls_rs::group::ReceivedMessage;
use mls_rs::{Group, MlsMessage};
use mls_rs_core::time::MlsTime;
use prudent_core::identity::PubkeyThumbprint;
use prudent_core::routing::group::{group_frame_authenticated_data, GroupFrame, GROUP_ID_LEN};
use thiserror::Error;

/// Errors from the group channel send/recv path (L11 discriminated).
#[derive(Debug, Error)]
pub enum GroupChannelError {
    /// An `mls-rs` operation failed (encrypt, decrypt, message decode).
    /// `MlsError` implements neither `Display` nor `Error` under
    /// `default-features = false`, so we format it via `Debug` and provide a
    /// manual `From` (thiserror's `#[from]`/`#[source]` would require
    /// `MlsError: Error`).
    #[error("group channel: mls error: {0:?}")]
    Mls(MlsError),
    /// The MLS group id is not the [`GROUP_ID_LEN`]-byte width the `GroupFrame`
    /// envelope requires (the group must be created with a 32-byte id).
    #[error("group channel: mls group id is {actual} bytes, GroupFrame requires {GROUP_ID_LEN}")]
    GroupIdLen { actual: usize },
    /// The reconstructed AAD did not match the decrypted message's
    /// authenticated data — a cleartext envelope field was tampered with
    /// (relay substitution) or the frame is malformed.
    #[error("group channel: authenticated-data mismatch — envelope tampered or malformed")]
    AadMismatch,
    /// The decrypted MLS message was not an application message (e.g. a Commit
    /// or Proposal arrived on the application-payload path).
    #[error("group channel: expected an application message, got a control message")]
    NotApplicationMessage,
}

impl From<MlsError> for GroupChannelError {
    fn from(e: MlsError) -> Self {
        GroupChannelError::Mls(e)
    }
}

/// A live MLS group wrapped for `GroupFrame` send/recv. One per group this node
/// is a member of.
pub struct GroupChannel<C: MlsConfig> {
    group: Group<C>,
    /// This member's `pubkey_thumbprint` (L15) — stamped into the envelope and
    /// bound into the AAD on send.
    sender_thumbprint: PubkeyThumbprint,
}

impl<C: MlsConfig> GroupChannel<C> {
    /// Wrap an existing MLS group. `sender_thumbprint` is this member's L15
    /// identity (the same one bound into the MLS leaf credential).
    pub fn new(group: Group<C>, sender_thumbprint: PubkeyThumbprint) -> Self {
        Self {
            group,
            sender_thumbprint,
        }
    }

    /// The group's MLS epoch (advances on every Commit).
    pub fn epoch(&self) -> u64 {
        self.group.current_epoch()
    }

    /// The MLS group id as the fixed-width envelope field.
    pub fn group_id(&self) -> Result<[u8; GROUP_ID_LEN], GroupChannelError> {
        self.group
            .group_id()
            .try_into()
            .map_err(|_| GroupChannelError::GroupIdLen {
                actual: self.group.group_id().len(),
            })
    }

    /// Encrypt `plaintext` to the current group, returning the `GroupFrame`
    /// envelope to deliver. The envelope's cleartext metadata is bound into the
    /// MLS AAD, so it cannot be altered in flight without detection on recv.
    ///
    /// No timestamp is needed: MLS application-message encryption advances the
    /// secret-tree ratchet (no key-lifetime check, no clock read). Any
    /// randomness (the per-message reuse guard) draws from the provider's
    /// injected RNG.
    pub fn encrypt(
        &mut self,
        plaintext: &[u8],
        member_set_ref: &[u8],
    ) -> Result<GroupFrame, GroupChannelError> {
        let group_id = self.group_id()?;
        let epoch = self.group.current_epoch();
        let aad =
            group_frame_authenticated_data(&group_id, epoch, &self.sender_thumbprint, member_set_ref);

        let mls_msg = self.group.encrypt_application_message(plaintext, aad)?;
        let ciphertext = mls_msg.to_bytes()?;

        Ok(GroupFrame {
            group_id,
            epoch,
            sender_thumbprint: self.sender_thumbprint,
            member_set_ref: member_set_ref.to_vec(),
            ciphertext,
        })
    }

    /// Decrypt a received `GroupFrame`, returning the application payload.
    ///
    /// `now_ms` is the caller-supplied clock for the explicit-time MLS
    /// processor (L18/L26 — never `MlsTime::now()`). Verifies the reconstructed
    /// AAD matches the MLS-authenticated data before returning the payload.
    pub fn decrypt(
        &mut self,
        frame: &GroupFrame,
        now_ms: u64,
    ) -> Result<Vec<u8>, GroupChannelError> {
        // Reconstruct the AAD from the (possibly-tampered) envelope fields.
        let expected_aad = frame.authenticated_data();

        let mls_msg = MlsMessage::from_bytes(&frame.ciphertext)?;
        let received = self.group.process_incoming_message_with_time(
            mls_msg,
            MlsTime::from_duration_since_epoch(core::time::Duration::from_millis(now_ms)),
        )?;

        match received {
            ReceivedMessage::ApplicationMessage(app) => {
                // The MLS-embedded authenticated_data is authentic; if the
                // envelope was rewritten in flight, our reconstruction differs.
                if app.authenticated_data != expected_aad {
                    return Err(GroupChannelError::AadMismatch);
                }
                Ok(app.data().to_vec())
            }
            _ => Err(GroupChannelError::NotApplicationMessage),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::group::session::{build_client, hybrid_cipher_suite};
    use core::time::Duration;
    use mls_rs::ExtensionList;
    use mls_rs_core::time::MlsTime;

    fn at(ms: u64) -> MlsTime {
        MlsTime::from_duration_since_epoch(Duration::from_millis(ms))
    }

    /// Build a 2-member group and return (alice_channel, bob_channel), both
    /// joined and at the same epoch. Group id is an explicit 32 bytes.
    fn two_member_group() -> (
        GroupChannel<impl MlsConfig>,
        GroupChannel<impl MlsConfig>,
    ) {
        let alice = build_client(b"alice-thumbprint-0001", [0x11; 32]).unwrap();
        let bob = build_client(b"bob-thumbprint-0002", [0x22; 32]).unwrap();

        let group_id = vec![0xABu8; GROUP_ID_LEN];
        let mut alice_group = alice
            .create_group_with_id(
                group_id,
                ExtensionList::default(),
                Default::default(),
                Some(at(1000)),
            )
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
        alice_group.apply_pending_commit().unwrap();
        let (bob_group, _) = bob
            .join_group(None, &commit.welcome_messages[0], Some(at(1001)))
            .unwrap();

        let alice_thumb = PubkeyThumbprint([0x01; 32]);
        let bob_thumb = PubkeyThumbprint([0x02; 32]);
        (
            GroupChannel::new(alice_group, alice_thumb),
            GroupChannel::new(bob_group, bob_thumb),
        )
    }

    #[test]
    fn group_frame_round_trips_through_the_wire() {
        let (mut alice, mut bob) = two_member_group();

        let frame = alice.encrypt(b"situational awareness", b"").unwrap();
        // Prove the full envelope wire path: encode → decode → decrypt.
        let wire = frame.encode();
        let decoded = GroupFrame::decode(&wire).expect("GroupFrame decodes");
        assert_eq!(decoded.group_id, [0xAB; GROUP_ID_LEN]);
        assert_eq!(decoded.sender_thumbprint, PubkeyThumbprint([0x01; 32]));

        let plaintext = bob.decrypt(&decoded, 1002).unwrap();
        assert_eq!(plaintext, b"situational awareness");
    }

    #[test]
    fn tampered_sender_thumbprint_is_rejected_by_aad_binding() {
        let (mut alice, mut bob) = two_member_group();
        let mut frame = alice.encrypt(b"x", b"").unwrap();
        // A relay rewrites the cleartext sender_thumbprint. The MLS ciphertext
        // is untouched, so it decrypts — but the reconstructed AAD differs from
        // the MLS-embedded one → AadMismatch.
        frame.sender_thumbprint = PubkeyThumbprint([0xFF; 32]);
        assert!(matches!(
            bob.decrypt(&frame, 1002),
            Err(GroupChannelError::AadMismatch)
        ));
    }

    #[test]
    fn tampered_member_set_ref_is_rejected() {
        let (mut alice, mut bob) = two_member_group();
        let mut frame = alice.encrypt(b"x", b"orig-ref").unwrap();
        frame.member_set_ref = b"tampered".to_vec();
        assert!(matches!(
            bob.decrypt(&frame, 1002),
            Err(GroupChannelError::AadMismatch)
        ));
    }

    /// Forward secrecy / post-compromise security across churn (the headline
    /// reason for MLS over a static PSK; composes with revocation, ADR-0075):
    /// a member removed by a Commit cannot decrypt traffic in the resulting
    /// epoch. Membership is driven on the raw groups; the final assertion goes
    /// through `GroupChannel`.
    #[test]
    fn removed_member_cannot_decrypt_subsequent_epoch() {
        let alice = build_client(b"alice-thumbprint-0001", [0x11; 32]).unwrap();
        let bob = build_client(b"bob-thumbprint-0002", [0x22; 32]).unwrap();

        let mut alice_group = alice
            .create_group_with_id(
                vec![0xCD; GROUP_ID_LEN],
                ExtensionList::default(),
                Default::default(),
                Some(at(1000)),
            )
            .unwrap();
        let bob_kp = bob
            .generate_key_package_message(Default::default(), Default::default(), Some(at(1000)))
            .unwrap();
        let add = alice_group
            .commit_builder()
            .add_member(bob_kp)
            .unwrap()
            .commit_time(at(1001))
            .build()
            .unwrap();
        alice_group.apply_pending_commit().unwrap();
        let (mut bob_group, _) = bob
            .join_group(None, &add.welcome_messages[0], Some(at(1001)))
            .unwrap();

        // Alice removes Bob (leaf index 1: alice created at 0, added bob at 1).
        let remove = alice_group
            .commit_builder()
            .remove_member(1)
            .unwrap()
            .commit_time(at(1002))
            .build()
            .unwrap();
        alice_group.apply_pending_commit().unwrap();
        // Bob processes the commit that evicts him (he learns he's removed; his
        // group can no longer derive the new epoch's keys).
        let _ = bob_group.process_incoming_message_with_time(remove.commit_message, at(1002));

        // Alice (now the sole member, advanced epoch) sends a message.
        let mut alice_ch = GroupChannel::new(alice_group, PubkeyThumbprint([0x01; 32]));
        let frame = alice_ch.encrypt(b"post-eviction secret", b"").unwrap();
        assert_eq!(frame.epoch, 2, "epoch advanced past the Add (1) to the Remove (2)");

        // The evicted Bob cannot decrypt it — FS/PCS holds.
        let mut bob_ch = GroupChannel::new(bob_group, PubkeyThumbprint([0x02; 32]));
        assert!(
            bob_ch.decrypt(&frame, 1003).is_err(),
            "an evicted member must not decrypt post-eviction traffic"
        );
    }

    #[test]
    fn envelope_carries_group_id_and_epoch() {
        let (mut alice, _bob) = two_member_group();
        // After one Add commit the epoch is 1.
        assert_eq!(alice.epoch(), 1);
        let frame = alice.encrypt(b"x", b"").unwrap();
        assert_eq!(frame.group_id, [0xAB; GROUP_ID_LEN]);
        assert_eq!(frame.epoch, 1);
        // The hybrid suite is the one in use.
        assert_eq!(
            u16::from(hybrid_cipher_suite()),
            super::super::PRUDENT_HYBRID_MLS_CIPHERSUITE
        );
    }
}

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
use mls_rs::{Group, MlsMessage, WireFormat};
use mls_rs_core::time::MlsTime;
use prudent_core::identity::PubkeyThumbprint;
use prudent_core::routing::group::{
    group_frame_authenticated_data, GroupFrame, GROUP_ID_LEN, MAX_GROUP_CIPHERTEXT_LEN,
    MAX_MEMBER_SET_REF_LEN,
};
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
    /// The `member_set_ref` exceeds the L7 sub-cap the receiver's
    /// [`GroupFrame::decode`] enforces, so the frame would be built-but-
    /// undeliverable. Rejected on the produce side (L7 producer/consumer parity)
    /// rather than shipping a frame every receiver silently drops.
    #[error(
        "group channel: member_set_ref is {actual} bytes, exceeds cap {MAX_MEMBER_SET_REF_LEN}"
    )]
    MemberSetRefTooLong { actual: usize },
    /// The MLS ciphertext exceeds the L7 sub-cap the receiver's
    /// [`GroupFrame::decode`] enforces, so the frame would be built-but-
    /// undeliverable (L7 producer/consumer parity).
    #[error("group channel: ciphertext is {actual} bytes, exceeds cap {MAX_GROUP_CIPHERTEXT_LEN}")]
    CiphertextTooLong { actual: usize },
    /// The frame's cleartext `sender_thumbprint` does not match the identity in
    /// the MLS-authenticated sender leaf credential (L15). This is the check
    /// that stops one group member forging another member's identity: the AAD
    /// binding alone only proves `frame == AAD`, both of which the sender
    /// chooses — only the sender leaf is MLS-authenticated.
    #[error("group channel: sender_thumbprint does not match the MLS-authenticated sender leaf")]
    SenderIdentityMismatch,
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
        // L7 producer/consumer parity: enforce the same sub-caps the receiver's
        // `GroupFrame::decode` enforces, so we never emit a frame that is
        // legally-sized as a framing body yet silently dropped by every peer.
        if member_set_ref.len() > MAX_MEMBER_SET_REF_LEN {
            return Err(GroupChannelError::MemberSetRefTooLong {
                actual: member_set_ref.len(),
            });
        }

        let group_id = self.group_id()?;
        let epoch = self.group.current_epoch();
        let aad = group_frame_authenticated_data(
            &group_id,
            epoch,
            &self.sender_thumbprint,
            member_set_ref,
        );

        let mls_msg = self.group.encrypt_application_message(plaintext, aad)?;
        let ciphertext = mls_msg.to_bytes()?;
        if ciphertext.len() > MAX_GROUP_CIPHERTEXT_LEN {
            return Err(GroupChannelError::CiphertextTooLong {
                actual: ciphertext.len(),
            });
        }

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
    /// AAD matches the MLS-authenticated data **and** that the frame's claimed
    /// sender is the MLS-authenticated sender leaf before returning the payload.
    pub fn decrypt(
        &mut self,
        frame: &GroupFrame,
        now_ms: u64,
    ) -> Result<Vec<u8>, GroupChannelError> {
        // Reconstruct the AAD from the (possibly-tampered) envelope fields.
        let expected_aad = frame.authenticated_data();

        let mls_msg = MlsMessage::from_bytes(&frame.ciphertext)?;
        // Application payloads are always `PrivateMessage`. Reject anything else
        // (a Commit / Proposal / Welcome routed to the application path) BEFORE
        // processing, so the error path is side-effect-free — otherwise a
        // control message would advance group state (epoch / membership) as a
        // side effect and only then return `NotApplicationMessage`. Processing
        // control messages is the runner's dedicated path (M3.3c).
        if mls_msg.wire_format() != WireFormat::PrivateMessage {
            return Err(GroupChannelError::NotApplicationMessage);
        }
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
                // L15: bind the frame's claimed `sender_thumbprint` to the
                // MLS-authenticated sender leaf. The AAD check above only proves
                // `frame.sender_thumbprint == AAD.sender_thumbprint`, both
                // chosen by whoever sealed the message — so without this, any
                // member could embed a *peer's* thumbprint in both and forge
                // that peer's L15 identity. `app.sender_index` is the leaf MLS
                // actually authenticated; its basic-credential identifier is the
                // member's `pubkey_thumbprint`.
                let authenticated_sender =
                    self.group.member_at_index(app.sender_index).and_then(|m| {
                        m.signing_identity
                            .credential
                            .as_basic()
                            .map(|b| b.identifier().to_vec())
                    });
                match authenticated_sender {
                    Some(id) if id == frame.sender_thumbprint.0 => Ok(app.data().to_vec()),
                    _ => Err(GroupChannelError::SenderIdentityMismatch),
                }
            }
            _ => Err(GroupChannelError::NotApplicationMessage),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::group::session::hybrid_cipher_suite;
    use crate::group::session::test_support::{at, two_party_raw_groups};
    use mls_rs::group::ReceivedMessage;

    // Leaf-credential identities == the L15 thumbprints the channels are wrapped
    // with, so the sender-identity binding in `decrypt` resolves. (The raw
    // MLS-credential bytes and the `PubkeyThumbprint` MUST be the same 32 bytes;
    // this is exactly the invariant `GroupChannel::new` documents.)
    const ALICE_THUMB: PubkeyThumbprint = PubkeyThumbprint([0x01; 32]);
    const BOB_THUMB: PubkeyThumbprint = PubkeyThumbprint([0x02; 32]);

    /// Build a 2-member group and return (alice_channel, bob_channel), both
    /// joined and at the same epoch. Group id is `[0xAB; 32]`.
    fn two_member_channels() -> (GroupChannel<impl MlsConfig>, GroupChannel<impl MlsConfig>) {
        let (alice_group, bob_group) = two_party_raw_groups(0xAB, &ALICE_THUMB.0, &BOB_THUMB.0);
        (
            GroupChannel::new(alice_group, ALICE_THUMB),
            GroupChannel::new(bob_group, BOB_THUMB),
        )
    }

    #[test]
    fn group_frame_round_trips_through_the_wire() {
        let (mut alice, mut bob) = two_member_channels();

        let frame = alice.encrypt(b"situational awareness", b"").unwrap();
        // Prove the full envelope wire path: encode → decode → decrypt.
        let wire = frame.encode();
        let decoded = GroupFrame::decode(&wire).expect("GroupFrame decodes");
        assert_eq!(decoded.group_id, [0xAB; GROUP_ID_LEN]);
        assert_eq!(decoded.sender_thumbprint, ALICE_THUMB);

        let plaintext = bob.decrypt(&decoded, 1002).unwrap();
        assert_eq!(plaintext, b"situational awareness");
    }

    #[test]
    fn tampered_sender_thumbprint_is_rejected_by_aad_binding() {
        let (mut alice, mut bob) = two_member_channels();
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
        let (mut alice, mut bob) = two_member_channels();
        let mut frame = alice.encrypt(b"x", b"orig-ref").unwrap();
        frame.member_set_ref = b"tampered".to_vec();
        assert!(matches!(
            bob.decrypt(&frame, 1002),
            Err(GroupChannelError::AadMismatch)
        ));
    }

    /// L15: a valid group member cannot forge a *peer's* identity. Bob wraps his
    /// group but lies, stamping Alice's thumbprint into both the frame and the
    /// AAD — so the AAD binding (frame == AAD, both attacker-chosen) is
    /// satisfied. The MLS-authenticated sender leaf is still Bob's, so the
    /// sender-identity binding rejects the forgery.
    #[test]
    fn member_cannot_forge_a_peers_sender_thumbprint() {
        let (alice_group, bob_group) = two_party_raw_groups(0xAB, &ALICE_THUMB.0, &BOB_THUMB.0);
        let mut alice_ch = GroupChannel::new(alice_group, ALICE_THUMB);
        // Bob wraps his own group under Alice's identity.
        let mut bob_forging = GroupChannel::new(bob_group, ALICE_THUMB);

        let forged = bob_forging.encrypt(b"i am alice", b"").unwrap();
        assert_eq!(forged.sender_thumbprint, ALICE_THUMB, "frame claims Alice");

        assert!(
            matches!(
                alice_ch.decrypt(&forged, 1002),
                Err(GroupChannelError::SenderIdentityMismatch)
            ),
            "the MLS-authenticated sender leaf is Bob's — the forgery must be rejected"
        );
    }

    /// L7 producer/consumer parity: `encrypt` rejects a `member_set_ref` past
    /// the sub-cap the receiver's `GroupFrame::decode` enforces, rather than
    /// emitting a frame every peer silently drops.
    #[test]
    fn encrypt_rejects_oversize_member_set_ref() {
        let (mut alice, _bob) = two_member_channels();
        let oversized = vec![0u8; MAX_MEMBER_SET_REF_LEN + 1];
        assert!(matches!(
            alice.encrypt(b"x", &oversized),
            Err(GroupChannelError::MemberSetRefTooLong { actual })
                if actual == MAX_MEMBER_SET_REF_LEN + 1
        ));
    }

    /// A control message (a public Commit) routed to the application-payload
    /// `decrypt` path is rejected WITHOUT mutating group state — the error path
    /// is side-effect-free (the epoch must not advance).
    #[test]
    fn control_message_on_app_path_is_rejected_without_side_effects() {
        let (mut alice_group, bob_group) = two_party_raw_groups(0xAB, &ALICE_THUMB.0, &BOB_THUMB.0);
        // Alice builds (but does not apply) a Commit and hands its message bytes
        // to Bob's application-decrypt path inside a GroupFrame.
        let commit = alice_group
            .commit_builder()
            .commit_time(at(1002))
            .build()
            .unwrap();
        let mut bob_ch = GroupChannel::new(bob_group, BOB_THUMB);
        let epoch_before = bob_ch.epoch();
        let frame = GroupFrame {
            group_id: [0xAB; GROUP_ID_LEN],
            epoch: epoch_before,
            sender_thumbprint: ALICE_THUMB,
            member_set_ref: Vec::new(),
            ciphertext: commit.commit_message.to_bytes().unwrap(),
        };
        assert!(matches!(
            bob_ch.decrypt(&frame, 1003),
            Err(GroupChannelError::NotApplicationMessage)
        ));
        assert_eq!(
            bob_ch.epoch(),
            epoch_before,
            "a control message on the app path must NOT advance Bob's epoch"
        );
    }

    /// Forward secrecy / post-compromise security across churn (the headline
    /// reason for MLS over a static PSK; composes with revocation, ADR-0075):
    /// a member removed by a Commit cannot decrypt traffic in the resulting
    /// epoch. Membership is driven on the raw groups; the final assertion goes
    /// through `GroupChannel`.
    #[test]
    fn removed_member_cannot_decrypt_subsequent_epoch() {
        let (mut alice_group, mut bob_group) =
            two_party_raw_groups(0xCD, &ALICE_THUMB.0, &BOB_THUMB.0);

        // Alice removes Bob (leaf index 1: alice created at 0, added bob at 1).
        let remove = alice_group
            .commit_builder()
            .remove_member(1)
            .unwrap()
            .commit_time(at(1002))
            .build()
            .unwrap();
        alice_group.apply_pending_commit().unwrap();
        // Bob processes the commit that evicts him. Assert it processes cleanly
        // as a Commit, so the decrypt failure below is provably the eviction
        // denying him the epoch-2 keys — not a silently-errored commit that left
        // Bob stuck at epoch 1 (which would fail decrypt for the wrong reason).
        let evicted = bob_group
            .process_incoming_message_with_time(remove.commit_message, at(1002))
            .expect("bob must process the eviction commit");
        assert!(
            matches!(evicted, ReceivedMessage::Commit(_)),
            "bob's eviction must be delivered as a processed Commit, got {evicted:?}"
        );

        // Alice (now the sole member, advanced epoch) sends a message.
        let mut alice_ch = GroupChannel::new(alice_group, ALICE_THUMB);
        let frame = alice_ch.encrypt(b"post-eviction secret", b"").unwrap();
        assert_eq!(
            frame.epoch, 2,
            "epoch advanced past the Add (1) to the Remove (2)"
        );

        // The evicted Bob cannot decrypt it — FS/PCS holds.
        let mut bob_ch = GroupChannel::new(bob_group, BOB_THUMB);
        assert!(
            bob_ch.decrypt(&frame, 1003).is_err(),
            "an evicted member must not decrypt post-eviction traffic"
        );
    }

    #[test]
    fn envelope_carries_group_id_and_epoch() {
        let (mut alice, _bob) = two_member_channels();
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

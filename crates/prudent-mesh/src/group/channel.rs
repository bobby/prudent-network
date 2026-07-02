//! `GroupChannel` — the bridge between an `mls-rs` group and the
//! [`GroupFrame`] wire envelope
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

use std::collections::BTreeMap;

use mls_rs::client_builder::MlsConfig;
use mls_rs::error::MlsError;
use mls_rs::group::{CommitEffect, ReceivedMessage};
use mls_rs::{Group, MlsMessage, WireFormat};
use mls_rs_core::time::MlsTime;
use prudent_core::identity::PubkeyThumbprint;
use prudent_core::routing::group::{
    group_frame_authenticated_data, GroupFrame, GROUP_ID_LEN, MAX_GROUP_CIPHERTEXT_LEN,
    MAX_MEMBER_SET_REF_LEN,
};
use thiserror::Error;

use super::membership::{MembershipDelta, MAX_GROUP_MEMBERS};

/// Explicit `MlsTime` from a caller-supplied millisecond epoch (L18/L26 — the
/// group path never calls `MlsTime::now()`). One helper so `decrypt`,
/// `process_control`, `apply_membership_delta`, and the sibling
/// [`sessions`](super::sessions) manager build the timestamp identically.
pub(super) fn mls_time(now_ms: u64) -> MlsTime {
    MlsTime::from_duration_since_epoch(core::time::Duration::from_millis(now_ms))
}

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
    /// An application `PrivateMessage` arrived on the control-processing path
    /// ([`GroupChannel::process_control`]) — the mirror of
    /// [`GroupChannelError::NotApplicationMessage`]. Its dedicated path is
    /// [`GroupChannel::decrypt`]; routing it here would let a payload advance no
    /// group state yet be silently accepted.
    #[error("group channel: expected a control message, got an application message")]
    NotAControlMessage,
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
    /// A [`MembershipDelta::to_add`] thumbprint had no KeyPackage in the
    /// supplied map — the committer cannot Add a member without its published
    /// MLS leaf (KeyPackage). The caller (the group session manager) collects
    /// KeyPackages before computing the Add.
    #[error("group channel: no KeyPackage for to-add member {0:?}")]
    MissingKeyPackage(PubkeyThumbprint),
    /// A [`MembershipDelta::to_remove`] thumbprint was not found in the current
    /// MLS roster — it is not (or is no longer) a member, so there is no leaf to
    /// Remove. Benign under convergence (a prior tick already removed it); the
    /// caller may treat it as a no-op.
    #[error("group channel: to-remove member {0:?} is not in the MLS roster")]
    NotAMember(PubkeyThumbprint),
    /// A [`MembershipDelta`]'s `to_add` or `to_remove` set exceeded
    /// [`MAX_GROUP_MEMBERS`] (L7 — cap caller-controlled set iteration). A
    /// single membership tick cannot legitimately add or remove more members
    /// than the group's hard cap; an over-cap delta is a buggy or hostile
    /// caller, rejected before it can fold an unbounded set into one oversized
    /// TreeKEM Commit.
    #[error(
        "group channel: membership delta {which} set has {count} entries, exceeds cap {max}",
        max = MAX_GROUP_MEMBERS
    )]
    MembershipDeltaTooLarge { which: &'static str, count: usize },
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
        let received = self
            .group
            .process_incoming_message_with_time(mls_msg, mls_time(now_ms))?;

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

    /// Process a received MLS **control** (handshake) message — a Commit or
    /// Proposal — advancing this group's state (epoch / roster). The mirror of
    /// [`decrypt`](Self::decrypt): `decrypt` is the application-payload path and
    /// rejects control messages; this is the control path and rejects
    /// application messages.
    ///
    /// A Commit built by another member's [`apply_membership_delta`](Self::apply_membership_delta)
    /// rides a [`GroupFrame`] to every existing member, who calls this to catch
    /// their local group state up to the committer's new epoch — the receiver
    /// half that makes an Add/Remove converge across the mesh (M3.4b).
    ///
    /// Unlike an application payload, a handshake message is **self-authenticating**
    /// (MLS signs it under the committer's leaf), so there is no envelope-AAD
    /// equality check here — the envelope metadata is a transport hint and the
    /// MLS signature is the authority. `now_ms` is the caller-supplied explicit
    /// time (L18/L26 — never `MlsTime::now()`).
    ///
    /// Returns a [`ControlOutcome`] discriminating a membership-advancing Commit
    /// (with the resulting epoch) from a bare Proposal / other control message
    /// we accept into MLS state but do not otherwise act on.
    pub fn process_control(
        &mut self,
        frame: &GroupFrame,
        now_ms: u64,
    ) -> Result<ControlOutcome, GroupChannelError> {
        let mls_msg = MlsMessage::from_bytes(&frame.ciphertext)?;
        // Reject an application payload routed to the control path (mirror of the
        // `decrypt` guard). Our handshake messages are `PublicMessage`; an
        // application message is `PrivateMessage` and belongs in `decrypt`.
        if mls_msg.wire_format() == WireFormat::PrivateMessage {
            return Err(GroupChannelError::NotAControlMessage);
        }
        let received = self
            .group
            .process_incoming_message_with_time(mls_msg, mls_time(now_ms))?;
        Ok(match received {
            // A Commit whose effect removed THIS node ends its membership: the
            // group is no longer usable (FS/PCS — post-eviction traffic is out
            // of reach) and the session must be discarded by the caller, else a
            // later re-admission Welcome is swallowed as a "duplicate" for a
            // group we appear to still hold (ADR-0078 §4 revoke→reinstate).
            ReceivedMessage::Commit(desc)
                if matches!(desc.effect, CommitEffect::Removed { .. }) =>
            {
                ControlOutcome::Evicted {
                    epoch: self.group.current_epoch(),
                }
            }
            ReceivedMessage::Commit(_) => ControlOutcome::Committed {
                epoch: self.group.current_epoch(),
            },
            ReceivedMessage::Proposal(_) => ControlOutcome::Proposal,
            _ => ControlOutcome::Other,
        })
    }

    /// Apply a [`MembershipDelta`] (ADR-0078 §4 — "admission issuance/revocation
    /// drives MLS Add/Remove") to the live group: **Add** each `to_add` member
    /// (each must supply its published KeyPackage in `key_packages`) and
    /// **Remove** each `to_remove` member, folded into a **single** TreeKEM
    /// Commit so membership and the key schedule advance together (never
    /// diverge — the FS/PCS property MLS buys over a static PSK). The pending
    /// commit is applied locally before returning.
    ///
    /// This is the mechanism M4.3's policy feeds: the group session manager
    /// computes the delta from admission state (the holders of
    /// `group.<id>.member`) and calls this to converge the MLS roster, then
    /// delivers the returned [`MembershipCommit`] — the `commit` to existing
    /// members, each `welcome` to the newly-added members — over `GroupFrame`s.
    ///
    /// `now_ms` is the caller-supplied commit time (L18/L26 — explicit, never
    /// `MlsTime::now()`). An empty delta produces an empty (epoch-advancing)
    /// commit; callers should check [`MembershipDelta::is_empty`] first to avoid
    /// pointless churn.
    pub fn apply_membership_delta(
        &mut self,
        delta: &MembershipDelta,
        key_packages: &BTreeMap<PubkeyThumbprint, MlsMessage>,
        now_ms: u64,
    ) -> Result<MembershipCommit, GroupChannelError> {
        // L7: cap the caller-controlled Add/Remove sets before iterating them
        // into the commit. A single tick can't legitimately touch more members
        // than the group's hard cap; an over-cap delta is rejected before it
        // folds an unbounded set into one oversized TreeKEM Commit.
        if delta.to_add.len() > MAX_GROUP_MEMBERS {
            return Err(GroupChannelError::MembershipDeltaTooLarge {
                which: "to_add",
                count: delta.to_add.len(),
            });
        }
        if delta.to_remove.len() > MAX_GROUP_MEMBERS {
            return Err(GroupChannelError::MembershipDeltaTooLarge {
                which: "to_remove",
                count: delta.to_remove.len(),
            });
        }

        // thumbprint → leaf index over the CURRENT roster, for removals. The
        // basic-credential identifier is the member's L15 thumbprint (the leaf
        // identity `session::build_client` installs). Built only when there are
        // removals — the common add-only tick never consults it, so scanning
        // the full roster there is O(N) wasted allocation per membership tick.
        let leaf_of: BTreeMap<Vec<u8>, u32> = if delta.to_remove.is_empty() {
            BTreeMap::new()
        } else {
            self.group
                .roster()
                .members()
                .into_iter()
                .filter_map(|m| {
                    m.signing_identity
                        .credential
                        .as_basic()
                        .map(|b| (b.identifier().to_vec(), m.index))
                })
                .collect()
        };

        let mut builder = self.group.commit_builder();
        for thumb in &delta.to_add {
            let kp = key_packages
                .get(thumb)
                .ok_or(GroupChannelError::MissingKeyPackage(*thumb))?;
            builder = builder.add_member(kp.clone())?;
        }
        for thumb in &delta.to_remove {
            let leaf = *leaf_of
                .get(thumb.0.as_slice())
                .ok_or(GroupChannelError::NotAMember(*thumb))?;
            builder = builder.remove_member(leaf)?;
        }
        let output = builder.commit_time(mls_time(now_ms)).build()?;
        self.group.apply_pending_commit()?;

        Ok(MembershipCommit {
            commit: output.commit_message.to_bytes()?,
            welcomes: output
                .welcome_messages
                .iter()
                .map(|w| w.to_bytes())
                .collect::<Result<Vec<_>, _>>()?,
            epoch: self.group.current_epoch(),
        })
    }
}

/// The result of [`GroupChannel::apply_membership_delta`]: the raw MLS message
/// bytes to distribute over `GroupFrame`s. The `commit` goes to every existing
/// group member (who processes it to advance the epoch); each `welcome` goes to
/// the newly-added members (who `join_group` with it). Both ride a
/// `GroupFrame.ciphertext` opaquely — the wrapping + tree-replicated delivery is
/// the next M3.4 increment.
#[derive(Clone, Debug)]
pub struct MembershipCommit {
    /// Serialized Commit `MlsMessage` — broadcast to existing members.
    pub commit: Vec<u8>,
    /// Serialized Welcome `MlsMessage`(s) — delivered to the added members.
    pub welcomes: Vec<Vec<u8>>,
    /// The group epoch AFTER applying this commit.
    pub epoch: u64,
}

/// The outcome of processing a received MLS control message via
/// [`GroupChannel::process_control`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlOutcome {
    /// A Commit was applied; the group advanced to `epoch`. Membership and/or
    /// the key schedule changed, and this node remains a member.
    Committed {
        /// The group epoch after applying the Commit.
        epoch: u64,
    },
    /// A Commit was applied whose effect **removed this node** from the group
    /// ([`CommitEffect::Removed`]). This node is no longer a member; the caller
    /// MUST discard the session (it can neither decrypt nor send post-removal —
    /// FS/PCS). `epoch` is the last epoch this node held: a removed member does
    /// not derive the post-removal epoch's key schedule, so `current_epoch`
    /// stays at the epoch it was last a member of. Distinct from
    /// [`Committed`](Self::Committed) so the manager tears the session down
    /// instead of leaving a tombstone that swallows a later re-admission.
    Evicted {
        /// The last group epoch this node held (it does not advance to the
        /// post-removal epoch).
        epoch: u64,
    },
    /// A bare Proposal was received and staged in MLS state, but no Commit has
    /// yet folded it in — no epoch change. We never originate bare Proposals
    /// (`apply_membership_delta` always builds a full Commit), so this is
    /// unusual but not an error.
    Proposal,
    /// Some other control message (e.g. a GroupInfo) was accepted by MLS but is
    /// not a membership change we act on.
    Other,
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

    // ---- M3.4a: apply_membership_delta drives MLS Add/Remove ----

    /// A `to_add` delta (with the joiner's KeyPackage) produces an Add Commit +
    /// Welcome; the new member joins via the Welcome and exchanges application
    /// traffic. This is M4.3's `membership_delta` actually driving MLS Add.
    #[test]
    fn apply_membership_delta_add_admits_new_member() {
        use crate::group::session::build_client;
        use mls_rs::ExtensionList;

        let alice = build_client(&ALICE_THUMB.0, [0x11; 32]).unwrap();
        let bob = build_client(&BOB_THUMB.0, [0x22; 32]).unwrap();
        let alice_group = alice
            .create_group_with_id(
                vec![0xAB; GROUP_ID_LEN],
                ExtensionList::default(),
                Default::default(),
                Some(at(1000)),
            )
            .unwrap();
        let bob_kp = bob
            .generate_key_package_message(Default::default(), Default::default(), Some(at(1000)))
            .unwrap();

        let mut alice_ch = GroupChannel::new(alice_group, ALICE_THUMB);
        let delta = MembershipDelta {
            to_add: std::collections::BTreeSet::from([BOB_THUMB]),
            to_remove: std::collections::BTreeSet::new(),
        };
        let kps = BTreeMap::from([(BOB_THUMB, bob_kp)]);
        let commit = alice_ch.apply_membership_delta(&delta, &kps, 1001).unwrap();
        assert_eq!(commit.epoch, 1, "the Add advances to epoch 1");
        assert!(
            !commit.welcomes.is_empty(),
            "an Add produces a Welcome for the joiner"
        );

        // Bob joins via the Welcome and can exchange application traffic.
        let welcome = MlsMessage::from_bytes(&commit.welcomes[0]).unwrap();
        let (bob_group, _) = bob.join_group(None, &welcome, Some(at(1001))).unwrap();
        let mut bob_ch = GroupChannel::new(bob_group, BOB_THUMB);
        let frame = alice_ch.encrypt(b"welcome to the group", b"").unwrap();
        assert_eq!(
            bob_ch.decrypt(&frame, 1002).unwrap(),
            b"welcome to the group"
        );
    }

    /// A `to_remove` delta produces a Remove Commit; the evicted member cannot
    /// decrypt the resulting epoch (FS/PCS), driven by `membership_delta` — the
    /// SA-group half of revocation (ADR-0078 §4 ↔ ADR-0075).
    #[test]
    fn apply_membership_delta_remove_evicts_member() {
        let (alice_group, mut bob_group) = two_party_raw_groups(0xCD, &ALICE_THUMB.0, &BOB_THUMB.0);
        let mut alice_ch = GroupChannel::new(alice_group, ALICE_THUMB);

        let delta = MembershipDelta {
            to_add: std::collections::BTreeSet::new(),
            to_remove: std::collections::BTreeSet::from([BOB_THUMB]),
        };
        let commit = alice_ch
            .apply_membership_delta(&delta, &BTreeMap::new(), 1002)
            .unwrap();
        assert_eq!(
            commit.epoch, 2,
            "the Remove advances past the Add (1) to epoch 2"
        );

        // Bob processes the eviction Commit (a clean Commit, not a stuck epoch),
        // then cannot decrypt Alice's post-eviction traffic.
        let evicted = bob_group
            .process_incoming_message_with_time(
                MlsMessage::from_bytes(&commit.commit).unwrap(),
                at(1002),
            )
            .expect("bob processes the eviction commit");
        assert!(matches!(evicted, ReceivedMessage::Commit(_)));

        let frame = alice_ch.encrypt(b"post-eviction secret", b"").unwrap();
        let mut bob_ch = GroupChannel::new(bob_group, BOB_THUMB);
        assert!(
            bob_ch.decrypt(&frame, 1003).is_err(),
            "an evicted member must not decrypt post-eviction traffic (FS/PCS)"
        );
    }

    /// A `to_add` thumbprint with no supplied KeyPackage is a discriminated
    /// error, not a silent skip — the committer cannot Add a member without its
    /// published leaf.
    #[test]
    fn apply_membership_delta_missing_key_package_errors() {
        let (alice_group, _bob) = two_party_raw_groups(0xAB, &ALICE_THUMB.0, &BOB_THUMB.0);
        let mut alice_ch = GroupChannel::new(alice_group, ALICE_THUMB);
        let stranger = PubkeyThumbprint([0x03; 32]);
        let delta = MembershipDelta {
            to_add: std::collections::BTreeSet::from([stranger]),
            to_remove: std::collections::BTreeSet::new(),
        };
        assert!(matches!(
            alice_ch.apply_membership_delta(&delta, &BTreeMap::new(), 1002),
            Err(GroupChannelError::MissingKeyPackage(t)) if t == stranger
        ));
    }

    /// Removing a thumbprint absent from the roster is a discriminated
    /// `NotAMember`, not a silent no-op.
    #[test]
    fn apply_membership_delta_remove_non_member_errors() {
        let (alice_group, _bob) = two_party_raw_groups(0xAB, &ALICE_THUMB.0, &BOB_THUMB.0);
        let mut alice_ch = GroupChannel::new(alice_group, ALICE_THUMB);
        let stranger = PubkeyThumbprint([0x09; 32]);
        let delta = MembershipDelta {
            to_add: std::collections::BTreeSet::new(),
            to_remove: std::collections::BTreeSet::from([stranger]),
        };
        assert!(matches!(
            alice_ch.apply_membership_delta(&delta, &BTreeMap::new(), 1002),
            Err(GroupChannelError::NotAMember(t)) if t == stranger
        ));
    }

    // ---- M3.4b: process_control — the receiver half of a membership Commit ----

    /// A Remove Commit produced by one member's `apply_membership_delta` is
    /// caught up by another member via `process_control`, advancing that
    /// member's epoch to the committer's — the receiver half that makes an
    /// eviction converge across the mesh (not just on the committer).
    #[test]
    fn process_control_applies_a_membership_commit() {
        // 3-party group so a Remove leaves a member who must catch up: alice
        // creates, adds bob then carol; alice removes bob; carol (still a member)
        // processes the eviction Commit via process_control.
        use crate::group::session::build_client;
        use mls_rs::ExtensionList;

        let carol_thumb = PubkeyThumbprint([0x03; 32]);
        let alice = build_client(&ALICE_THUMB.0, [0x11; 32]).unwrap();
        let bob = build_client(&BOB_THUMB.0, [0x22; 32]).unwrap();
        let carol = build_client(&carol_thumb.0, [0x33; 32]).unwrap();

        let alice_group = alice
            .create_group_with_id(
                vec![0xAB; GROUP_ID_LEN],
                ExtensionList::default(),
                Default::default(),
                Some(at(1000)),
            )
            .unwrap();
        let mut alice_ch = GroupChannel::new(alice_group, ALICE_THUMB);

        // Add bob + carol in one commit; both join via the Welcome.
        let bob_kp = bob
            .generate_key_package_message(Default::default(), Default::default(), Some(at(1000)))
            .unwrap();
        let carol_kp = carol
            .generate_key_package_message(Default::default(), Default::default(), Some(at(1000)))
            .unwrap();
        let add = alice_ch
            .apply_membership_delta(
                &MembershipDelta {
                    to_add: std::collections::BTreeSet::from([BOB_THUMB, carol_thumb]),
                    to_remove: std::collections::BTreeSet::new(),
                },
                &BTreeMap::from([(BOB_THUMB, bob_kp), (carol_thumb, carol_kp)]),
                1001,
            )
            .unwrap();
        assert_eq!(add.epoch, 1);
        let welcome = MlsMessage::from_bytes(&add.welcomes[0]).unwrap();
        let (carol_group, _) = carol.join_group(None, &welcome, Some(at(1001))).unwrap();
        let mut carol_ch = GroupChannel::new(carol_group, carol_thumb);
        assert_eq!(carol_ch.epoch(), 1);

        // Alice removes bob → a Remove Commit at epoch 2.
        let remove = alice_ch
            .apply_membership_delta(
                &MembershipDelta {
                    to_add: std::collections::BTreeSet::new(),
                    to_remove: std::collections::BTreeSet::from([BOB_THUMB]),
                },
                &BTreeMap::new(),
                1002,
            )
            .unwrap();
        assert_eq!(remove.epoch, 2);

        // Carol catches up via process_control on the wrapped Commit frame.
        let commit_frame = GroupFrame {
            group_id: [0xAB; GROUP_ID_LEN],
            epoch: remove.epoch,
            sender_thumbprint: ALICE_THUMB,
            member_set_ref: Vec::new(),
            ciphertext: remove.commit.clone(),
        };
        let outcome = carol_ch.process_control(&commit_frame, 1003).unwrap();
        assert_eq!(
            outcome,
            ControlOutcome::Committed { epoch: 2 },
            "carol must advance to the committer's epoch"
        );
        assert_eq!(carol_ch.epoch(), 2, "carol's group state advanced");

        // And carol, now at epoch 2, exchanges traffic with alice — proving her
        // caught-up key schedule matches the committer's.
        let frame = alice_ch.encrypt(b"post-eviction", b"").unwrap();
        assert_eq!(carol_ch.decrypt(&frame, 1004).unwrap(), b"post-eviction");
    }

    /// An application `PrivateMessage` routed to the control path is rejected
    /// WITHOUT advancing group state — the mirror of the `decrypt` guard.
    #[test]
    fn process_control_rejects_application_message_without_side_effects() {
        let (mut alice, mut bob) = two_member_channels();
        let app = alice.encrypt(b"payload", b"").unwrap();
        let epoch_before = bob.epoch();
        assert!(matches!(
            bob.process_control(&app, 1002),
            Err(GroupChannelError::NotAControlMessage)
        ));
        assert_eq!(
            bob.epoch(),
            epoch_before,
            "an application message on the control path must not advance the epoch"
        );
    }
}

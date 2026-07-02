//! `GroupSessions` — the per-node MLS group manager (ADR-0078, M3.4b).
//!
//! [`GroupChannel`] is the keyed transform for a *single* group this node
//! belongs to. `GroupSessions` is the layer above it: it owns this node's MLS
//! [`Client`] (the identity that creates groups, publishes KeyPackages, and
//! joins via Welcome) plus a registry of the [`GroupChannel`]s for every group
//! the node is currently a member of, keyed by 32-byte `group_id`.
//!
//! It is the **synchronous seam** the async runner (M3.4c — inbound
//! [`GroupFrame`] dispatch + tree-replicated fan-out) and the daemon admission
//! glue (M3.4d — compute the membership delta from admission state on
//! issuance/revocation and drive Add/Remove) call into. Keeping it synchronous
//! and caller-time (`now_ms: u64` throughout, L18/L26) keeps the whole group
//! keying path testable in-workspace and deterministic under the madsim lane —
//! no async, no clock read, no internal RNG (the provider's RNG is
//! constructor-injected via [`build_client`](super::session::build_client)).
//!
//! # Inbound dispatch
//!
//! [`GroupSessions::route_inbound`] classifies a received [`GroupFrame`] by the
//! MLS wire format of its opaque ciphertext and routes it:
//!
//! | MLS wire format  | Meaning              | Action                                    |
//! |------------------|----------------------|-------------------------------------------|
//! | `PrivateMessage` | application payload  | [`GroupChannel::decrypt`] → payload       |
//! | `PublicMessage`  | Commit / Proposal    | [`GroupChannel::process_control`] → epoch  |
//! | `Welcome`        | we were Added        | [`Client::join_group`] → new session      |
//!
//! A frame for a `group_id` this node is not a member of (and is not a Welcome)
//! is reported as [`GroupInbound::NotAMember`] — the session manager does not
//! forward; tree-replicated fan-out is the runner's concern (M3.4c).

use std::collections::BTreeMap;

use mls_rs::client_builder::MlsConfig;
use mls_rs::error::MlsError;
use mls_rs::{Client, MlsMessage, WireFormat};
use prudent_core::identity::PubkeyThumbprint;
use prudent_core::routing::group::{GroupFrame, GROUP_ID_LEN, MAX_GROUP_CIPHERTEXT_LEN};
use thiserror::Error;

use super::channel::{mls_time, ControlOutcome, GroupChannel, GroupChannelError, MembershipCommit};
use super::membership::MembershipDelta;

/// Discriminated errors from the group-session manager (L11).
#[derive(Debug, Error)]
pub enum GroupSessionsError {
    /// An error from the underlying [`GroupChannel`] send/recv/membership path.
    #[error("group sessions: {0}")]
    Channel(#[from] GroupChannelError),
    /// An `mls-rs` operation failed at the manager layer (create/join/
    /// key-package generation). `MlsError` implements neither `Display` nor
    /// `Error` under `default-features = false`, so it is formatted via `Debug`
    /// and given a manual `From` (same rationale as [`GroupChannelError::Mls`]).
    #[error("group sessions: mls error: {0:?}")]
    Mls(MlsError),
    /// A send/membership/encrypt call named a `group_id` this node has no
    /// session for — it never joined that group, or was evicted from it.
    #[error("group sessions: no session for group {0:?}")]
    UnknownGroup([u8; GROUP_ID_LEN]),
    /// [`GroupSessions::create_group`] was asked to create a group whose id this
    /// node is already a member of.
    #[error("group sessions: already a member of group {0:?}")]
    GroupExists([u8; GROUP_ID_LEN]),
    /// A Welcome was processed, but the MLS group it admitted us to has a
    /// different `group_id` than the [`GroupFrame`] that carried it advertised.
    /// A relay must not misroute a Welcome under a false group label; rejected
    /// rather than silently inserting the session under the wrong key.
    #[error("group sessions: joined-group id does not match the advertised frame group id")]
    JoinedGroupIdMismatch,
    /// A Commit or Welcome serialized larger than the [`GroupFrame`] ciphertext
    /// L7 sub-cap, so wrapping it would produce a frame every receiver drops
    /// (L7 producer/consumer parity). Surfaces the oversize handshake message
    /// rather than emitting an undeliverable frame.
    #[error(
        "group sessions: handshake message is {actual} bytes, exceeds GroupFrame ciphertext cap {MAX_GROUP_CIPHERTEXT_LEN}"
    )]
    MessageTooLong { actual: usize },
}

impl From<MlsError> for GroupSessionsError {
    fn from(e: MlsError) -> Self {
        GroupSessionsError::Mls(e)
    }
}

/// The outcome of routing an inbound [`GroupFrame`] through
/// [`GroupSessions::route_inbound`]. Every arm is an explicit signal (L11) —
/// the runner (M3.4c) maps each to a dedicated metric and, for
/// [`GroupInbound::Application`], forwards the payload to the local consumer
/// (the cot-gateway IPC).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GroupInbound {
    /// A decrypted application payload for a group this node belongs to. The
    /// `sender` is the MLS-authenticated sender (already bound to the frame's
    /// `sender_thumbprint` by [`GroupChannel::decrypt`], L15).
    Application {
        /// The group the payload was sent to.
        group_id: [u8; GROUP_ID_LEN],
        /// The MLS-authenticated sender's `pubkey_thumbprint`.
        sender: PubkeyThumbprint,
        /// The decrypted application payload.
        payload: Vec<u8>,
    },
    /// A Commit advanced this node's state for a group it belongs to, without
    /// removing this node.
    MembershipChanged {
        /// The group whose epoch advanced.
        group_id: [u8; GROUP_ID_LEN],
        /// The group epoch after applying the Commit.
        epoch: u64,
    },
    /// A Commit **removed this node** from a group it held; the session was
    /// discarded. Post-eviction traffic for `group_id` now resolves to
    /// [`NotAMember`](Self::NotAMember), and a later re-admission Welcome
    /// re-joins cleanly (ADR-0078 §4 revoke→reinstate) — the session is no
    /// longer a tombstone that swallows the re-Add.
    Evicted {
        /// The group this node was removed from.
        group_id: [u8; GROUP_ID_LEN],
        /// The last group epoch this node held (a removed member does not
        /// advance to the post-removal epoch).
        epoch: u64,
    },
    /// A Welcome admitted this node to a new group; a session was created.
    Joined {
        /// The group this node just joined.
        group_id: [u8; GROUP_ID_LEN],
        /// The epoch at which this node joined.
        epoch: u64,
    },
    /// The frame targets a group this node is not a member of (and is not a
    /// Welcome). The session manager drops it; fan-out forwarding toward the
    /// actual members is the runner's concern (M3.4c), not this layer's.
    NotAMember {
        /// The unowned group the frame targeted.
        group_id: [u8; GROUP_ID_LEN],
    },
    /// The frame was a control message that MLS accepted but is not a membership
    /// change to act on (a bare Proposal, a GroupInfo), or a duplicate Welcome
    /// for a group already joined. Accepted, no downstream effect.
    Ignored {
        /// The group the frame referenced.
        group_id: [u8; GROUP_ID_LEN],
    },
}

/// Per-node MLS group manager: this node's [`Client`] plus its live
/// [`GroupChannel`]s keyed by `group_id`.
pub struct GroupSessions<C: MlsConfig> {
    client: Client<C>,
    /// This node's `pubkey_thumbprint` (L15) — the identity in the client's leaf
    /// credential; stamped into every [`GroupChannel`] this manager creates.
    local_thumbprint: PubkeyThumbprint,
    groups: BTreeMap<[u8; GROUP_ID_LEN], GroupChannel<C>>,
}

impl<C: MlsConfig> GroupSessions<C> {
    /// Build a session manager over `client`. `local_thumbprint` MUST be the
    /// same 32-byte `pubkey_thumbprint` installed as the client's MLS leaf
    /// credential identity (the identity [`build_client`](super::session::build_client)
    /// stamps) — the sender-identity binding in [`GroupChannel::decrypt`]
    /// resolves against it.
    pub fn new(client: Client<C>, local_thumbprint: PubkeyThumbprint) -> Self {
        Self {
            client,
            local_thumbprint,
            groups: BTreeMap::new(),
        }
    }

    /// Whether this node currently holds a session for `group_id`.
    pub fn is_member(&self, group_id: &[u8; GROUP_ID_LEN]) -> bool {
        self.groups.contains_key(group_id)
    }

    /// The current MLS epoch for `group_id`, if this node is a member.
    pub fn epoch(&self, group_id: &[u8; GROUP_ID_LEN]) -> Option<u64> {
        self.groups.get(group_id).map(|c| c.epoch())
    }

    /// The `group_id`s this node currently belongs to.
    pub fn group_ids(&self) -> impl Iterator<Item = &[u8; GROUP_ID_LEN]> {
        self.groups.keys()
    }

    /// Create a new group this node owns, at 32-byte `group_id` and epoch 0.
    /// The node is the sole member until it Adds others via
    /// [`apply_membership`](Self::apply_membership).
    pub fn create_group(
        &mut self,
        group_id: [u8; GROUP_ID_LEN],
        now_ms: u64,
    ) -> Result<(), GroupSessionsError> {
        if self.groups.contains_key(&group_id) {
            return Err(GroupSessionsError::GroupExists(group_id));
        }
        let group = self.client.create_group_with_id(
            group_id.to_vec(),
            Default::default(),
            Default::default(),
            Some(mls_time(now_ms)),
        )?;
        self.groups
            .insert(group_id, GroupChannel::new(group, self.local_thumbprint));
        Ok(())
    }

    /// Publish this node's MLS KeyPackage bytes so a committer can Add it to a
    /// group. The committer collects these (keyed by the publisher's
    /// `pubkey_thumbprint`) and supplies them to
    /// [`apply_membership`](Self::apply_membership). Distribution of these bytes
    /// over the mesh is the runner/daemon's concern (M3.4c/d).
    pub fn key_package(&self, now_ms: u64) -> Result<Vec<u8>, GroupSessionsError> {
        Ok(self
            .client
            .generate_key_package_message(
                Default::default(),
                Default::default(),
                Some(mls_time(now_ms)),
            )?
            .to_bytes()?)
    }

    /// Encrypt an application `plaintext` to a group this node belongs to,
    /// returning the [`GroupFrame`] to deliver.
    pub fn encrypt(
        &mut self,
        group_id: &[u8; GROUP_ID_LEN],
        plaintext: &[u8],
        member_set_ref: &[u8],
    ) -> Result<GroupFrame, GroupSessionsError> {
        let ch = self
            .groups
            .get_mut(group_id)
            .ok_or(GroupSessionsError::UnknownGroup(*group_id))?;
        Ok(ch.encrypt(plaintext, member_set_ref)?)
    }

    /// Drive a [`MembershipDelta`] into a group this node owns and return the
    /// [`GroupFrame`]s to deliver: one broadcast frame carrying the Commit (to
    /// every existing member, who applies it via
    /// [`route_inbound`](Self::route_inbound)) and one frame per Welcome (to the
    /// newly-added members, who join via the same path). This is the send half
    /// of the M4.3 admission→MLS bridge — the daemon computes `delta` from the
    /// holders of `group.<id>.member` and calls this.
    pub fn apply_membership(
        &mut self,
        group_id: &[u8; GROUP_ID_LEN],
        delta: &MembershipDelta,
        key_packages: &BTreeMap<PubkeyThumbprint, MlsMessage>,
        now_ms: u64,
    ) -> Result<Vec<GroupFrame>, GroupSessionsError> {
        let sender = self.local_thumbprint;
        let ch = self
            .groups
            .get_mut(group_id)
            .ok_or(GroupSessionsError::UnknownGroup(*group_id))?;
        let commit = ch.apply_membership_delta(delta, key_packages, now_ms)?;
        Self::frames_for_commit(*group_id, sender, &commit)
    }

    /// Wrap a [`MembershipCommit`] into deliverable [`GroupFrame`]s: the Commit
    /// broadcast frame first, then one frame per Welcome.
    fn frames_for_commit(
        group_id: [u8; GROUP_ID_LEN],
        sender: PubkeyThumbprint,
        commit: &MembershipCommit,
    ) -> Result<Vec<GroupFrame>, GroupSessionsError> {
        let mut frames = Vec::with_capacity(1 + commit.welcomes.len());
        frames.push(Self::wrap_handshake(
            group_id,
            commit.epoch,
            sender,
            &commit.commit,
        )?);
        for welcome in &commit.welcomes {
            frames.push(Self::wrap_handshake(
                group_id,
                commit.epoch,
                sender,
                welcome,
            )?);
        }
        Ok(frames)
    }

    /// Wrap raw MLS handshake bytes (a Commit or Welcome) in a [`GroupFrame`].
    /// Handshake messages are self-authenticating (MLS signs them under the
    /// committer's leaf), so the envelope carries no application AAD binding —
    /// its cleartext metadata is a routing hint the receiver's
    /// [`GroupChannel::process_control`] / [`Client::join_group`] does not
    /// depend on. Enforces the [`GroupFrame`] ciphertext L7 sub-cap on the
    /// produce side (parity with the receiver's decode cap).
    fn wrap_handshake(
        group_id: [u8; GROUP_ID_LEN],
        epoch: u64,
        sender: PubkeyThumbprint,
        bytes: &[u8],
    ) -> Result<GroupFrame, GroupSessionsError> {
        if bytes.len() > MAX_GROUP_CIPHERTEXT_LEN {
            return Err(GroupSessionsError::MessageTooLong {
                actual: bytes.len(),
            });
        }
        Ok(GroupFrame {
            group_id,
            epoch,
            sender_thumbprint: sender,
            member_set_ref: Vec::new(),
            ciphertext: bytes.to_vec(),
        })
    }

    /// Route a received [`GroupFrame`] by the MLS wire format of its ciphertext
    /// (see the module docs for the dispatch table). `now_ms` is the
    /// caller-supplied explicit time for every MLS processing entry point
    /// (L18/L26).
    pub fn route_inbound(
        &mut self,
        frame: &GroupFrame,
        now_ms: u64,
    ) -> Result<GroupInbound, GroupSessionsError> {
        let gid = frame.group_id;
        let mls_msg = MlsMessage::from_bytes(&frame.ciphertext)?;
        match mls_msg.wire_format() {
            WireFormat::Welcome => {
                // A Welcome for a group we already hold is a late/duplicate
                // delivery — ignore rather than re-join (which would drop our
                // caught-up state back to the join epoch).
                if self.groups.contains_key(&gid) {
                    return Ok(GroupInbound::Ignored { group_id: gid });
                }
                let (group, _info) =
                    match self
                        .client
                        .join_group(None, &mls_msg, Some(mls_time(now_ms)))
                    {
                        Ok(joined) => joined,
                        // A broadcast Welcome not addressed to this node (its
                        // KeyPackage is not in the Welcome) is benign fan-out churn
                        // in the v0 broadcast delivery model — report NotAMember, not
                        // a route failure, so the adversarial `group_route_failed`
                        // signal is not flooded on every membership change (ADR-0078
                        // §2). Every other `join_group` error is a real failure.
                        Err(MlsError::WelcomeKeyPackageNotFound) => {
                            return Ok(GroupInbound::NotAMember { group_id: gid })
                        }
                        Err(e) => return Err(e.into()),
                    };
                let real_gid: [u8; GROUP_ID_LEN] = group
                    .group_id()
                    .try_into()
                    .map_err(|_| GroupSessionsError::JoinedGroupIdMismatch)?;
                // The frame's advertised group_id must match the MLS group we
                // actually joined — a relay must not misroute a Welcome under a
                // false label.
                if real_gid != gid {
                    return Err(GroupSessionsError::JoinedGroupIdMismatch);
                }
                let ch = GroupChannel::new(group, self.local_thumbprint);
                let epoch = ch.epoch();
                self.groups.insert(real_gid, ch);
                Ok(GroupInbound::Joined {
                    group_id: real_gid,
                    epoch,
                })
            }
            WireFormat::PrivateMessage => match self.groups.get_mut(&gid) {
                Some(ch) => {
                    let payload = ch.decrypt(frame, now_ms)?;
                    Ok(GroupInbound::Application {
                        group_id: gid,
                        sender: frame.sender_thumbprint,
                        payload,
                    })
                }
                None => Ok(GroupInbound::NotAMember { group_id: gid }),
            },
            WireFormat::PublicMessage => match self.groups.get_mut(&gid) {
                Some(ch) => match ch.process_control(frame, now_ms)? {
                    ControlOutcome::Committed { epoch } => Ok(GroupInbound::MembershipChanged {
                        group_id: gid,
                        epoch,
                    }),
                    // A Commit that removed this node ends its membership: drop
                    // the session so post-eviction traffic reads as NotAMember
                    // and a later re-admission Welcome re-joins cleanly instead
                    // of being swallowed by the Welcome dedup above (ADR-0078 §4).
                    ControlOutcome::Evicted { epoch } => {
                        self.groups.remove(&gid);
                        Ok(GroupInbound::Evicted {
                            group_id: gid,
                            epoch,
                        })
                    }
                    ControlOutcome::Proposal | ControlOutcome::Other => {
                        Ok(GroupInbound::Ignored { group_id: gid })
                    }
                },
                None => Ok(GroupInbound::NotAMember { group_id: gid }),
            },
            // GroupInfo / KeyPackage do not travel as GroupFrames on the group
            // channel; accept-and-ignore rather than error on an unexpected kind.
            _ => Ok(GroupInbound::Ignored { group_id: gid }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::group::session::build_client;
    use std::collections::BTreeSet;

    const ALICE_THUMB: PubkeyThumbprint = PubkeyThumbprint([0x01; 32]);
    const BOB_THUMB: PubkeyThumbprint = PubkeyThumbprint([0x02; 32]);
    const CAROL_THUMB: PubkeyThumbprint = PubkeyThumbprint([0x03; 32]);
    const GID: [u8; GROUP_ID_LEN] = [0xAB; GROUP_ID_LEN];

    fn sessions_for(thumb: PubkeyThumbprint, seed: [u8; 32]) -> GroupSessions<impl MlsConfig> {
        GroupSessions::new(build_client(&thumb.0, seed).unwrap(), thumb)
    }

    /// The full create → publish-KP → Add → Welcome-join → application flow
    /// across two `GroupSessions`, plus the not-a-member drop. Everything rides
    /// `GroupFrame`s produced/consumed by the manager — no raw MLS handling in
    /// the test.
    #[test]
    fn create_add_join_and_send_over_frames() {
        let mut alice = sessions_for(ALICE_THUMB, [0x11; 32]);
        let mut bob = sessions_for(BOB_THUMB, [0x22; 32]);

        alice.create_group(GID, 1000).unwrap();
        assert!(alice.is_member(&GID));
        assert_eq!(alice.epoch(&GID), Some(0));

        // Bob publishes his KeyPackage; alice collects it and Adds him.
        let bob_kp = MlsMessage::from_bytes(&bob.key_package(1000).unwrap()).unwrap();
        let delta = MembershipDelta {
            to_add: BTreeSet::from([BOB_THUMB]),
            to_remove: BTreeSet::new(),
        };
        let frames = alice
            .apply_membership(&GID, &delta, &BTreeMap::from([(BOB_THUMB, bob_kp)]), 1001)
            .unwrap();
        // One Commit frame + one Welcome frame.
        assert_eq!(
            frames.len(),
            2,
            "add produces a Commit frame and a Welcome frame"
        );
        assert_eq!(alice.epoch(&GID), Some(1));

        // Bob receives the Commit frame first (he is NOT yet a member) → NotAMember,
        // then the Welcome frame → Joined.
        assert_eq!(
            bob.route_inbound(&frames[0], 1001).unwrap(),
            GroupInbound::NotAMember { group_id: GID },
            "the Commit frame reaches bob before he has joined"
        );
        assert_eq!(
            bob.route_inbound(&frames[1], 1001).unwrap(),
            GroupInbound::Joined {
                group_id: GID,
                epoch: 1
            }
        );
        assert!(bob.is_member(&GID));

        // Alice → group application message; bob routes it to a decrypted payload.
        let app = alice.encrypt(&GID, b"situational awareness", b"").unwrap();
        assert_eq!(
            bob.route_inbound(&app, 1002).unwrap(),
            GroupInbound::Application {
                group_id: GID,
                sender: ALICE_THUMB,
                payload: b"situational awareness".to_vec(),
            }
        );

        // A duplicate Welcome for the group bob already joined is ignored (does
        // not reset his caught-up state).
        assert_eq!(
            bob.route_inbound(&frames[1], 1003).unwrap(),
            GroupInbound::Ignored { group_id: GID }
        );
    }

    /// A Remove Commit reaches a *third* member (not the committer, not the
    /// evicted member) as a `MembershipChanged` that advances their epoch — the
    /// convergence path for revocation across the mesh (ADR-0078 §4 ↔ ADR-0075).
    #[test]
    fn route_inbound_commit_advances_a_third_member() {
        let mut alice = sessions_for(ALICE_THUMB, [0x11; 32]);
        let mut bob = sessions_for(BOB_THUMB, [0x22; 32]);
        let mut carol = sessions_for(CAROL_THUMB, [0x33; 32]);

        alice.create_group(GID, 1000).unwrap();
        let bob_kp = MlsMessage::from_bytes(&bob.key_package(1000).unwrap()).unwrap();
        let carol_kp = MlsMessage::from_bytes(&carol.key_package(1000).unwrap()).unwrap();

        // Add bob + carol in one commit; deliver every Welcome frame to both
        // (each joiner finds its own secret; the other reports NotAMember/Joined).
        let add = alice
            .apply_membership(
                &GID,
                &MembershipDelta {
                    to_add: BTreeSet::from([BOB_THUMB, CAROL_THUMB]),
                    to_remove: BTreeSet::new(),
                },
                &BTreeMap::from([(BOB_THUMB, bob_kp), (CAROL_THUMB, carol_kp)]),
                1001,
            )
            .unwrap();
        for frame in add.iter().skip(1) {
            let _ = bob.route_inbound(frame, 1001);
            let _ = carol.route_inbound(frame, 1001);
        }
        assert!(bob.is_member(&GID) && carol.is_member(&GID));
        assert_eq!(carol.epoch(&GID), Some(1));

        // Alice removes bob → a Remove Commit at epoch 2.
        let remove = alice
            .apply_membership(
                &GID,
                &MembershipDelta {
                    to_add: BTreeSet::new(),
                    to_remove: BTreeSet::from([BOB_THUMB]),
                },
                &BTreeMap::new(),
                1002,
            )
            .unwrap();
        assert_eq!(
            remove.len(),
            1,
            "a pure Remove produces just the Commit frame"
        );

        // Carol (still a member) applies the eviction Commit and advances.
        assert_eq!(
            carol.route_inbound(&remove[0], 1003).unwrap(),
            GroupInbound::MembershipChanged {
                group_id: GID,
                epoch: 2
            }
        );
        assert_eq!(carol.epoch(&GID), Some(2));

        // Post-eviction traffic from alice reaches carol but NOT the evicted bob.
        let secret = alice.encrypt(&GID, b"post-eviction", b"").unwrap();
        assert_eq!(
            carol.route_inbound(&secret, 1004).unwrap(),
            GroupInbound::Application {
                group_id: GID,
                sender: ALICE_THUMB,
                payload: b"post-eviction".to_vec(),
            }
        );
        // Bob applies the eviction Commit that removes HIM: the outcome is
        // Evicted and his session is torn down (not a tombstone) — FS/PCS. The
        // reported epoch is the last one bob held (1); a removed member does not
        // advance to the survivors' post-removal epoch (2).
        assert_eq!(
            bob.route_inbound(&remove[0], 1003).unwrap(),
            GroupInbound::Evicted {
                group_id: GID,
                epoch: 1
            }
        );
        assert!(!bob.is_member(&GID), "the evicted member drops the session");
        // Post-eviction traffic is out of bob's reach; with the session gone it
        // resolves to a benign NotAMember, not a decrypt error miscounted as an
        // adversarial route failure.
        assert_eq!(
            bob.route_inbound(&secret, 1004).unwrap(),
            GroupInbound::NotAMember { group_id: GID }
        );
    }

    /// Revoke → reinstate: after an eviction Commit removes this node, a later
    /// re-admission Welcome must re-join the group (not be swallowed by the
    /// Welcome dedup as a "duplicate" for a session that was never torn down).
    /// This is the ADR-0078 §4 admission-driven Add/Remove/re-Add convergence.
    #[test]
    fn re_add_after_eviction_rejoins() {
        let mut alice = sessions_for(ALICE_THUMB, [0x11; 32]);
        let mut bob = sessions_for(BOB_THUMB, [0x22; 32]);

        alice.create_group(GID, 1000).unwrap();

        // Add bob, bob joins.
        let bob_kp = MlsMessage::from_bytes(&bob.key_package(1000).unwrap()).unwrap();
        let add = alice
            .apply_membership(
                &GID,
                &MembershipDelta {
                    to_add: BTreeSet::from([BOB_THUMB]),
                    to_remove: BTreeSet::new(),
                },
                &BTreeMap::from([(BOB_THUMB, bob_kp)]),
                1001,
            )
            .unwrap();
        assert_eq!(
            bob.route_inbound(&add[1], 1001).unwrap(),
            GroupInbound::Joined {
                group_id: GID,
                epoch: 1
            }
        );

        // Alice evicts bob; bob applies it and drops the session.
        let remove = alice
            .apply_membership(
                &GID,
                &MembershipDelta {
                    to_add: BTreeSet::new(),
                    to_remove: BTreeSet::from([BOB_THUMB]),
                },
                &BTreeMap::new(),
                1002,
            )
            .unwrap();
        assert_eq!(
            bob.route_inbound(&remove[0], 1002).unwrap(),
            GroupInbound::Evicted {
                group_id: GID,
                epoch: 1
            }
        );
        assert!(!bob.is_member(&GID));

        // Bob is reinstated: he publishes a fresh KeyPackage, alice re-Adds him,
        // and the re-admission Welcome RE-JOINS him (previously swallowed as a
        // duplicate because the tombstone session was never removed).
        let bob_kp2 = MlsMessage::from_bytes(&bob.key_package(1003).unwrap()).unwrap();
        let re_add = alice
            .apply_membership(
                &GID,
                &MembershipDelta {
                    to_add: BTreeSet::from([BOB_THUMB]),
                    to_remove: BTreeSet::new(),
                },
                &BTreeMap::from([(BOB_THUMB, bob_kp2)]),
                1004,
            )
            .unwrap();
        assert_eq!(
            bob.route_inbound(&re_add[1], 1004).unwrap(),
            GroupInbound::Joined {
                group_id: GID,
                epoch: 3
            },
            "a reinstated member must re-join, not be ignored as a duplicate"
        );
        assert!(bob.is_member(&GID));

        // And bob can decrypt group traffic again at the new epoch.
        let msg = alice.encrypt(&GID, b"welcome back", b"").unwrap();
        assert_eq!(
            bob.route_inbound(&msg, 1005).unwrap(),
            GroupInbound::Application {
                group_id: GID,
                sender: ALICE_THUMB,
                payload: b"welcome back".to_vec(),
            }
        );
    }

    /// Membership/encrypt calls against a `group_id` this node never joined are
    /// discriminated `UnknownGroup` errors, not silent no-ops.
    #[test]
    fn unknown_group_is_a_discriminated_error() {
        let mut alice = sessions_for(ALICE_THUMB, [0x11; 32]);
        assert!(matches!(
            alice.encrypt(&GID, b"x", b""),
            Err(GroupSessionsError::UnknownGroup(g)) if g == GID
        ));
        assert!(matches!(
            alice.apply_membership(&GID, &MembershipDelta::default(), &BTreeMap::new(), 1000),
            Err(GroupSessionsError::UnknownGroup(g)) if g == GID
        ));
    }

    /// Creating a group whose id this node already holds is rejected.
    #[test]
    fn create_group_twice_is_rejected() {
        let mut alice = sessions_for(ALICE_THUMB, [0x11; 32]);
        alice.create_group(GID, 1000).unwrap();
        assert!(matches!(
            alice.create_group(GID, 1000),
            Err(GroupSessionsError::GroupExists(g)) if g == GID
        ));
    }
}

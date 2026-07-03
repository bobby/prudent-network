//! Admission → MLS group-membership policy (M4.3, ADR-0078 §4).
//!
//! The load-bearing binding ADR-0078 §4 makes explicit: MLS group membership is
//! gated by the `group.<hex>.member` admission capability
//! ([`Scope::group_member`](prudent_core::capability::Scope::group_member)). A
//! member belongs in group `<id>` iff its Member-VC's effective capabilities
//! carry that scope; **admission issuance/revocation drives MLS Add/Remove**.
//!
//! This module is the **pure decision layer**: it maps admission state (each
//! currently-admitted member's thumbprint + effective `ScopeSet`) onto the
//! *intended* MLS member set for a group, and computes the Add/Remove
//! [`MembershipDelta`] to converge the *current* MLS roster to it. It carries
//! **no `mls-rs` types** — keeping the capability↔membership binding
//! independently testable and reusable by both the daemon and the cot-gateway.
//!
//! The MLS **mechanism** — turning the delta into TreeKEM Add/Remove Proposals
//! folded into a single Commit, and distributing the resulting Welcome/Commit
//! over [`GroupFrame`](prudent_core::routing::group::GroupFrame) — is the group
//! session manager's job. That plumbing depends on a live group + the runner
//! `GroupFrame` dispatch (still a stub), so it is a deliberate follow-up; this
//! layer is the seam it plugs into.
//!
//! Discipline: **L7** (`MAX_GROUP_MEMBERS` cap on the member set, per ADR-0078
//! §4), **L9** (membership is keyed on the full `PubkeyThumbprint`, never a
//! truncated id — the capability match in
//! [`ScopeSet::authorizes_group`](prudent_core::capability::ScopeSet::authorizes_group)
//! compares the full 32-byte group id), **L11** (discriminated error),
//! **L15** (the group id ties to the MLS leaf + VC subject).

use std::collections::BTreeSet;

use prudent_core::capability::ScopeSet;
use prudent_core::identity::PubkeyThumbprint;
use prudent_core::routing::group::GROUP_ID_LEN;

/// L7 cap on the MLS member set for a single group (ADR-0078 §4 — explicit
/// `MAX_*` on group member-set length). 1024 members is generous for an SA
/// group; larger groups are out of v1 scope.
pub const MAX_GROUP_MEMBERS: usize = 1024;

/// Group-membership policy errors (L11).
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum GroupMembershipError {
    /// The intended member set exceeded [`MAX_GROUP_MEMBERS`] (L7).
    #[error("group has {count} authorized members, exceeds cap {max}", max = MAX_GROUP_MEMBERS)]
    TooManyMembers { count: usize },
}

/// The set of thumbprints authorized for MLS group `group_id`, given the
/// currently-admitted members and their effective capabilities. A member is
/// authorized iff its `ScopeSet` carries `group.<group_id>.member`
/// (ADR-0078 §4). L7-capped at [`MAX_GROUP_MEMBERS`].
///
/// The input iterator is the caller's admitted-member set (e.g. the daemon's
/// `admitted_members` registry, or the verifier's `VerifiedClaim`s). Returns a
/// `BTreeSet` for deterministic ordering (L18-friendly).
pub fn intended_members<'a, I>(
    group_id: &[u8; GROUP_ID_LEN],
    admitted: I,
) -> Result<BTreeSet<PubkeyThumbprint>, GroupMembershipError>
where
    I: IntoIterator<Item = (&'a PubkeyThumbprint, &'a ScopeSet)>,
{
    // Bound the work at the cap DURING iteration, not after: collecting the
    // whole filtered iterator first would let an oversized `admitted` input pay
    // full allocation before `TooManyMembers` fires (the "cap caller-controlled
    // iteration" rule). We stop as soon as one authorized member past the cap
    // appears.
    let mut members: BTreeSet<PubkeyThumbprint> = BTreeSet::new();
    for (thumb, caps) in admitted {
        if !caps.authorizes_group(group_id) {
            continue;
        }
        members.insert(*thumb);
        if members.len() > MAX_GROUP_MEMBERS {
            return Err(GroupMembershipError::TooManyMembers {
                count: members.len(),
            });
        }
    }
    Ok(members)
}

/// The Add/Remove delta to converge the CURRENT MLS member set to the INTENDED
/// set (ADR-0078 §4: "issuance/revocation drives MLS Add/Remove"). The MLS
/// session manager turns `to_add` into Add Proposals and `to_remove` into
/// Remove Proposals, folded into a single Commit so membership and the key
/// schedule advance together (never diverge).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MembershipDelta {
    /// Authorized-now, not-yet-in-group → MLS Add.
    pub to_add: BTreeSet<PubkeyThumbprint>,
    /// In-group-now, no-longer-authorized (VC revoked / capability removed) →
    /// MLS Remove.
    pub to_remove: BTreeSet<PubkeyThumbprint>,
}

impl MembershipDelta {
    /// True if the current roster already matches the intended set.
    pub fn is_empty(&self) -> bool {
        self.to_add.is_empty() && self.to_remove.is_empty()
    }
}

/// Compute the [`MembershipDelta`] from the `current` MLS roster to the
/// `intended` member set.
pub fn membership_delta(
    current: &BTreeSet<PubkeyThumbprint>,
    intended: &BTreeSet<PubkeyThumbprint>,
) -> MembershipDelta {
    MembershipDelta {
        to_add: intended.difference(current).copied().collect(),
        to_remove: current.difference(intended).copied().collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prudent_core::capability::Scope;

    fn thumb(n: u8) -> PubkeyThumbprint {
        PubkeyThumbprint([n; 32])
    }

    fn caps_for_group(group_id: &[u8; GROUP_ID_LEN]) -> ScopeSet {
        ScopeSet::from_vec(vec![
            Scope::admission("mesh.peer").unwrap(),
            Scope::group_member(group_id),
        ])
        .unwrap()
    }

    fn caps_peer_only() -> ScopeSet {
        ScopeSet::from_vec(vec![Scope::admission("mesh.peer").unwrap()]).unwrap()
    }

    #[test]
    fn intended_members_filters_by_capability() {
        let gid = [0x0A; GROUP_ID_LEN];
        let other = [0x0B; GROUP_ID_LEN];
        let (alice, bob, carol) = (thumb(1), thumb(2), thumb(3));
        let alice_caps = caps_for_group(&gid); // in the group
        let bob_caps = caps_peer_only(); // no group cap
        let carol_caps = caps_for_group(&other); // different group

        let admitted = [
            (&alice, &alice_caps),
            (&bob, &bob_caps),
            (&carol, &carol_caps),
        ];
        let members = intended_members(&gid, admitted).unwrap();
        assert_eq!(members, BTreeSet::from([alice]));
    }

    #[test]
    fn membership_delta_adds_new_removes_gone() {
        let (a, b, c) = (thumb(1), thumb(2), thumb(3));
        let current = BTreeSet::from([a, b]);
        let intended = BTreeSet::from([b, c]);
        let delta = membership_delta(&current, &intended);
        assert_eq!(delta.to_add, BTreeSet::from([c]));
        assert_eq!(delta.to_remove, BTreeSet::from([a]));
        assert!(!delta.is_empty());
    }

    #[test]
    fn membership_delta_empty_when_converged() {
        let s = BTreeSet::from([thumb(1), thumb(2)]);
        assert!(membership_delta(&s, &s).is_empty());
    }

    /// Revocation scenario (ADR-0078 §4 ↔ ADR-0075): a member whose VC is
    /// revoked no longer appears in the admitted set, so it drops out of the
    /// intended members, and the delta marks it for MLS Remove.
    #[test]
    fn revocation_drives_remove() {
        let gid = [0x0A; GROUP_ID_LEN];
        let (alice, bob) = (thumb(1), thumb(2));
        let alice_caps = caps_for_group(&gid);
        let bob_caps = caps_for_group(&gid);

        // Both admitted → both intended.
        let before = intended_members(&gid, [(&alice, &alice_caps), (&bob, &bob_caps)]).unwrap();
        assert_eq!(before, BTreeSet::from([alice, bob]));

        // Bob's VC is revoked → he's no longer in the admitted set.
        let after = intended_members(&gid, [(&alice, &alice_caps)]).unwrap();
        let delta = membership_delta(&before, &after);
        assert_eq!(delta.to_remove, BTreeSet::from([bob]));
        assert!(delta.to_add.is_empty());
    }

    #[test]
    fn intended_members_caps_at_max() {
        // A ScopeSet authorizing the group, shared by every synthetic member.
        let gid = [0x0A; GROUP_ID_LEN];
        let caps = caps_for_group(&gid);
        // Build MAX+1 distinct thumbprints (distinct first two bytes).
        let thumbs: Vec<PubkeyThumbprint> = (0..=MAX_GROUP_MEMBERS)
            .map(|i| {
                let mut t = [0u8; 32];
                t[0] = (i & 0xff) as u8;
                t[1] = (i >> 8) as u8;
                PubkeyThumbprint(t)
            })
            .collect();
        let admitted: Vec<(&PubkeyThumbprint, &ScopeSet)> =
            thumbs.iter().map(|t| (t, &caps)).collect();
        let err = intended_members(&gid, admitted).unwrap_err();
        assert_eq!(
            err,
            GroupMembershipError::TooManyMembers {
                count: MAX_GROUP_MEMBERS + 1
            }
        );
    }
}

//! Wire shape of the emitted Yggdrasil peering allowlist
//! (Phase 1C.2 / ADR-0026).
//!
//! The agent emits ONE file per `apply_state` call:
//! `allowed-peers.json` containing the full current allowlist plus
//! a generation timestamp. The operator's deploy script reads this
//! file, merges its `allowed_public_keys` array into
//! `yggdrasil.conf`'s `AllowedPublicKeys` field, and sends `SIGHUP`
//! to the running Yggdrasil daemon.
//!
//! Unlike the Nebula agent there are NO per-member or removal-marker
//! files — Yggdrasil's `AllowedPublicKeys` is a flat list and the
//! current snapshot fully describes the desired state. Revocation
//! propagates as "the pubkey is absent from the next emission."

use serde::{Deserialize, Serialize};

/// One emitted Yggdrasil allowlist snapshot.
///
/// `allowed_public_keys` are lowercase hex strings of the members'
/// Ed25519 verifying keys (Yggdrasil's native format for
/// `AllowedPublicKeys`). The list is sorted deterministically so
/// the file's byte content is stable across runs given the same
/// input.
///
/// `generated_at_ms` lets the operator's deploy script detect stale
/// emissions if the file is older than expected.
///
/// `revoked_at_ms_for_thumbprint` (optional, when at least one
/// revocation surfaced this tick) records the thumbprints + epoch
/// timestamps the agent saw transition active → revoked. Operator
/// dashboards consume this for "who got dropped from the mesh"
/// signal. The thumbprint is the L15 identity, NOT the Ed25519
/// pubkey, so a future tool joining audit logs can reconcile
/// revocations across protocols.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct YggdrasilAllowlist {
    /// Schema version. v=1 is the only shape today.
    pub v: u32,
    /// Wall-clock epoch ms when the allowlist was emitted.
    pub generated_at_ms: u64,
    /// Lowercase-hex Ed25519 public keys, sorted lexicographically.
    pub allowed_public_keys: Vec<String>,
    /// Per-revocation audit records, sorted by thumbprint hex.
    /// Empty when no revocations surfaced this tick.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revoked_this_tick: Vec<RevokedAudit>,
}

/// One revocation audit record.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RevokedAudit {
    /// Lowercase-hex of the revoked member's `subject_pubkey_thumbprint`
    /// (L15 identity).
    pub thumbprint_hex: String,
    /// Wall-clock epoch ms when the revocation was observed.
    pub revoked_at_ms: u64,
}

/// Filename the agent emits. Operator's deploy script reads this.
pub const ALLOWLIST_FILENAME: &str = "allowed-peers.json";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_json_round_trip() {
        let a = YggdrasilAllowlist {
            v: 1,
            generated_at_ms: 1_700_500_000_000,
            allowed_public_keys: vec!["aa".repeat(32), "bb".repeat(32)],
            revoked_this_tick: vec![],
        };
        let json = serde_json::to_string_pretty(&a).expect("encode");
        let back: YggdrasilAllowlist = serde_json::from_str(&json).expect("decode");
        assert_eq!(back, a);
        // The empty revoked vec is omitted from the wire form to keep
        // the steady-state file small.
        assert!(!json.contains("revoked_this_tick"));
    }

    #[test]
    fn allowlist_json_includes_revocations_when_present() {
        let a = YggdrasilAllowlist {
            v: 1,
            generated_at_ms: 1_700_500_000_000,
            allowed_public_keys: vec!["aa".repeat(32)],
            revoked_this_tick: vec![RevokedAudit {
                thumbprint_hex: "cc".repeat(32),
                revoked_at_ms: 1_700_500_000_000,
            }],
        };
        let json = serde_json::to_string(&a).expect("encode");
        assert!(json.contains("revoked_this_tick"));
        let back: YggdrasilAllowlist = serde_json::from_str(&json).expect("decode");
        assert_eq!(back, a);
    }
}

//! Per-member Nebula manifest types — the agent's emission target
//! (Phase 1C.1 / ADR-0025).
//!
//! Each `MemberView` projects to a `NebulaCertManifest` (the
//! authoritative description of what `nebula-cert sign` should mint
//! for the member) and zero or more removal markers
//! (`NebulaRemovalMarker`) on revocation. The operator's deploy
//! script reads these YAML files and calls `nebula-cert sign`
//! (mint). Removal markers express deployment intent; they do not invalidate
//! a client-held certificate (ADR-0104; docs/consumer-enforcement.md).
//!
//! # Why a manifest, not a direct `nebula-cert sign` invocation
//!
//! `nebula-cert sign` is CLI-only; there is no library API. We
//! could shell out from inside the agent, but then the agent owns
//! process lifecycle, error mapping for every flag, and a hard
//! dependency on `nebula-cert` being on `$PATH`. The manifest
//! shape decouples projection from invocation: the agent emits the
//! manifest deterministically (testable with `Vec<u8>` buffers, no
//! external binaries) and the operator's script is a thin shell
//! wrapper around `nebula-cert sign -name $name -groups
//! $(IFS=,;echo "${groups[*]}") -in-pub $pubkey.pub -duration
//! $duration -out-crt $name.crt`.

use prudent_core::identity::PubkeyThumbprint;
use serde::{Deserialize, Serialize};

use super::super::common::hex_lower;

/// One per-member manifest. The agent emits one of these per
/// recognised member on each `apply_state` call. The operator's
/// script is responsible for idempotency (writing only if the
/// content changed; re-invoking `nebula-cert sign` only when
/// inputs changed).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NebulaCertManifest {
    /// Nebula certificate name and issuance inventory subject.
    pub name: String,
    /// Scope required by the pilot inventory.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deployment: Option<String>,
    /// Hex of the underlying VC's UUIDv7. Lets the operator trace a
    /// cert back to its issuance event.
    pub vc_id: String,
    /// Groups the cert should carry. Projected from capability
    /// scopes per ADR-0025 §3.
    pub groups: Vec<String>,
    /// X25519 public-key bytes (the half of the four-key set Nebula
    /// uses for noise IK handshakes), hex-encoded so the operator
    /// can pipe them straight into a `*.pub` file for
    /// `nebula-cert sign -in-pub`.
    pub host_pubkey_x25519_hex: String,
    /// Cert validity in seconds from issuance. Capped per
    /// `ADMISSION.md §10.1` at 7 days; tightened to the VC's own
    /// `valid_until - now` if that's shorter.
    pub duration_secs: u64,
    /// Absolute epoch-ms deadline computed when Prudent projects this manifest.
    /// A delayed signer must still end the certificate by this time.
    pub not_after_ms: u64,
}

/// Emitted alongside the manifest when a member transitions from
/// active → revoked between consecutive `apply_state` calls. The
/// operator must map the member to every still-valid issued certificate
/// fingerprint and deploy receiver-side Nebula blocklists. Deleting a CA-side
/// `*.crt` does not invalidate a retained certificate. This marker does not
/// acknowledge distribution, reload or effective traffic denial (ADR-0104).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NebulaRemovalMarker {
    /// The inventory subject used in the revoked member's certificates.
    pub name: String,
    /// Scope required by the pilot inventory.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deployment: Option<String>,
    /// Wall-clock time (epoch ms) the revocation was observed.
    pub revoked_at_ms: u64,
}

impl NebulaCertManifest {
    /// Lowercase hexadecimal inventory subject with a `.yaml` extension.
    pub fn filename(&self) -> String {
        format!("{}.yaml", self.name)
    }
}

impl NebulaRemovalMarker {
    /// Filename slug for the removal marker.
    pub fn filename(&self) -> String {
        format!("{}.revoked.yaml", self.name)
    }

    pub fn for_thumbprint(thumbprint: &PubkeyThumbprint, now_ms: u64) -> Self {
        Self {
            name: thumbprint_to_hex(thumbprint),
            deployment: None,
            revoked_at_ms: now_ms,
        }
    }
}

/// Lowercase hex of an unscoped 32-byte thumbprint. Delegates to
/// the shared [`super::super::common::hex_lower`] so the encoding is
/// byte-identical across every Phase 1C agent.
pub fn thumbprint_to_hex(thumbprint: &PubkeyThumbprint) -> String {
    hex_lower(&thumbprint.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_yaml_round_trip() {
        let m = NebulaCertManifest {
            name: "aabbccdd".repeat(8),
            deployment: Some("21".repeat(32)),
            vc_id: "f0f0f0f0".to_string(),
            groups: vec!["peers".to_string(), "gateways".to_string()],
            host_pubkey_x25519_hex: "11".repeat(32),
            duration_secs: 7 * 86_400,
            not_after_ms: 1_701_104_800_000,
        };
        let yaml = serde_saphyr::to_string(&m).expect("encode");
        let back: NebulaCertManifest = serde_saphyr::from_str(&yaml).expect("decode");
        assert_eq!(back, m);
    }

    #[test]
    fn removal_marker_yaml_round_trip() {
        let r = NebulaRemovalMarker {
            name: "abcd".repeat(16),
            deployment: Some("21".repeat(32)),
            revoked_at_ms: 1_700_500_000_000,
        };
        let yaml = serde_saphyr::to_string(&r).expect("encode");
        let back: NebulaRemovalMarker = serde_saphyr::from_str(&yaml).expect("decode");
        assert_eq!(back, r);
    }

    #[test]
    fn thumbprint_hex_is_lowercase_64_chars() {
        let t = PubkeyThumbprint([0xFE; 32]);
        let h = thumbprint_to_hex(&t);
        assert_eq!(h.len(), 64);
        assert_eq!(h, "fe".repeat(32));
    }
}

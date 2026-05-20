//! Capability Delta Credential (`ADMISSION.md §11`).
//!
//! Augments or restricts an existing VC's scope without re-issuance.
//! Verifiers union the original VC's scope with active deltas before
//! evaluating. ADMISSION.md leaves the wire-format under-specified;
//! the shape here follows the credential pattern with delta-specific
//! `added_capabilities` / `removed_capabilities` fields.

use alloc::string::ToString;
use alloc::vec::Vec;

use dcbor::{Map, CBOR};
use sha2::{Digest, Sha256};

use super::member_vc::decode_inclusion_proof;
use super::{
    extract_bytes16, extract_protocol_version, extract_scope_set, extract_string_capped,
    extract_u64, insert_bytes, scope_set_strings, CredentialError, DidUri, InclusionProof,
    MAX_DID_URI_LEN,
};
use crate::capability::ScopeSet;
use crate::codec::cose::HybridEnvelope44;
use crate::crypto::hybrid::HybridSignature44;

/// Capability Delta per `ADMISSION.md §11`.
///
/// References a base VC by `vc_id_ref`; carries scope diffs that the
/// verifier applies on top of the base credential's `capabilities`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapabilityDelta {
    /// UUIDv7 identifying this delta.
    pub delta_id: [u8; 16],
    /// UUIDv7 of the base VC this delta modifies.
    pub vc_id_ref: [u8; 16],
    /// Scopes added to the base VC's set.
    pub added_capabilities: ScopeSet,
    /// Scopes removed from the base VC's set.
    pub removed_capabilities: ScopeSet,
    /// Validity window (independent of the base VC's window).
    pub valid_from: u64,
    pub valid_until: u64,
    /// Issuing Site's DID.
    pub issuer: DidUri,
    /// Rekor v2 inclusion proof.
    pub transparency_proof: InclusionProof,
}

impl CapabilityDelta {
    pub fn encode_payload(&self) -> Vec<u8> {
        let cbor: CBOR = self.to_map().into();
        cbor.to_cbor_data()
    }

    pub fn encode_to_envelope(&self, signature: HybridSignature44) -> HybridEnvelope44 {
        HybridEnvelope44 {
            payload: self.encode_payload(),
            signature,
        }
    }

    pub fn decode_from_envelope(env: &HybridEnvelope44) -> Result<Self, CredentialError> {
        Self::decode_payload(&env.payload)
    }

    pub fn decode_payload(payload: &[u8]) -> Result<Self, CredentialError> {
        let map = super::open_map(payload)?;
        extract_protocol_version(&map, 1)?;

        let delta_id = extract_bytes16(&map, "delta_id")?;
        let vc_id_ref = extract_bytes16(&map, "vc_id_ref")?;
        let added_capabilities = extract_scope_set(&map, "added_capabilities")?;
        let removed_capabilities = extract_scope_set(&map, "removed_capabilities")?;
        let valid_from = extract_u64(&map, "valid_from")?;
        let valid_until = extract_u64(&map, "valid_until")?;
        let issuer = DidUri::new(extract_string_capped(&map, "issuer", MAX_DID_URI_LEN)?)?;
        let transparency_proof = decode_inclusion_proof(&map)?;

        Ok(Self {
            delta_id,
            vc_id_ref,
            added_capabilities,
            removed_capabilities,
            valid_from,
            valid_until,
            issuer,
            transparency_proof,
        })
    }

    fn to_map(&self) -> Map {
        let mut map = Map::new();
        map.insert("v", 1u64);
        insert_bytes(&mut map, "delta_id", &self.delta_id);
        insert_bytes(&mut map, "vc_id_ref", &self.vc_id_ref);
        map.insert(
            "added_capabilities",
            scope_set_strings(&self.added_capabilities),
        );
        map.insert(
            "removed_capabilities",
            scope_set_strings(&self.removed_capabilities),
        );
        map.insert("valid_from", self.valid_from);
        map.insert("valid_until", self.valid_until);
        map.insert("issuer", self.issuer.as_str().to_string());

        let mut tp_map = Map::new();
        insert_bytes(&mut tp_map, "log_id", &self.transparency_proof.log_id);
        tp_map.insert("log_index", self.transparency_proof.log_index);
        let path_bytes: Vec<dcbor::ByteString> = self
            .transparency_proof
            .merkle_path
            .iter()
            .map(|h| dcbor::ByteString::from(h.as_slice()))
            .collect();
        tp_map.insert("merkle_path", path_bytes);
        let mut sth_map = Map::new();
        sth_map.insert("tree_size", self.transparency_proof.sth_ref.tree_size);
        insert_bytes(
            &mut sth_map,
            "root_hash",
            &self.transparency_proof.sth_ref.root_hash,
        );
        sth_map.insert("timestamp", self.transparency_proof.sth_ref.timestamp);
        insert_bytes(&mut sth_map, "sig", &self.transparency_proof.sth_ref.sig);
        tp_map.insert("sth_ref", sth_map);
        map.insert("transparency_proof", tp_map);

        map
    }
}

// --- L25 domain-separated signing input (ADR-0033) --------------------

/// Domain tag for the [`CapabilityDelta`] hybrid-signature input.
pub const CAPABILITY_DELTA_DOMAIN_TAG: &[u8] = b"prudent-capability-delta-v1\0";

/// Compute the canonical 32-byte SHA-256 digest the issuing Site's
/// hybrid root key signs for a [`CapabilityDelta`] per ADR-0033.
///
/// `CAPABILITY_DELTA_DOMAIN_TAG ‖ len_be(canonical_payload) ‖ canonical_payload`.
pub fn capability_delta_signing_input(canonical_payload: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(CAPABILITY_DELTA_DOMAIN_TAG);
    h.update((canonical_payload.len() as u32).to_be_bytes());
    h.update(canonical_payload);
    let out = h.finalize();
    let mut a = [0u8; 32];
    a.copy_from_slice(&out);
    a
}

/// Maximum number of Capability Deltas [`apply_deltas`] will process
/// in a single call. L7 cap on caller-controlled iteration cost.
/// Mirrors the verifier engine's `MAX_PRESENTED_DELTAS`. Callers
/// presenting more than this many Deltas should pre-filter and
/// truncate; this function silently clamps to the cap in release
/// builds and panics in debug builds to surface the misuse.
pub const MAX_DELTAS_PER_APPLY: usize = 32;

/// Apply a sequence of Capability Deltas to a base scope set per
/// `ADMISSION.md §11` Phase 1B semantics.
///
/// The formula is `effective = (base ∪ added) \ removed`, applied
/// per Delta in `valid_from` ascending order so a Delta that re-adds
/// a scope a previous Delta removed wins (and vice versa). The
/// caller is responsible for pre-filtering Deltas to ones that:
///
/// - Have `delta.vc_id_ref == base_vc_id` (the Delta targets THIS VC)
/// - Have `delta.issuer == base_issuer` (only the issuing Site may
///   modify scope it granted — Phase 1B discipline)
/// - Are temporally valid (`valid_from ≤ now ≤ valid_until`)
/// - Have their hybrid signatures already verified against the
///   issuer's pubkeys (the verifier engine does this before passing
///   the typed `CapabilityDelta` here)
/// - Are not themselves revoked
///
/// Sorting is stable on equal `valid_from` so two Deltas issued at
/// the same instant resolve deterministically by their input order.
///
/// # L7 cap
///
/// The input slice is clamped to [`MAX_DELTAS_PER_APPLY`] entries
/// (taking the first `N` after sort). In debug builds, an oversize
/// slice triggers a `debug_assert!` so misuse is loud during
/// development. The verifier engine pre-caps `VerifierInput::active_deltas`
/// at the same value, so production callers using the engine never
/// hit the clamp; the cap exists to keep this primitive defensible
/// against any future external caller.
pub fn apply_deltas(base: &ScopeSet, deltas: &[CapabilityDelta]) -> ScopeSet {
    debug_assert!(
        deltas.len() <= MAX_DELTAS_PER_APPLY,
        "apply_deltas called with {} > MAX_DELTAS_PER_APPLY ({}); pre-cap caller-controlled input",
        deltas.len(),
        MAX_DELTAS_PER_APPLY,
    );
    let mut sorted: Vec<&CapabilityDelta> = deltas.iter().collect();
    sorted.sort_by_key(|d| d.valid_from);
    sorted.truncate(MAX_DELTAS_PER_APPLY);
    let mut effective = base.clone();
    for d in sorted {
        effective = effective.union(&d.added_capabilities);
        effective = effective.difference(&d.removed_capabilities);
    }
    effective
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credentials::SthRef;

    fn sample_delta() -> CapabilityDelta {
        CapabilityDelta {
            delta_id: [0xCC; 16],
            vc_id_ref: [0xAA; 16],
            added_capabilities: ScopeSet::from_strings(["service.host"]).unwrap(),
            removed_capabilities: ScopeSet::from_strings(["audit.read"]).unwrap(),
            valid_from: 1_700_000_000_000,
            valid_until: 1_700_000_000_000 + 30 * 24 * 60 * 60 * 1000,
            issuer: DidUri::new("did:web:site.example").unwrap(),
            transparency_proof: InclusionProof {
                log_id: [0x11; 32],
                log_index: 100,
                merkle_path: vec![[0x22; 32]],
                sth_ref: SthRef {
                    tree_size: 500,
                    root_hash: [0x33; 32],
                    timestamp: 1_700_000_100_000,
                    sig: vec![0x44; 64],
                },
            },
        }
    }

    #[test]
    fn round_trip() {
        let d = sample_delta();
        let bytes = d.encode_payload();
        let decoded = CapabilityDelta::decode_payload(&bytes).expect("decode");
        assert_eq!(decoded, d);
    }

    fn delta_with(valid_from: u64, added: &[&str], removed: &[&str]) -> CapabilityDelta {
        CapabilityDelta {
            added_capabilities: ScopeSet::from_strings(added.iter().copied()).unwrap(),
            removed_capabilities: ScopeSet::from_strings(removed.iter().copied()).unwrap(),
            valid_from,
            ..sample_delta()
        }
    }

    #[test]
    fn apply_deltas_empty_returns_base() {
        let base = ScopeSet::from_strings(["mesh.peer", "audit.read"]).unwrap();
        let effective = apply_deltas(&base, &[]);
        assert_eq!(effective, base);
    }

    #[test]
    fn apply_deltas_pure_add() {
        let base = ScopeSet::from_strings(["mesh.peer"]).unwrap();
        let d = delta_with(1_000, &["audit.read", "service.host"], &[]);
        let effective = apply_deltas(&base, &[d]);
        assert!(effective.contains(&"mesh.peer".parse().unwrap()));
        assert!(effective.contains(&"audit.read".parse().unwrap()));
        assert!(effective.contains(&"service.host".parse().unwrap()));
    }

    #[test]
    fn apply_deltas_pure_remove() {
        let base = ScopeSet::from_strings(["mesh.peer", "audit.read"]).unwrap();
        let d = delta_with(1_000, &[], &["audit.read"]);
        let effective = apply_deltas(&base, &[d]);
        assert!(effective.contains(&"mesh.peer".parse().unwrap()));
        assert!(!effective.contains(&"audit.read".parse().unwrap()));
    }

    #[test]
    fn apply_deltas_add_then_remove_in_same_delta_resolves_to_removed() {
        // Spec discipline: order is add-then-remove within a single
        // Delta, so a scope appearing in BOTH added and removed
        // resolves to removed.
        let base = ScopeSet::from_strings(["mesh.peer"]).unwrap();
        let d = delta_with(1_000, &["admin.site"], &["admin.site"]);
        let effective = apply_deltas(&base, &[d]);
        assert!(!effective.contains(&"admin.site".parse().unwrap()));
    }

    #[test]
    fn apply_deltas_later_delta_wins_over_earlier() {
        // Sorted by valid_from; later Delta is applied last.
        let base = ScopeSet::from_strings(["mesh.peer"]).unwrap();
        let earlier = delta_with(1_000, &["admin.site"], &[]);
        let later = delta_with(2_000, &[], &["admin.site"]);
        let effective = apply_deltas(&base, &[earlier, later]);
        assert!(!effective.contains(&"admin.site".parse().unwrap()));

        // Reverse order in the input: result is the same (sort is
        // deterministic by valid_from, not input order).
        let earlier = delta_with(1_000, &["admin.site"], &[]);
        let later = delta_with(2_000, &[], &["admin.site"]);
        let effective = apply_deltas(&base, &[later, earlier]);
        assert!(!effective.contains(&"admin.site".parse().unwrap()));
    }

    #[test]
    fn apply_deltas_input_order_breaks_ties_on_equal_valid_from() {
        // When two Deltas share valid_from, the input order is the
        // tiebreak (Rust's sort is stable on equal keys).
        let base = ScopeSet::from_strings(["mesh.peer"]).unwrap();
        let a = delta_with(1_000, &["admin.site"], &[]);
        let b = delta_with(1_000, &[], &["admin.site"]);
        // Input [a, b] → a applied first (adds), then b (removes).
        let effective = apply_deltas(&base, &[a.clone(), b.clone()]);
        assert!(!effective.contains(&"admin.site".parse().unwrap()));
        // Input [b, a] → b applied first (removes nothing yet), then
        // a (adds).
        let effective = apply_deltas(&base, &[b, a]);
        assert!(effective.contains(&"admin.site".parse().unwrap()));
    }

    #[test]
    fn l25_domain_tag_is_load_bearing() {
        // ADR-0033 regression guard for CapabilityDelta.
        use crate::crypto::hybrid::{sign_hybrid_44, verify_hybrid_44};
        use crate::identity::derive_keyset_from_seed;
        let (ks, sks) = derive_keyset_from_seed([0x7A; 32]);
        let delta = sample_delta();
        let payload = delta.encode_payload();
        let digest = capability_delta_signing_input(&payload);
        let bare_sig = sign_hybrid_44(&sks.ed25519, &sks.mldsa, &payload);
        let domain_sig = sign_hybrid_44(&sks.ed25519, &sks.mldsa, &digest);
        assert!(verify_hybrid_44(&ks.ed25519, &ks.mldsa, &digest, &bare_sig).is_err());
        assert!(verify_hybrid_44(&ks.ed25519, &ks.mldsa, &payload, &domain_sig).is_err());
        verify_hybrid_44(&ks.ed25519, &ks.mldsa, &digest, &domain_sig)
            .expect("matched pair verifies");
    }
}

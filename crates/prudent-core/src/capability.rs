//! Capability scope grammar (ADMISSION.md §11).
//!
//! Two scope shapes per the spec:
//!
//! - **Admission-layer scopes** — lowercase dot-separated identifiers
//!   in an implicit namespace: `mesh.peer`, `admin.site`, `audit.read`.
//! - **Site-namespaced scopes** — `site:example.com/scope-name` — opaque
//!   to the admission-layer protocol; only the issuing Site interprets
//!   them.
//!
//! On the wire a scope is a single CBOR text string. Verifiers do
//! exact string matching; hierarchical semantics (e.g., `admin`
//! implies `admin.site`) are NOT defined at the protocol layer.
//!
//! # Why this lives in `prudent-core`
//!
//! The verifier (Phase 1A.5, `prudent-admission::verifier`) needs
//! [`ScopeSet::is_subset_of`] for L8 enforcement at every X-Site TC
//! chain hop. The credential wire types (Phase 1A.1, `credentials::*`)
//! carry `ScopeSet` fields. Both live in or consume `prudent-core`, so
//! the scope grammar lives here, available unconditionally regardless
//! of the `crypto` feature.
//!
//! # L7 size cap
//!
//! [`MAX_SCOPE_LEN`] caps an individual scope string at 256 bytes;
//! [`MAX_SCOPES_PER_SET`] caps a `ScopeSet` at 64 entries. Both are
//! enforced at decode time per L7. The defaults are sized to fit
//! realistic capability vocabularies (~12 admission-layer scopes in
//! `ADMISSION.md §11` v1; site-namespaced scopes are expected to be
//! similarly bounded per-Site).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use core::str::FromStr;

use thiserror::Error;

/// Length in bytes of an MLS group id (ADR-0078). Defined locally rather than
/// imported from `crate::routing::group` because `capability` is part of the
/// crypto-free parser surface (L22 — usable with `--no-default-features`),
/// whereas `routing` is `crypto`-gated. A crypto-gated test asserts the two
/// stay equal so the value can never silently drift.
const GROUP_ID_LEN: usize = 32;

/// Maximum length in bytes of a single scope string. L7.
pub const MAX_SCOPE_LEN: usize = 256;
/// Maximum number of scopes in a single [`ScopeSet`]. L7.
pub const MAX_SCOPES_PER_SET: usize = 64;

/// A capability scope per `ADMISSION.md §11`.
#[derive(Clone, Debug, Eq, PartialEq, Hash, PartialOrd, Ord)]
pub enum Scope {
    /// Admission-layer scope: lowercase dot-separated identifier in the
    /// implicit admission namespace. E.g., `mesh.peer`, `admin.site`,
    /// `audit.read`.
    Admission(String),
    /// Site-namespaced scope: `site:<domain>/<name>`. Opaque to the
    /// admission-layer protocol; only the issuing Site interprets it.
    Site { domain: String, name: String },
}

/// Errors returned when parsing a scope string.
#[derive(Debug, Error, Eq, PartialEq)]
pub enum ScopeError {
    /// Scope string was empty.
    #[error("scope is empty")]
    Empty,
    /// Scope exceeded [`MAX_SCOPE_LEN`] bytes (L7).
    #[error("scope exceeds {MAX_SCOPE_LEN} bytes: {0} bytes")]
    TooLong(usize),
    /// Admission-layer scope contained invalid characters. Permitted:
    /// lowercase ASCII letters, digits, dots, hyphens, underscores.
    #[error("admission scope contains invalid character at position {0}")]
    InvalidAdmissionChar(usize),
    /// Site-namespaced scope was malformed (missing domain, missing
    /// `/`, etc.).
    #[error("site-namespaced scope malformed: {0}")]
    MalformedSiteScope(&'static str),
}

impl Scope {
    /// Construct an admission-layer scope. Validates that every character
    /// is a lowercase ASCII letter, digit, dot, hyphen, or underscore.
    pub fn admission(s: impl Into<String>) -> Result<Self, ScopeError> {
        let s = s.into();
        validate_admission(&s)?;
        Ok(Self::Admission(s))
    }

    /// Construct a site-namespaced scope from `(domain, name)`.
    pub fn site(domain: impl Into<String>, name: impl Into<String>) -> Result<Self, ScopeError> {
        let domain = domain.into();
        let name = name.into();
        if domain.is_empty() {
            return Err(ScopeError::MalformedSiteScope("empty domain"));
        }
        if name.is_empty() {
            return Err(ScopeError::MalformedSiteScope("empty name"));
        }
        // Belt-and-suspenders length cap on the assembled string.
        let assembled_len = "site:".len() + domain.len() + 1 + name.len();
        if assembled_len > MAX_SCOPE_LEN {
            return Err(ScopeError::TooLong(assembled_len));
        }
        Ok(Self::Site { domain, name })
    }

    /// Render the scope as the canonical wire-string. Inverse of
    /// [`FromStr`].
    pub fn as_string(&self) -> String {
        match self {
            Scope::Admission(s) => s.clone(),
            Scope::Site { domain, name } => format!("site:{domain}/{name}"),
        }
    }

    /// Construct the `group.<hex>.member` admission scope that gates MLS
    /// group membership for `group_id` (ADR-0078 §4 — the load-bearing
    /// group-membership ↔ capability ↔ MLS-leaf binding). The 32-byte group
    /// id is **lowercase-hex-encoded** (64 chars); the assembled scope
    /// `group.<64-hex>.member` is 77 bytes (well under [`MAX_SCOPE_LEN`]) and
    /// every character is a valid admission-scope char, so construction is
    /// infallible. This exact string format is the cross-implementation
    /// contract — a verifier in the Go second implementation MUST produce
    /// byte-identical scope strings for the binding to hold.
    pub fn group_member(group_id: &[u8; GROUP_ID_LEN]) -> Scope {
        Scope::Admission(format!(
            "{GROUP_MEMBER_PREFIX}{}{GROUP_MEMBER_SUFFIX}",
            to_hex_lower(group_id)
        ))
    }

    /// If this scope is a well-formed `group.<hex>.member` membership scope,
    /// return the 32-byte group id it authorizes. Inverse of
    /// [`group_member`](Self::group_member). Returns `None` for any other
    /// scope, including malformed group scopes — wrong hex length, non-hex
    /// characters, an empty id, or a Site-namespaced scope. No truncated /
    /// partial match: the hex must decode to exactly 32 bytes
    /// (L9 — never authorize on a partial identifier).
    pub fn as_group_member(&self) -> Option<[u8; GROUP_ID_LEN]> {
        let s = match self {
            Scope::Admission(s) => s,
            Scope::Site { .. } => return None,
        };
        let hex_part = s
            .strip_prefix(GROUP_MEMBER_PREFIX)?
            .strip_suffix(GROUP_MEMBER_SUFFIX)?;
        from_hex_exact(hex_part)
    }
}

/// Prefix of the `group.<hex>.member` membership-scope string (ADR-0078 §4).
const GROUP_MEMBER_PREFIX: &str = "group.";
/// Suffix of the `group.<hex>.member` membership-scope string.
const GROUP_MEMBER_SUFFIX: &str = ".member";

/// Lowercase-hex encode (hand-rolled: `hex` is a dev-dependency only, and the
/// admission-scope alphabet is lowercase-only).
fn to_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// Decode exactly [`GROUP_ID_LEN`] bytes of **lowercase** hex, or `None`.
/// Rejects wrong length (L9 — no partial ids), uppercase, and non-hex chars.
fn from_hex_exact(s: &str) -> Option<[u8; GROUP_ID_LEN]> {
    if s.len() != GROUP_ID_LEN * 2 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = [0u8; GROUP_ID_LEN];
    for (i, out_byte) in out.iter_mut().enumerate() {
        let hi = hex_val(bytes[i * 2])?;
        let lo = hex_val(bytes[i * 2 + 1])?;
        *out_byte = (hi << 4) | lo;
    }
    Some(out)
}

/// Value of a single **lowercase** hex digit, or `None`. Uppercase is
/// rejected: admission scopes are lowercase-only and
/// [`Scope::group_member`] emits lowercase, so accepting uppercase would let
/// two distinct scope strings map to the same group id.
fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Scope::Admission(s) => f.write_str(s),
            Scope::Site { domain, name } => write!(f, "site:{domain}/{name}"),
        }
    }
}

impl FromStr for Scope {
    type Err = ScopeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.is_empty() {
            return Err(ScopeError::Empty);
        }
        if s.len() > MAX_SCOPE_LEN {
            return Err(ScopeError::TooLong(s.len()));
        }
        if let Some(rest) = s.strip_prefix("site:") {
            let (domain, name) = rest
                .split_once('/')
                .ok_or(ScopeError::MalformedSiteScope("missing '/' separator"))?;
            return Scope::site(domain, name);
        }
        validate_admission(s)?;
        Ok(Scope::Admission(s.to_string()))
    }
}

fn is_valid_admission_char(c: char) -> bool {
    // Lowercase ASCII letters + digits + dots + hyphens + underscores.
    matches!(c, 'a'..='z' | '0'..='9' | '.' | '-' | '_')
}

fn validate_admission(s: &str) -> Result<(), ScopeError> {
    if let Some((i, _)) = s.char_indices().find(|(_, c)| !is_valid_admission_char(*c)) {
        return Err(ScopeError::InvalidAdmissionChar(i));
    }
    Ok(())
}

/// Errors returned when constructing or operating on a [`ScopeSet`].
#[derive(Debug, Error, Eq, PartialEq)]
pub enum ScopeSetError {
    /// Set exceeded [`MAX_SCOPES_PER_SET`] entries (L7).
    #[error("scope set exceeds {MAX_SCOPES_PER_SET} entries: {0} entries")]
    TooMany(usize),
    /// One of the contained scopes failed to parse.
    #[error("invalid scope at position {position}: {source}")]
    InvalidScope { position: usize, source: ScopeError },
}

/// A set of capability scopes. Internally `Vec<Scope>` (NOT a `HashSet`
/// — wire encoding is a CBOR array, order matters for the canonical
/// deterministic encoding under dCBOR).
///
/// Per `ADMISSION.md §11` the wire-format is a flat array; the
/// verifier does exact string matching.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScopeSet {
    scopes: Vec<Scope>,
}

impl ScopeSet {
    /// Empty scope set.
    pub fn new() -> Self {
        Self { scopes: Vec::new() }
    }

    /// Construct from a vector of pre-parsed scopes. Enforces the L7
    /// count cap.
    pub fn from_vec(scopes: Vec<Scope>) -> Result<Self, ScopeSetError> {
        if scopes.len() > MAX_SCOPES_PER_SET {
            return Err(ScopeSetError::TooMany(scopes.len()));
        }
        Ok(Self { scopes })
    }

    /// Parse from a vector of strings. Convenience helper for
    /// `ADMISSION.md §11`-shaped inputs.
    pub fn from_strings<I, S>(iter: I) -> Result<Self, ScopeSetError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut scopes = Vec::new();
        for (position, raw) in iter.into_iter().enumerate() {
            let scope = Scope::from_str(raw.as_ref())
                .map_err(|source| ScopeSetError::InvalidScope { position, source })?;
            scopes.push(scope);
            if scopes.len() > MAX_SCOPES_PER_SET {
                return Err(ScopeSetError::TooMany(scopes.len()));
            }
        }
        Ok(Self { scopes })
    }

    /// Borrow the underlying slice.
    pub fn as_slice(&self) -> &[Scope] {
        &self.scopes
    }

    /// Number of scopes.
    pub fn len(&self) -> usize {
        self.scopes.len()
    }

    /// True if the set is empty.
    pub fn is_empty(&self) -> bool {
        self.scopes.is_empty()
    }

    /// True if `scope` is present.
    pub fn contains(&self, scope: &Scope) -> bool {
        self.scopes.iter().any(|s| s == scope)
    }

    /// True if this set authorizes MLS membership in `group_id` (ADR-0078
    /// §4) — i.e., it contains the `group.<hex>.member` scope for that id.
    /// The comparison is over the full 32-byte id (L9 — no truncated match).
    pub fn authorizes_group(&self, group_id: &[u8; GROUP_ID_LEN]) -> bool {
        self.scopes
            .iter()
            .any(|s| s.as_group_member().as_ref() == Some(group_id))
    }

    /// Every group id this set authorizes membership in (ADR-0078 §4). Order
    /// follows the set's scope order. The MLS membership manager uses this to
    /// map an admitted member's effective capabilities to the groups it
    /// belongs in; a well-formed VC carries each membership scope at most
    /// once, so no deduplication is performed.
    pub fn authorized_group_ids(&self) -> Vec<[u8; GROUP_ID_LEN]> {
        self.scopes
            .iter()
            .filter_map(|s| s.as_group_member())
            .collect()
    }

    /// **L8 enforcement primitive.** Returns true if every scope in
    /// `self` is also present in `parent`. The verifier calls this at
    /// each X-Site Trust Credential chain hop to enforce "authority
    /// chain ⊆ parent capability" per lesson L8 — a TC's recognised
    /// capabilities must be a subset of the issuing Site's own
    /// capabilities at that chain link.
    pub fn is_subset_of(&self, parent: &ScopeSet) -> bool {
        self.scopes.iter().all(|s| parent.contains(s))
    }

    /// Union of two scope sets. Used for the capability-delta
    /// resolution path: VC capabilities ∪ active deltas.
    pub fn union(&self, other: &ScopeSet) -> Self {
        let mut out = self.scopes.clone();
        for s in &other.scopes {
            if !out.contains(s) {
                out.push(s.clone());
            }
        }
        Self { scopes: out }
    }

    /// Intersection of two scope sets. Used by the verifier when a
    /// credential is admitted via an X-Site TC chain: the effective
    /// capabilities are `chain_caps ∩ vc_caps` (a credential cannot
    /// grant more than the chain recognises, AND a chain cannot
    /// grant capabilities the credential didn't claim).
    ///
    /// Both inputs satisfy the L7 cap (≤ `MAX_SCOPES_PER_SET`); the
    /// intersection cannot exceed either, so it is also valid by
    /// construction — no allocation-from-strings round trip needed.
    pub fn intersect(&self, other: &ScopeSet) -> Self {
        let scopes = self
            .scopes
            .iter()
            .filter(|s| other.contains(s))
            .cloned()
            .collect();
        Self { scopes }
    }

    /// Set difference: scopes in `self` that are NOT in `other`. Used
    /// by [`crate::credentials::capability_delta::apply_deltas`] to
    /// implement the Phase 1B Capability Delta semantics
    /// `(base ∪ added) \ removed`.
    ///
    /// Both inputs satisfy the L7 cap; the difference cannot exceed
    /// `self`, so no allocation-from-strings round trip is needed.
    pub fn difference(&self, other: &ScopeSet) -> Self {
        let scopes = self
            .scopes
            .iter()
            .filter(|s| !other.contains(s))
            .cloned()
            .collect();
        Self { scopes }
    }
}

impl Default for ScopeSet {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admission_scope_roundtrips() {
        let s: Scope = "mesh.peer".parse().expect("valid");
        assert_eq!(s, Scope::Admission("mesh.peer".into()));
        assert_eq!(s.to_string(), "mesh.peer");
    }

    #[test]
    fn site_scope_roundtrips() {
        let s: Scope = "site:example.com/admin".parse().expect("valid");
        assert_eq!(
            s,
            Scope::Site {
                domain: "example.com".into(),
                name: "admin".into()
            }
        );
        assert_eq!(s.to_string(), "site:example.com/admin");
    }

    #[test]
    fn empty_scope_rejected() {
        assert_eq!("".parse::<Scope>(), Err(ScopeError::Empty));
    }

    #[test]
    fn oversize_scope_rejected() {
        let huge = "a".repeat(MAX_SCOPE_LEN + 1);
        assert_eq!(
            huge.parse::<Scope>(),
            Err(ScopeError::TooLong(MAX_SCOPE_LEN + 1))
        );
    }

    #[test]
    fn uppercase_admission_rejected() {
        // L11 visibility: bad input gets a discriminated error variant,
        // not silent coercion.
        let err = "Mesh.Peer".parse::<Scope>().unwrap_err();
        assert!(matches!(err, ScopeError::InvalidAdmissionChar(0)));
    }

    #[test]
    fn site_scope_missing_slash_rejected() {
        let err = "site:example.com".parse::<Scope>().unwrap_err();
        assert!(matches!(err, ScopeError::MalformedSiteScope(_)));
    }

    #[test]
    fn scope_set_subset_admin_chain() {
        // The L8 archetype: issuer recognises {mesh.peer, audit.read};
        // a downstream subject scope of {audit.read} is a valid subset.
        let parent = ScopeSet::from_strings(["mesh.peer", "audit.read"]).unwrap();
        let child = ScopeSet::from_strings(["audit.read"]).unwrap();
        assert!(child.is_subset_of(&parent));
    }

    #[test]
    fn scope_set_not_subset_when_extra_present() {
        let parent = ScopeSet::from_strings(["mesh.peer", "audit.read"]).unwrap();
        let child = ScopeSet::from_strings(["audit.read", "admin.site"]).unwrap();
        assert!(!child.is_subset_of(&parent));
    }

    #[test]
    fn scope_set_oversize_rejected() {
        let many: Vec<String> = (0..=MAX_SCOPES_PER_SET)
            .map(|i| format!("scope.{i}"))
            .collect();
        let err = ScopeSet::from_strings(many.iter().map(|s| s.as_str())).unwrap_err();
        assert!(matches!(err, ScopeSetError::TooMany(_)));
    }

    #[test]
    fn scope_set_union_dedups() {
        let a = ScopeSet::from_strings(["mesh.peer", "audit.read"]).unwrap();
        let b = ScopeSet::from_strings(["audit.read", "admin.site"]).unwrap();
        let u = a.union(&b);
        assert_eq!(u.len(), 3);
        assert!(u.contains(&"mesh.peer".parse().unwrap()));
        assert!(u.contains(&"audit.read".parse().unwrap()));
        assert!(u.contains(&"admin.site".parse().unwrap()));
    }

    #[test]
    fn empty_set_is_subset_of_anything() {
        let empty = ScopeSet::new();
        let any = ScopeSet::from_strings(["mesh.peer"]).unwrap();
        assert!(empty.is_subset_of(&any));
        assert!(empty.is_subset_of(&ScopeSet::new()));
    }

    #[test]
    fn scope_set_intersect_keeps_common_elements_only() {
        let a = ScopeSet::from_strings(["mesh.peer", "audit.read", "service.host"]).unwrap();
        let b = ScopeSet::from_strings(["audit.read", "admin.site", "mesh.peer"]).unwrap();
        let i = a.intersect(&b);
        assert_eq!(i.len(), 2);
        assert!(i.contains(&"mesh.peer".parse().unwrap()));
        assert!(i.contains(&"audit.read".parse().unwrap()));
        assert!(!i.contains(&"admin.site".parse().unwrap()));
        assert!(!i.contains(&"service.host".parse().unwrap()));
    }

    #[test]
    fn scope_set_intersect_with_disjoint_is_empty() {
        let a = ScopeSet::from_strings(["mesh.peer"]).unwrap();
        let b = ScopeSet::from_strings(["admin.site"]).unwrap();
        assert!(a.intersect(&b).is_empty());
    }

    #[test]
    fn scope_set_difference_drops_other_elements_only() {
        let a = ScopeSet::from_strings(["mesh.peer", "audit.read", "service.host"]).unwrap();
        let b = ScopeSet::from_strings(["audit.read"]).unwrap();
        let d = a.difference(&b);
        assert_eq!(d.len(), 2);
        assert!(d.contains(&"mesh.peer".parse().unwrap()));
        assert!(d.contains(&"service.host".parse().unwrap()));
        assert!(!d.contains(&"audit.read".parse().unwrap()));
    }

    #[test]
    fn scope_set_difference_with_disjoint_is_self() {
        let a = ScopeSet::from_strings(["mesh.peer"]).unwrap();
        let b = ScopeSet::from_strings(["admin.site"]).unwrap();
        let d = a.difference(&b);
        assert_eq!(d.as_slice(), a.as_slice());
    }

    #[test]
    fn scope_set_difference_preserves_self_order() {
        let a = ScopeSet::from_strings(["mesh.peer", "audit.read", "service.host"]).unwrap();
        let b = ScopeSet::from_strings(["audit.read"]).unwrap();
        let d = a.difference(&b);
        assert_eq!(
            d.as_slice(),
            &[
                "mesh.peer".parse().unwrap(),
                "service.host".parse().unwrap(),
            ][..]
        );
    }

    #[test]
    fn scope_set_intersect_preserves_self_order() {
        // Order of self determines order in result — convenient for
        // deterministic test assertions.
        let a = ScopeSet::from_strings(["mesh.peer", "audit.read"]).unwrap();
        let b = ScopeSet::from_strings(["audit.read", "mesh.peer"]).unwrap();
        let i = a.intersect(&b);
        assert_eq!(
            i.as_slice(),
            &["mesh.peer".parse().unwrap(), "audit.read".parse().unwrap(),][..]
        );
    }

    // ---- ADR-0078 §4: group.<hex>.member membership capability ----

    /// The locally-defined [`GROUP_ID_LEN`] must equal the canonical
    /// `routing::group::GROUP_ID_LEN` — guards against silent drift now that
    /// `capability` keeps its own crypto-free copy (L22 layering).
    #[cfg(feature = "crypto")]
    #[test]
    fn group_id_len_matches_routing() {
        assert_eq!(GROUP_ID_LEN, crate::routing::group::GROUP_ID_LEN);
    }

    #[test]
    fn group_member_scope_round_trips() {
        let gid = [0xAB; GROUP_ID_LEN];
        let scope = Scope::group_member(&gid);
        assert_eq!(scope.as_group_member(), Some(gid));
        // Canonical string format is the cross-implementation contract.
        assert_eq!(
            scope.as_string(),
            format!("group.{}.member", "ab".repeat(GROUP_ID_LEN))
        );
        // It is a valid admission scope (lowercase-hex is in-alphabet), so it
        // parses back through the generic `FromStr` too.
        assert_eq!(scope.as_string().parse::<Scope>().unwrap(), scope);
    }

    #[test]
    fn group_member_distinct_ids_distinct_scopes() {
        let a = Scope::group_member(&[0x01; GROUP_ID_LEN]);
        let b = Scope::group_member(&[0x02; GROUP_ID_LEN]);
        assert_ne!(a, b);
        assert_ne!(a.as_group_member(), b.as_group_member());
    }

    #[test]
    fn as_group_member_rejects_non_group_scopes() {
        assert_eq!(
            Scope::admission("mesh.peer").unwrap().as_group_member(),
            None
        );
        assert_eq!(
            Scope::site("example.com", "widget")
                .unwrap()
                .as_group_member(),
            None
        );
    }

    #[test]
    fn as_group_member_rejects_malformed() {
        // Wrong hex length (L9 — no partial/truncated id).
        let short = Scope::Admission(format!("group.{}.member", "ab".repeat(GROUP_ID_LEN - 1)));
        assert_eq!(short.as_group_member(), None);
        let long = Scope::Admission(format!("group.{}.member", "ab".repeat(GROUP_ID_LEN + 1)));
        assert_eq!(long.as_group_member(), None);
        // Empty id.
        assert_eq!(
            Scope::Admission("group..member".into()).as_group_member(),
            None
        );
        // Non-hex character where hex is expected (z is a valid admission
        // char but not hex) — must not be mistaken for a group scope.
        let non_hex = Scope::Admission(format!("group.{}.member", "z".repeat(GROUP_ID_LEN * 2)));
        assert_eq!(non_hex.as_group_member(), None);
        // Trailing junk after `.member`.
        let trailing = Scope::Admission(format!("group.{}.member.x", "ab".repeat(GROUP_ID_LEN)));
        assert_eq!(trailing.as_group_member(), None);
    }

    #[test]
    fn scope_set_authorizes_group() {
        let gid_a = [0x0A; GROUP_ID_LEN];
        let gid_b = [0x0B; GROUP_ID_LEN];
        let set = ScopeSet::from_vec(vec![
            Scope::admission("mesh.peer").unwrap(),
            Scope::group_member(&gid_a),
        ])
        .unwrap();
        assert!(set.authorizes_group(&gid_a));
        assert!(!set.authorizes_group(&gid_b));
        assert_eq!(set.authorized_group_ids(), vec![gid_a]);
    }

    #[test]
    fn scope_set_authorized_group_ids_collects_all() {
        let gid_a = [0x0A; GROUP_ID_LEN];
        let gid_b = [0x0B; GROUP_ID_LEN];
        let set = ScopeSet::from_vec(vec![
            Scope::group_member(&gid_a),
            Scope::admission("mesh.peer").unwrap(),
            Scope::group_member(&gid_b),
        ])
        .unwrap();
        assert_eq!(set.authorized_group_ids(), vec![gid_a, gid_b]);
    }
}

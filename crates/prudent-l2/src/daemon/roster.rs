//! Admission-roster loader (#50, the live admission feed) — the membership
//! source that feeds the [`RevocationPoller`](prudent_admission::agents::RevocationPoller).
//!
//! Where [`super::peers`] is the bench bridge (four pubkeys + a distributor
//! flag, no revocation), the roster is the live-feed source: every member
//! carries the metadata the poller needs to check it against the file-backed
//! status snapshot each tick — its issuer DID, its status-list bucket URL +
//! index, and its credential expiry. A revoked (or expired) member drops out
//! of the poller's next [`AgentState`](prudent_admission::agents::AgentState),
//! which the `admission_feed_loop` rebuilds the
//! [`MemberDirectory`](crate::control::MemberDirectory) from — evicting the
//! member from control-frame verification and from the distributor's epoch
//! recipients without a restart.
//!
//! ```toml
//! [[member]]
//! name         = "node-a"        # operator label, not load-bearing
//! distributor  = true            # exactly one member may set this
//! issuer       = "did:web:site.example"
//! status_url   = "https://site.example/status/0.cbor"
//! status_index = 7               # this member's bit in the status bucket
//! valid_until  = 1900000000000   # credential expiry, ms since epoch
//! ed25519      = "…64 hex…"      # 32-byte Ed25519 verifying key
//! mldsa        = "…2624 hex…"    # 1312-byte ML-DSA-44 verifying key
//! x25519       = "…64 hex…"      # 32-byte X25519 public key
//! mlkem        = "…2368 hex…"    # 1184-byte ML-KEM-768 encapsulation key
//! ```
//!
//! Every field is length-bounded before decode (L7): the file byte cap, the
//! member-count cap, the DID / URL string caps, and each pubkey's exact
//! expected length.

use std::path::{Path, PathBuf};

use serde::Deserialize;

use prudent_admission::agents::l2_shim::L2_SCOPE;
use prudent_admission::agents::MemberView;
use prudent_core::capability::ScopeSet;
use prudent_core::credentials::{DidUri, StatusListRef};
use prudent_core::identity::{
    KeySetBytes, PubkeyThumbprint, ED25519_PUBKEY_LEN, MLDSA44_PUBKEY_LEN, MLKEM768_PUBKEY_LEN,
    X25519_PUBKEY_LEN,
};

/// L7 cap on the roster-file byte length. A single member is ~5 KiB of hex
/// (the ML-DSA + ML-KEM keys dominate) plus its metadata; 1 MiB comfortably
/// holds [`MAX_ROSTER_MEMBERS`].
pub const MAX_ROSTER_FILE_BYTES: usize = 1024 * 1024;

/// L7 cap on the number of members loaded from one roster file. Mirrors
/// [`super::peers::MAX_PEERS`]; well under the poller's own
/// [`MAX_MEMBERS_PER_STATE`](prudent_admission::agents::MAX_MEMBERS_PER_STATE).
pub const MAX_ROSTER_MEMBERS: usize = 64;

/// L7 cap on the issuer-DID string. Matches
/// [`prudent_core::credentials::MAX_DID_URI_LEN`] so a too-long DID is a clean
/// `BadField` here rather than a deeper decode error.
pub const MAX_ISSUER_LEN: usize = 256;

/// L7 cap on the status-list bucket URL string. Matches
/// [`prudent_core::credentials::MAX_BUCKET_URL_LEN`].
pub const MAX_STATUS_URL_LEN: usize = 512;

/// L7 cap on the per-member operator `name` label. The name is not
/// load-bearing (it only labels error messages), but it is attacker-influenced
/// (a hostile roster) and is cloned into every [`RosterError`] variant, so an
/// uncapped ~1 MiB name is a per-field memory-amplification path the whole-file
/// cap does not close. A generous 128 bytes is ample for a human label.
pub const MAX_MEMBER_NAME_LEN: usize = 128;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RosterFile {
    #[serde(default)]
    member: Vec<MemberEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MemberEntry {
    #[serde(default)]
    name: String,
    #[serde(default)]
    distributor: bool,
    issuer: String,
    status_url: String,
    status_index: u32,
    valid_until: u64,
    ed25519: String,
    mldsa: String,
    x25519: String,
    mlkem: String,
}

/// A parsed roster: the member views to register with the poller + the single
/// authorized distributor's thumbprint (if one was flagged).
pub struct LoadedRoster {
    pub members: Vec<MemberView>,
    pub authorized_distributor: Option<PubkeyThumbprint>,
    pub count: usize,
}

/// A roster-file load failure (L11 — every reason discriminated).
#[derive(Debug, thiserror::Error)]
pub enum RosterError {
    #[error("roster file I/O at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("roster file exceeds {MAX_ROSTER_FILE_BYTES} bytes: {0}")]
    TooLarge(usize),
    #[error("roster file TOML parse error: {0}")]
    Parse(String),
    #[error("too many members: {0} > {MAX_ROSTER_MEMBERS}")]
    TooManyMembers(usize),
    #[error("member `{name}` field `{field}`: {msg}")]
    BadField {
        name: String,
        field: &'static str,
        msg: String,
    },
    #[error("member `{name}`: cannot compute thumbprint: {msg}")]
    Thumbprint { name: String, msg: String },
    #[error("more than one member flagged distributor: `{first}` and `{second}`")]
    MultipleDistributors { first: String, second: String },
    /// Two `[[member]]` entries resolve to the same four-pubkey thumbprint.
    /// The poller keys members by thumbprint, so a duplicate would silently
    /// last-wins — a member polled against whichever entry's `status_url` /
    /// `status_index` registered last, so a revocation targeting the intended
    /// bucket bit could go unenforced. Reject loudly instead (the same posture
    /// as [`MultipleDistributors`](Self::MultipleDistributors)).
    #[error("duplicate member: `{first}` and `{second}` share one thumbprint")]
    DuplicateMember { first: String, second: String },
}

/// Load + validate a roster file from disk.
///
/// The L7 byte cap is enforced *during* the read via a bounded reader
/// (`take`), never after: a mis-pointed `roster_file` (a symlink to a huge
/// file, or a device/fifo) must not be slurped fully into memory before the
/// cap is consulted. At most [`MAX_ROSTER_FILE_BYTES`] + 1 bytes are read.
pub fn load_roster(path: &Path) -> Result<LoadedRoster, RosterError> {
    use std::io::Read;
    let io_err = |source| RosterError::Io {
        path: path.to_path_buf(),
        source,
    };
    let file = std::fs::File::open(path).map_err(io_err)?;
    let mut buf = Vec::new();
    file.take(MAX_ROSTER_FILE_BYTES as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(io_err)?;
    if buf.len() > MAX_ROSTER_FILE_BYTES {
        return Err(RosterError::TooLarge(buf.len()));
    }
    let text = String::from_utf8(buf)
        .map_err(|e| RosterError::Parse(format!("roster file is not valid UTF-8: {e}")))?;
    parse_roster_str(&text)
}

/// Parse + L7-validate a roster file from a TOML string.
pub fn parse_roster_str(s: &str) -> Result<LoadedRoster, RosterError> {
    if s.len() > MAX_ROSTER_FILE_BYTES {
        return Err(RosterError::TooLarge(s.len()));
    }
    let parsed: RosterFile = toml::from_str(s).map_err(|e| RosterError::Parse(e.to_string()))?;
    if parsed.member.len() > MAX_ROSTER_MEMBERS {
        return Err(RosterError::TooManyMembers(parsed.member.len()));
    }

    let mut members = Vec::with_capacity(parsed.member.len());
    let mut authorized_distributor: Option<(String, PubkeyThumbprint)> = None;
    // Thumbprint → the name of the entry that first claimed it, so a duplicate
    // keyset is a loud error rather than a silent last-wins registration.
    let mut seen: std::collections::HashMap<PubkeyThumbprint, String> =
        std::collections::HashMap::new();
    for m in &parsed.member {
        // Cap the `name` label first — every error below clones it, and it is
        // itself attacker-controlled (L7). Don't echo the oversized value into
        // the error (that would re-introduce the amplification we're closing).
        if m.name.len() > MAX_MEMBER_NAME_LEN {
            return Err(RosterError::BadField {
                name: format!("<{} bytes>", m.name.len()),
                field: "name",
                msg: format!("member name exceeds {MAX_MEMBER_NAME_LEN} bytes"),
            });
        }
        // Per-field L7 string caps before any allocation-heavy decode.
        cap_field(&m.name, "issuer", &m.issuer, MAX_ISSUER_LEN)?;
        cap_field(&m.name, "status_url", &m.status_url, MAX_STATUS_URL_LEN)?;

        let keys = KeySetBytes {
            ed25519: decode_fixed::<ED25519_PUBKEY_LEN>(&m.name, "ed25519", &m.ed25519)?,
            mldsa: decode_hex(&m.name, "mldsa", &m.mldsa, MLDSA44_PUBKEY_LEN)?,
            x25519: decode_fixed::<X25519_PUBKEY_LEN>(&m.name, "x25519", &m.x25519)?,
            mlkem: decode_hex(&m.name, "mlkem", &m.mlkem, MLKEM768_PUBKEY_LEN)?,
        };
        let thumb = keys.thumbprint().map_err(|e| RosterError::Thumbprint {
            name: m.name.clone(),
            msg: format!("{e}"),
        })?;
        if let Some(first) = seen.insert(thumb, m.name.clone()) {
            return Err(RosterError::DuplicateMember {
                first,
                second: m.name.clone(),
            });
        }
        let issuer = DidUri::new(&m.issuer).map_err(|e| RosterError::BadField {
            name: m.name.clone(),
            field: "issuer",
            msg: format!("invalid DID: {e}"),
        })?;
        let status_list_ref = StatusListRef::new(&m.status_url, m.status_index).map_err(|e| {
            RosterError::BadField {
                name: m.name.clone(),
                field: "status_url",
                msg: format!("invalid status list ref: {e}"),
            }
        })?;
        let capabilities = ScopeSet::from_strings(vec![L2_SCOPE.to_string()]).map_err(|e| {
            RosterError::BadField {
                name: m.name.clone(),
                field: "capabilities",
                msg: format!("{e}"),
            }
        })?;
        // Derive a stable vc_id from the thumbprint (the roster carries no VC
        // id; the poller only uses vc_id as an opaque label, not a trust
        // input — the thumbprint + keys are what gate admission).
        let mut vc_id = [0u8; 16];
        vc_id.copy_from_slice(&thumb.as_bytes()[..16]);

        members.push(MemberView {
            vc_id,
            issuer,
            subject_pubkey_thumbprint: thumb,
            subject_keys: keys,
            capabilities,
            valid_until: m.valid_until,
            status_list_ref,
        });

        if m.distributor {
            if let Some((first, _)) = &authorized_distributor {
                return Err(RosterError::MultipleDistributors {
                    first: first.clone(),
                    second: m.name.clone(),
                });
            }
            authorized_distributor = Some((m.name.clone(), thumb));
        }
    }

    let count = members.len();
    Ok(LoadedRoster {
        members,
        authorized_distributor: authorized_distributor.map(|(_, t)| t),
        count,
    })
}

fn cap_field(name: &str, field: &'static str, s: &str, max: usize) -> Result<(), RosterError> {
    if s.len() > max {
        return Err(RosterError::BadField {
            name: name.to_string(),
            field,
            msg: format!("exceeds {max} bytes ({} given)", s.len()),
        });
    }
    Ok(())
}

/// Decode a hex field, requiring exactly `expected` bytes.
fn decode_hex(
    name: &str,
    field: &'static str,
    s: &str,
    expected: usize,
) -> Result<Vec<u8>, RosterError> {
    super::hexfield::decode_hex_exact(s, expected).map_err(|e| RosterError::BadField {
        name: name.to_string(),
        field,
        msg: e.msg(),
    })
}

/// Decode a hex field into a fixed-size array of exactly `N` bytes.
fn decode_fixed<const N: usize>(
    name: &str,
    field: &'static str,
    s: &str,
) -> Result<[u8; N], RosterError> {
    let v = decode_hex(name, field, s, N)?;
    let mut out = [0u8; N];
    out.copy_from_slice(&v);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use prudent_core::identity::derive_keyset_from_seed;

    fn keyset(seed: u8) -> (KeySetBytes, PubkeyThumbprint) {
        let (ks, _) = derive_keyset_from_seed([seed; 32]);
        let kb: KeySetBytes = (&ks).into();
        (kb, ks.thumbprint())
    }

    /// Render a `[[member]]` block for a keyset with the given metadata.
    fn member_block(
        name: &str,
        distributor: bool,
        kb: &KeySetBytes,
        issuer: &str,
        status_url: &str,
        status_index: u32,
        valid_until: u64,
    ) -> String {
        format!(
            "[[member]]\nname = \"{name}\"\ndistributor = {distributor}\nissuer = \"{issuer}\"\n\
             status_url = \"{status_url}\"\nstatus_index = {status_index}\nvalid_until = {valid_until}\n\
             ed25519 = \"{}\"\nmldsa = \"{}\"\nx25519 = \"{}\"\nmlkem = \"{}\"\n",
            hex::encode(kb.ed25519),
            hex::encode(&kb.mldsa),
            hex::encode(kb.x25519),
            hex::encode(&kb.mlkem),
        )
    }

    #[test]
    fn loads_two_members_and_finds_distributor() {
        let (a, a_thumb) = keyset(0xA0);
        let (b, _b_thumb) = keyset(0xB0);
        let toml = format!(
            "{}{}",
            member_block(
                "dist",
                true,
                &a,
                "did:web:site.example",
                "https://site.example/status/0.cbor",
                0,
                1_900_000_000_000
            ),
            member_block(
                "member",
                false,
                &b,
                "did:web:site.example",
                "https://site.example/status/0.cbor",
                1,
                1_900_000_000_000
            ),
        );
        let loaded = parse_roster_str(&toml).expect("parse");
        assert_eq!(loaded.count, 2);
        assert_eq!(loaded.authorized_distributor, Some(a_thumb));
        // The member views carry the roster metadata the poller needs.
        let dist = loaded
            .members
            .iter()
            .find(|m| m.subject_pubkey_thumbprint == a_thumb)
            .expect("dist present");
        assert_eq!(dist.issuer.as_str(), "did:web:site.example");
        assert_eq!(dist.status_list_ref.bucket_index, 0);
        assert_eq!(dist.valid_until, 1_900_000_000_000);
        assert_eq!(dist.capabilities.len(), 1, "the mesh.l2e2e scope");
    }

    #[test]
    fn no_distributor_flag_is_allowed() {
        let (a, _) = keyset(0xA1);
        let block = member_block(
            "m",
            false,
            &a,
            "did:web:site.example",
            "https://site.example/status/0.cbor",
            0,
            1_900_000_000_000,
        );
        let loaded = parse_roster_str(&block).expect("parse");
        assert_eq!(loaded.count, 1);
        assert_eq!(loaded.authorized_distributor, None);
    }

    #[test]
    fn rejects_two_distributors() {
        let (a, _) = keyset(0xA2);
        let (b, _) = keyset(0xB2);
        let toml = format!(
            "{}{}",
            member_block(
                "d1",
                true,
                &a,
                "did:web:site.example",
                "https://site.example/status/0.cbor",
                0,
                1_900_000_000_000
            ),
            member_block(
                "d2",
                true,
                &b,
                "did:web:site.example",
                "https://site.example/status/0.cbor",
                1,
                1_900_000_000_000
            ),
        );
        assert!(matches!(
            parse_roster_str(&toml),
            Err(RosterError::MultipleDistributors { .. })
        ));
    }

    #[test]
    fn rejects_wrong_length_key() {
        let (a, _) = keyset(0xA3);
        let good = member_block(
            "m",
            false,
            &a,
            "did:web:site.example",
            "https://site.example/status/0.cbor",
            0,
            1_900_000_000_000,
        );
        let bad = good.replace(&hex::encode(a.ed25519), "aabbccdd");
        assert!(matches!(
            parse_roster_str(&bad),
            Err(RosterError::BadField {
                field: "ed25519",
                ..
            })
        ));
    }

    #[test]
    fn rejects_bad_did() {
        let (a, _) = keyset(0xA4);
        let bad = member_block(
            "m",
            false,
            &a,
            "not-a-did",
            "https://site.example/status/0.cbor",
            0,
            1_900_000_000_000,
        );
        assert!(matches!(
            parse_roster_str(&bad),
            Err(RosterError::BadField {
                field: "issuer",
                ..
            })
        ));
    }

    #[test]
    fn rejects_oversize_issuer() {
        let (a, _) = keyset(0xA5);
        let long = format!("did:web:{}", "x".repeat(MAX_ISSUER_LEN));
        let bad = member_block(
            "m",
            false,
            &a,
            &long,
            "https://site.example/status/0.cbor",
            0,
            1_900_000_000_000,
        );
        assert!(matches!(
            parse_roster_str(&bad),
            Err(RosterError::BadField {
                field: "issuer",
                ..
            })
        ));
    }

    #[test]
    fn rejects_duplicate_thumbprint() {
        let (a, _) = keyset(0xA8);
        // Same keyset, two entries with different metadata (status_index 0 vs 1).
        let toml = format!(
            "{}{}",
            member_block(
                "first",
                false,
                &a,
                "did:web:site.example",
                "https://site.example/status/0.cbor",
                0,
                1_900_000_000_000
            ),
            member_block(
                "second",
                false,
                &a,
                "did:web:site.example",
                "https://site.example/status/0.cbor",
                1,
                1_900_000_000_000
            ),
        );
        assert!(matches!(
            parse_roster_str(&toml),
            Err(RosterError::DuplicateMember { .. })
        ));
    }

    #[test]
    fn rejects_oversize_name() {
        let (a, _) = keyset(0xA7);
        let long = "n".repeat(MAX_MEMBER_NAME_LEN + 1);
        let bad = member_block(
            &long,
            false,
            &a,
            "did:web:site.example",
            "https://site.example/status/0.cbor",
            0,
            1_900_000_000_000,
        );
        let result = parse_roster_str(&bad);
        assert!(matches!(
            &result,
            Err(RosterError::BadField { field: "name", .. })
        ));
        // The oversized value is not echoed back into the error.
        if let Err(err) = &result {
            assert!(!format!("{err}").contains(&long));
        }
    }

    #[test]
    fn rejects_unknown_field() {
        let (a, _) = keyset(0xA6);
        let good = member_block(
            "m",
            false,
            &a,
            "did:web:site.example",
            "https://site.example/status/0.cbor",
            0,
            1_900_000_000_000,
        );
        let bad = good.replace("[[member]]\n", "[[member]]\nbogus = 1\n");
        assert!(matches!(parse_roster_str(&bad), Err(RosterError::Parse(_))));
    }

    #[test]
    fn empty_file_is_an_empty_roster() {
        let loaded = parse_roster_str("").expect("parse empty");
        assert_eq!(loaded.count, 0);
        assert_eq!(loaded.authorized_distributor, None);
    }

    #[test]
    fn rejects_oversize_file() {
        let big = "#".repeat(MAX_ROSTER_FILE_BYTES + 1);
        assert!(matches!(
            parse_roster_str(&big),
            Err(RosterError::TooLarge(_))
        ));
    }
}

//! Post-handshake VC presentation protocol (Phase 3A.1, ADR-0059).
//!
//! After the TLS 1.3 handshake completes (L15 + hybrid delegation verified),
//! both peers run this symmetric protocol over **QUIC bidirectional stream 0**:
//!
//! 1. The connection initiator opens a bidi stream; the acceptor accepts it.
//! 2. Both peers concurrently write their [`VcPresentation`] (length-prefixed).
//! 3. Both peers read the peer's [`VcPresentation`].
//! 4. Each peer verifies the peer's VC via the admission [`Verifier`].
//! 5. Both peers write their [`VcResult`] (accepted / rejected).
//! 6. Both peers read the peer's [`VcResult`].
//! 7. The connection is `Trusted` only when **both** sides received `accepted = true`.
//!
//! # Framing
//!
//! Each message is length-prefixed with a 4-byte little-endian `u32` followed
//! by the dCBOR-encoded body. This lets both sides stream two messages
//! (`VcPresentation` then `VcResult`) over the same half of the bidi stream
//! without ambiguity and without closing the stream between messages.
//!
//! # Discipline
//!
//! - **L3** — `ByteString` for every byte-string field in the dCBOR wire type.
//! - **L7** — `MAX_VC_PRESENTATION_BYTES` and `MAX_VC_RESULT_BYTES` caps at
//!   the decode boundary, checked before allocating the body buffer.
//! - **L9** — The verifier checks the full `PubkeyThumbprint`, never a
//!   truncated form.
//! - **L11** — Every rejection path is a discriminated [`super::TrustError`] variant.
//! - **L15** — The `PubkeyThumbprint` in the admitted VC must match the peer's
//!   TLS cert L15 identity; the verifier enforces this binding.
//! - **L18** / **L26** — `now_ms: u64` is caller-supplied; no internal `SystemTime`.

#[cfg(feature = "admission-trust")]
use std::sync::Arc;
#[cfg(feature = "admission-trust")]
use std::time::Duration;

#[cfg(feature = "admission-trust")]
use dcbor::{ByteString, CBORCase, Map, Simple, CBOR};
#[cfg(feature = "admission-trust")]
use prudent_admission::verifier::{chain::ChainLink, VerifiedClaim, Verifier, VerifierInput};
#[cfg(feature = "admission-trust")]
use prudent_core::capability::Scope;
#[cfg(feature = "admission-trust")]
use prudent_core::codec::cbor::decode_with_limit;
#[cfg(feature = "admission-trust")]
use prudent_core::transparency::LoggedEnvelope44;
#[cfg(feature = "admission-trust")]
use quinn::{RecvStream, SendStream};

#[cfg(feature = "admission-trust")]
use super::TrustError;

// --- L7 caps ----------------------------------------------------------------

/// Maximum size of a `VcPresentation` CBOR body in bytes.
///
/// A `VcPresentation` carries a `HybridEnvelope44` (member VC, ~3 KiB) plus
/// an optional X-Site TC chain (each link ~2 KiB) plus an optional RAC
/// (~1 KiB). 128 KiB is generous for a chain of up to ~60 hops, well
/// beyond any realistic federation topology.
pub const MAX_VC_PRESENTATION_BYTES: usize = 128 * 1024;

/// Maximum size of a `VcResult` CBOR body in bytes.
///
/// `VcResult` carries a boolean and an optional error string. 1 KiB is ample.
pub const MAX_VC_RESULT_BYTES: usize = 1024;

/// Maximum length of the `error` field in a `VcResult` (L7), in **bytes**
/// (not chars). Enforced on both encode (truncate at char boundary) and
/// decode (reject over-cap).
pub const MAX_VC_RESULT_ERROR_LEN: usize = 512;

/// Maximum wall-clock time the symmetric VC negotiation may take, in
/// milliseconds. Bounds the four QUIC stream operations (open/accept +
/// two reads + two writes) plus local verifier CPU. Generous for hybrid
/// signature verification + chain walks; fail-fast for stalled or
/// uncooperative peers (L11).
pub const VC_NEGOTIATION_TIMEOUT_MS: u64 = 30_000;

// --- Wire types -------------------------------------------------------------

/// VC presentation sent by one peer to the other during post-handshake
/// VC negotiation.
///
/// All byte-string fields carry raw dCBOR-serialised envelopes. The receiver
/// decodes these via the admission `Verifier` — it does not re-encode them.
///
/// CDDL (normative, spec/cddl/trust/vc-presentation.cddl):
/// ```cddl
/// vc-presentation = {
///   0 => bstr,         ; vc-cbor: HybridEnvelope44(MemberVC) bytes
///   1 => [* bstr],     ; chain-cbor: X-Site TC chain links (empty within-site)
///   2 => bstr / false, ; rac-cbor: optional RAC envelope, false if absent
/// }
/// ```
#[derive(Clone, Debug)]
pub struct VcPresentation {
    /// CBOR-serialised `HybridEnvelope44` containing the member VC.
    pub vc_cbor: Vec<u8>,
    /// CBOR-serialised X-Site TC chain links. Empty vec for within-site VCs
    /// where the issuer IS a trusted root.
    pub chain_cbor: Vec<Vec<u8>>,
    /// CBOR-serialised `HybridEnvelope44` for the Re-Affirmation Credential,
    /// if presenting under network partition. `None` for normal operation.
    pub rac_cbor: Option<Vec<u8>>,
}

/// Result sent by each peer after verifying the other's `VcPresentation`.
///
/// CDDL (normative, spec/cddl/trust/vc-result.cddl):
/// ```cddl
/// vc-result = {
///   0 => bool,          ; accepted
///   1 => text / false,  ; error: human-readable cause on rejection
/// }
/// ```
#[derive(Clone, Debug)]
pub struct VcResult {
    /// `true` if the peer's VC was verified and grants the required scope.
    pub accepted: bool,
    /// Human-readable rejection reason. Present on `accepted = false`.
    pub error: Option<String>,
}

// --- dCBOR encode/decode ----------------------------------------------------

#[cfg(feature = "admission-trust")]
impl VcPresentation {
    pub(super) fn encode(&self) -> Vec<u8> {
        let mut map = Map::new();
        map.insert(0u64, ByteString::from(self.vc_cbor.clone()));
        let chain_items: Vec<CBOR> = self
            .chain_cbor
            .iter()
            .map(|b| CBOR::from(ByteString::from(b.clone())))
            .collect();
        map.insert(1u64, chain_items);
        match &self.rac_cbor {
            Some(rac) => map.insert(2u64, ByteString::from(rac.clone())),
            None => map.insert(2u64, false),
        }
        let cbor: CBOR = map.into();
        cbor.to_cbor_data()
    }

    pub(super) fn decode(bytes: &[u8]) -> Result<Self, TrustError> {
        let cbor = decode_with_limit(bytes, MAX_VC_PRESENTATION_BYTES)
            .map_err(|e| TrustError::Codec(e.to_string()))?;
        let map = match cbor.into_case() {
            CBORCase::Map(m) => m,
            _ => {
                return Err(TrustError::Codec(
                    "VcPresentation: expected CBOR map".into(),
                ))
            }
        };

        let vc_cbor = bstr_from_map(&map, 0u64, "vc-cbor")?;
        let chain_cbor = bstr_array_from_map(&map, 1u64, "chain-cbor")?;
        let rac_cbor = optional_bstr_from_map(&map, 2u64, "rac-cbor")?;

        Ok(VcPresentation {
            vc_cbor,
            chain_cbor,
            rac_cbor,
        })
    }
}

#[cfg(feature = "admission-trust")]
impl VcResult {
    pub(super) fn encode(&self) -> Vec<u8> {
        let mut map = Map::new();
        map.insert(0u64, self.accepted);
        // Empty string is normalised to `false` so the wire has exactly one
        // representation for "no error". Otherwise truncate at the last char
        // boundary <= MAX_VC_RESULT_ERROR_LEN bytes so the encoded value can
        // never violate the peer's decode cap (L7, self-DoS guard).
        match self.error.as_deref() {
            Some(e) if !e.is_empty() => {
                let truncated = truncate_at_char_boundary(e, MAX_VC_RESULT_ERROR_LEN);
                map.insert(1u64, truncated);
            }
            _ => {
                map.insert(1u64, false);
            }
        }
        let cbor: CBOR = map.into();
        cbor.to_cbor_data()
    }

    pub(super) fn decode(bytes: &[u8]) -> Result<Self, TrustError> {
        let cbor = decode_with_limit(bytes, MAX_VC_RESULT_BYTES)
            .map_err(|e| TrustError::Codec(e.to_string()))?;
        let map = match cbor.into_case() {
            CBORCase::Map(m) => m,
            _ => return Err(TrustError::Codec("VcResult: expected CBOR map".into())),
        };

        let accepted = match map.get::<u64, CBOR>(0u64) {
            Some(cbor) => match cbor.into_case() {
                CBORCase::Simple(Simple::True) => true,
                CBORCase::Simple(Simple::False) => false,
                _ => return Err(TrustError::Codec("VcResult.accepted: expected bool".into())),
            },
            None => {
                return Err(TrustError::Codec(
                    "VcResult: missing key 0 (accepted)".into(),
                ))
            }
        };

        let error = match map.get::<u64, CBOR>(1u64) {
            Some(cbor) => match cbor.into_case() {
                CBORCase::Text(s) => {
                    if s.len() > MAX_VC_RESULT_ERROR_LEN {
                        return Err(TrustError::Codec(format!(
                            "VcResult.error exceeds L7 cap {MAX_VC_RESULT_ERROR_LEN}"
                        )));
                    }
                    Some(s.to_string())
                }
                CBORCase::Simple(Simple::False) => None,
                _ => {
                    return Err(TrustError::Codec(
                        "VcResult.error: expected text or false".into(),
                    ))
                }
            },
            None => None,
        };

        Ok(VcResult { accepted, error })
    }
}

// --- Stream framing helpers -------------------------------------------------

/// Write `bytes` to `send` with a 4-byte LE length prefix.
///
/// Both `VcPresentation` and `VcResult` use this framing so multiple
/// messages can flow over the same half of a QUIC bidirectional stream.
#[cfg(feature = "admission-trust")]
async fn write_lp(send: &mut SendStream, bytes: &[u8]) -> Result<(), TrustError> {
    let len = bytes.len() as u32;
    send.write_all(&len.to_le_bytes())
        .await
        .map_err(|e| TrustError::Stream(e.to_string()))?;
    send.write_all(bytes)
        .await
        .map_err(|e| TrustError::Stream(e.to_string()))
}

/// Read one length-prefixed message from `recv`, refusing bodies larger
/// than `max_body_bytes` (L7).
#[cfg(feature = "admission-trust")]
async fn read_lp(recv: &mut RecvStream, max_body_bytes: usize) -> Result<Vec<u8>, TrustError> {
    let mut len_buf = [0u8; 4];
    recv.read_exact(&mut len_buf)
        .await
        .map_err(|e| TrustError::Stream(e.to_string()))?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > max_body_bytes {
        return Err(TrustError::Codec(format!(
            "message length {len} exceeds L7 cap {max_body_bytes}"
        )));
    }
    let mut buf = vec![0u8; len];
    recv.read_exact(&mut buf)
        .await
        .map_err(|e| TrustError::Stream(e.to_string()))?;
    Ok(buf)
}

// --- Core protocol ----------------------------------------------------------

/// Run the symmetric post-handshake VC negotiation protocol.
///
/// `is_initiator` — `true` for the node that called `quic::connect()`,
/// `false` for the node that called `quic::accept()`. The initiator opens
/// the QUIC bidi stream; the acceptor accepts it.
///
/// Returns the [`VerifiedClaim`] extracted from the peer's VC on success.
/// The caller (runner) uses the claim's `PubkeyThumbprint` to key the peer
/// in `PeerTable`.
///
/// The entire negotiation is bounded by
/// [`VC_NEGOTIATION_TIMEOUT_MS`]; on expiry returns
/// [`TrustError::Timeout`] so a stalled or uncooperative peer cannot
/// hold the connection open indefinitely (L11).
///
/// # Errors
///
/// Returns a [`TrustError`] if:
/// - The QUIC stream open/accept fails (transport error).
/// - Either side's `VcPresentation` exceeds the L7 cap or is malformed.
///   On peer-side malformed/oversized input we still send a
///   `VcResult { accepted: false, .. }` before returning so the peer
///   never hangs awaiting our result.
/// - The peer's VC fails admission verification.
/// - The peer sends `VcResult { accepted: false }`.
/// - Stream I/O times out or the connection closes mid-negotiation.
#[cfg(feature = "admission-trust")]
pub async fn negotiate_vc(
    connection: &quinn::Connection,
    is_initiator: bool,
    local_vc: &VcPresentation,
    verifier: &Arc<Verifier>,
    required_scope: &Scope,
    now_ms: u64,
) -> Result<VerifiedClaim, TrustError> {
    let inner = negotiate_vc_inner(
        connection,
        is_initiator,
        local_vc,
        verifier,
        required_scope,
        now_ms,
    );
    match tokio::time::timeout(Duration::from_millis(VC_NEGOTIATION_TIMEOUT_MS), inner).await {
        Ok(res) => res,
        Err(_elapsed) => Err(TrustError::Timeout),
    }
}

#[cfg(feature = "admission-trust")]
async fn negotiate_vc_inner(
    connection: &quinn::Connection,
    is_initiator: bool,
    local_vc: &VcPresentation,
    verifier: &Arc<Verifier>,
    required_scope: &Scope,
    now_ms: u64,
) -> Result<VerifiedClaim, TrustError> {
    // Step 1: open or accept bidi stream 0.
    let (mut send, mut recv) = if is_initiator {
        connection
            .open_bi()
            .await
            .map_err(|e| TrustError::Stream(e.to_string()))?
    } else {
        connection
            .accept_bi()
            .await
            .map_err(|e| TrustError::Stream(e.to_string()))?
    };

    // Steps 2+3: exchange VcPresentations concurrently to avoid deadlock.
    // QUIC bidi streams are full-duplex; concurrent read+write is safe and
    // avoids a head-of-line block where both sides wait for the other to
    // send first.
    let local_bytes = local_vc.encode();
    let (write_result, peer_presentation_bytes) = tokio::join!(
        write_lp(&mut send, &local_bytes),
        read_lp(&mut recv, MAX_VC_PRESENTATION_BYTES),
    );
    write_result?;

    // Collapse "peer's bytes didn't arrive / over cap" and "peer's bytes
    // didn't decode" into a single Result so we can ALWAYS send the peer a
    // VcResult — even when their input was malformed. Without this the peer
    // hangs on its second read until its own timeout fires.
    let presentation_result: Result<VcPresentation, TrustError> =
        peer_presentation_bytes.and_then(|b| VcPresentation::decode(&b));

    // Step 3b: verify peer's VC against the admission verifier. If the
    // presentation itself didn't decode, propagate that codec error (it's
    // more informative than a generic PeerVcInvalid).
    let verify_outcome: Result<VerifiedClaim, TrustError> = match &presentation_result {
        Ok(p) => verify_peer_vc(p, verifier, required_scope, now_ms),
        Err(e) => Err(TrustError::Codec(format!(
            "peer VcPresentation could not be decoded: {e}"
        ))),
    };

    // Steps 4+5: exchange VcResults concurrently. We always send a result —
    // including when our decode of the peer's presentation failed — so the
    // peer never hangs on its second read.
    let local_result = match &verify_outcome {
        Ok(_) => VcResult {
            accepted: true,
            error: None,
        },
        Err(e) => VcResult {
            accepted: false,
            error: Some(format!("{e}")),
        },
    };
    let local_result_bytes = local_result.encode();
    let (write_result2, peer_result_bytes) = tokio::join!(
        write_lp(&mut send, &local_result_bytes),
        read_lp(&mut recv, MAX_VC_RESULT_BYTES),
    );
    write_result2?;

    // Half-close our send half and wait for the peer's transport to ACK
    // the FIN. Without this sync point the caller can drop the QUIC
    // connection while our VcResult bytes are still buffered: the
    // resulting CONNECTION_CLOSE races out ahead of the stream data and
    // the peer observes `Stream("connection lost")` instead of the clean
    // VcResult we sent — the gate's per-variant counter on the peer side
    // gets misrouted (`stream_failed` instead of `peer_rejected`).
    // `stopped()` resolves once the peer's transport has either ACKed our
    // FIN (Ok(None)) or signalled STOP_SENDING (Ok(Some(_))); either way
    // our bytes have reached the wire. Errors are best-effort — if the
    // peer already reset or the connection died there is nothing more we
    // can do, and the outer `VC_NEGOTIATION_TIMEOUT_MS` bounds the wait.
    // (Caught by `runtime_admission_e2e::wrong_scope_vc_blocked_at_gate`
    // before this fix.)
    let _ = send.finish();
    let _ = send.stopped().await;

    let peer_result = VcResult::decode(&peer_result_bytes?)?;

    // Step 6: both sides must have accepted. We check the peer's result AFTER
    // sending our own so the peer always receives our VcResult before we
    // close the connection (even if we rejected them).
    if !peer_result.accepted {
        return Err(TrustError::PeerRejected {
            reason: peer_result.error.unwrap_or_default(),
        });
    }

    // Propagate our own verify (or codec) failure after delivering our VcResult.
    verify_outcome
}

/// Verify `peer_vc` against the admission verifier and return the
/// [`VerifiedClaim`] on success.
#[cfg(feature = "admission-trust")]
fn verify_peer_vc(
    peer_vc: &VcPresentation,
    verifier: &Arc<Verifier>,
    required_scope: &Scope,
    now_ms: u64,
) -> Result<VerifiedClaim, TrustError> {
    let envelope =
        LoggedEnvelope44::decode(&peer_vc.vc_cbor).map_err(|e| TrustError::Codec(e.to_string()))?;

    let chain: Vec<ChainLink> = peer_vc
        .chain_cbor
        .iter()
        .map(|bytes| {
            LoggedEnvelope44::decode(bytes)
                .map(ChainLink::new)
                .map_err(|e| TrustError::Codec(e.to_string()))
        })
        .collect::<Result<_, _>>()?;

    let input = VerifierInput {
        envelope,
        chain,
        required_capability: required_scope.clone(),
        now_ms,
        active_deltas: vec![],
        federation_groups: vec![],
    };

    verifier
        .verify(input)
        .map_err(|_| TrustError::PeerVcInvalid)
}

// --- String truncation -----------------------------------------------------

/// Truncate `s` to at most `max_bytes` bytes, snapping to the previous
/// `char` boundary so the result is still valid UTF-8. Used by
/// `VcResult::encode` to guarantee the encoded `error` field is always
/// within the L7 cap regardless of the input string's char width.
#[cfg(feature = "admission-trust")]
fn truncate_at_char_boundary(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

// --- dCBOR decode helpers ---------------------------------------------------

#[cfg(feature = "admission-trust")]
fn bstr_from_map(map: &Map, key: u64, field: &str) -> Result<Vec<u8>, TrustError> {
    match map.get::<u64, CBOR>(key) {
        Some(cbor) => match cbor.into_case() {
            CBORCase::ByteString(b) => Ok(b.to_vec()),
            _ => Err(TrustError::Codec(format!("{field}: expected bstr"))),
        },
        None => Err(TrustError::Codec(format!("{field}: missing key {key}"))),
    }
}

#[cfg(feature = "admission-trust")]
fn bstr_array_from_map(map: &Map, key: u64, field: &str) -> Result<Vec<Vec<u8>>, TrustError> {
    match map.get::<u64, CBOR>(key) {
        Some(cbor) => match cbor.into_case() {
            CBORCase::Array(items) => items
                .into_iter()
                .map(|item| match item.into_case() {
                    CBORCase::ByteString(b) => Ok(b.to_vec()),
                    _ => Err(TrustError::Codec(format!(
                        "{field}[]: expected bstr element"
                    ))),
                })
                .collect(),
            _ => Err(TrustError::Codec(format!("{field}: expected array"))),
        },
        None => Ok(vec![]),
    }
}

#[cfg(feature = "admission-trust")]
fn optional_bstr_from_map(map: &Map, key: u64, field: &str) -> Result<Option<Vec<u8>>, TrustError> {
    match map.get::<u64, CBOR>(key) {
        Some(cbor) => match cbor.into_case() {
            CBORCase::ByteString(b) => Ok(Some(b.to_vec())),
            CBORCase::Simple(Simple::False) => Ok(None),
            _ => Err(TrustError::Codec(format!(
                "{field}: expected bstr or false"
            ))),
        },
        None => Ok(None),
    }
}

#[cfg(all(test, feature = "admission-trust"))]
mod tests {
    use super::*;

    #[test]
    fn truncate_at_char_boundary_ascii() {
        assert_eq!(truncate_at_char_boundary("abcdef", 3), "abc");
        assert_eq!(truncate_at_char_boundary("abc", 10), "abc");
        assert_eq!(truncate_at_char_boundary("", 5), "");
    }

    #[test]
    fn truncate_at_char_boundary_preserves_utf8() {
        // "é" is 2 bytes (0xC3 0xA9). At max_bytes=1, the cap falls
        // mid-char; the truncator must back up to byte 0.
        assert_eq!(truncate_at_char_boundary("é", 1), "");
        assert_eq!(truncate_at_char_boundary("aé", 2), "a");
        // 4-byte char (e.g. 🦀 = 0xF0 0x9F 0xA6 0x80). max_bytes=3 backs
        // up to the previous boundary at byte 0.
        assert_eq!(truncate_at_char_boundary("🦀", 3), "");
        assert_eq!(truncate_at_char_boundary("ab🦀cd", 5), "ab");
    }

    #[test]
    fn vc_result_encode_normalises_empty_error_to_false() {
        // Some("") and None must produce identical encoded bytes so the
        // wire has exactly one representation for "no error".
        let r_none = VcResult {
            accepted: false,
            error: None,
        };
        let r_empty = VcResult {
            accepted: false,
            error: Some(String::new()),
        };
        assert_eq!(r_none.encode(), r_empty.encode());
        // Round-trip both back to None.
        assert!(VcResult::decode(&r_none.encode()).unwrap().error.is_none());
        assert!(VcResult::decode(&r_empty.encode()).unwrap().error.is_none());
    }

    #[test]
    fn vc_result_encode_truncates_oversize_error_within_decode_cap() {
        // A 4 KiB error string would exceed MAX_VC_RESULT_ERROR_LEN (512)
        // on decode and self-DoS — both sides would fail with a cap-
        // violation Codec error instead of seeing the actual reason. The
        // encode-side truncation guarantees we always stay under the cap.
        let huge = "x".repeat(4 * 1024);
        let r = VcResult {
            accepted: false,
            error: Some(huge),
        };
        let bytes = r.encode();
        let decoded = VcResult::decode(&bytes).expect("encoded form must decode");
        let err = decoded.error.expect("error must be preserved");
        assert!(
            err.len() <= MAX_VC_RESULT_ERROR_LEN,
            "encoded error len {} > L7 cap {}",
            err.len(),
            MAX_VC_RESULT_ERROR_LEN,
        );
        assert_eq!(err.len(), MAX_VC_RESULT_ERROR_LEN);
    }

    #[test]
    fn vc_result_encode_truncates_multibyte_error_safely() {
        // 4-byte chars: ensure truncation never lands mid-char (which
        // would break UTF-8) and never exceeds the byte cap.
        let s: String = "🦀".repeat(200); // 800 bytes
        let r = VcResult {
            accepted: false,
            error: Some(s),
        };
        let bytes = r.encode();
        let decoded = VcResult::decode(&bytes).expect("encoded form must decode");
        let err = decoded.error.expect("error must be preserved");
        assert!(err.len() <= MAX_VC_RESULT_ERROR_LEN);
        // The truncated string must still be valid UTF-8 — implicit in
        // round-tripping through dCBOR text, but assert explicitly that
        // every char is the crab.
        assert!(err.chars().all(|c| c == '🦀'));
    }
}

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
use prudent_core::credentials::{MAX_PRESENTED_CREDENTIAL_BYTES, MAX_PRESENTED_GROUPS};
#[cfg(feature = "admission-trust")]
use prudent_core::transparency::LoggedEnvelope44;
#[cfg(feature = "admission-trust")]
use quinn::{RecvStream, SendStream};
#[cfg(feature = "admission-trust")]
use unicode_normalization::UnicodeNormalization as _;

#[cfg(feature = "admission-trust")]
use super::TrustError;

// --- L7 caps ----------------------------------------------------------------

/// Maximum size of a `VcPresentation` CBOR body in bytes.
///
/// Aggregate cap independent of the per-entry and count limits. Group/path
/// evidence is bounded before copying; large combinations can exceed this cap.
pub const MAX_VC_PRESENTATION_BYTES: usize = 512 * 1024;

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
///   0 => 1,
///   1 => bstr,         ; detached member VC bundle
///   2 => [0*32 bstr],  ; ordered X-Site TC bundles
///   3 => [0*32 bstr],  ; applicable Federation Group bundles
/// }
/// ```
#[derive(Clone)]
pub struct VcPresentation {
    /// CBOR-serialised `LoggedEnvelope44` containing the member VC and its receipt.
    pub vc_cbor: Vec<u8>,
    /// CBOR-serialised X-Site TC chain links. Empty vec for within-site VCs
    /// where the issuer IS a trusted root.
    pub chain_cbor: Vec<Vec<u8>>,
    /// Detached logged Federation Group bundles for the selected recipient/path.
    pub federation_groups_cbor: Vec<Vec<u8>>,
}

impl std::fmt::Debug for VcPresentation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VcPresentation")
            .field("vc_bytes", &self.vc_cbor.len())
            .field("chain_entries", &self.chain_cbor.len())
            .field("group_entries", &self.federation_groups_cbor.len())
            .finish_non_exhaustive()
    }
}

/// Result sent by each peer after verifying the other's `VcPresentation`.
///
/// CDDL (normative, spec/cddl/trust/vc-result.cddl):
/// ```cddl
/// vc-result = {
///   0 => 1,
///   1 => bool,          ; accepted
///   2 => text / false,  ; bounded diagnostic, false if absent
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
    pub fn encode(&self) -> Result<Vec<u8>, TrustError> {
        self.validate_bounds()?;
        let mut map = Map::new();
        map.insert(0u64, 1u64);
        map.insert(1u64, ByteString::from(self.vc_cbor.clone()));
        let chain_items: Vec<CBOR> = self
            .chain_cbor
            .iter()
            .map(|b| CBOR::from(ByteString::from(b.clone())))
            .collect();
        map.insert(2u64, chain_items);
        let groups: Vec<ByteString> = self
            .federation_groups_cbor
            .iter()
            .map(|bytes| ByteString::from(bytes.clone()))
            .collect();
        map.insert(3u64, groups);
        let cbor: CBOR = map.into();
        let bytes = cbor.to_cbor_data();
        if bytes.len() > MAX_VC_PRESENTATION_BYTES {
            return Err(TrustError::Codec(
                "VcPresentation exceeds aggregate byte cap".into(),
            ));
        }
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, TrustError> {
        let cbor = decode_with_limit(bytes, MAX_VC_PRESENTATION_BYTES)
            .map_err(|e| TrustError::Codec(e.to_string()))?;
        let map = match cbor.as_case() {
            CBORCase::Map(m) => m,
            _ => {
                return Err(TrustError::Codec(
                    "VcPresentation: expected CBOR map".into(),
                ))
            }
        };

        exact_versioned_map(map, 4, "VcPresentation")?;
        let vc_cbor = bstr_from_map(map, 1u64, "vc-cbor")?;
        let chain_cbor = bstr_array_from_map(
            map,
            2u64,
            "chain-cbor",
            prudent_admission::verifier::chain::MAX_CHAIN_HOPS,
        )?;
        let federation_groups_cbor =
            bstr_array_from_map(map, 3u64, "federation-groups", MAX_PRESENTED_GROUPS)?;

        let presentation = VcPresentation {
            vc_cbor,
            chain_cbor,
            federation_groups_cbor,
        };
        if presentation.encode()? != bytes {
            return Err(TrustError::Codec("noncanonical VcPresentation".into()));
        }
        Ok(presentation)
    }

    fn validate_bounds(&self) -> Result<(), TrustError> {
        if self.chain_cbor.len() > prudent_admission::verifier::chain::MAX_CHAIN_HOPS
            || self.federation_groups_cbor.len() > MAX_PRESENTED_GROUPS
        {
            return Err(TrustError::Codec(
                "VcPresentation evidence count exceeds cap".into(),
            ));
        }
        let entries = std::iter::once(&self.vc_cbor)
            .chain(&self.chain_cbor)
            .chain(&self.federation_groups_cbor);
        let mut total = 0usize;
        for entry in entries {
            if entry.len() > MAX_PRESENTED_CREDENTIAL_BYTES {
                return Err(TrustError::Codec(
                    "VcPresentation entry exceeds byte cap".into(),
                ));
            }
            // At most 65 entries of 64 KiB: bounded even on 32-bit targets.
            total += entry.len();
        }
        if total > MAX_VC_PRESENTATION_BYTES {
            return Err(TrustError::Codec(
                "VcPresentation exceeds aggregate byte cap".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(feature = "admission-trust")]
impl VcResult {
    pub fn encode(&self) -> Vec<u8> {
        let mut map = Map::new();
        map.insert(0u64, 1u64);
        map.insert(1u64, self.accepted);
        // Empty string is normalised to `false` so the wire has exactly one
        // representation for "no error". Otherwise truncate at the last char
        // boundary <= MAX_VC_RESULT_ERROR_LEN bytes so the encoded value can
        // never violate the peer's decode cap (L7, self-DoS guard).
        match self.error.as_deref() {
            Some(e) if !e.is_empty() => {
                let truncated = bounded_diagnostic(e);
                map.insert(2u64, truncated);
            }
            _ => {
                map.insert(2u64, false);
            }
        }
        let cbor: CBOR = map.into();
        cbor.to_cbor_data()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, TrustError> {
        let cbor = decode_with_limit(bytes, MAX_VC_RESULT_BYTES)
            .map_err(|e| TrustError::Codec(e.to_string()))?;
        let map = match cbor.as_case() {
            CBORCase::Map(m) => m,
            _ => return Err(TrustError::Codec("VcResult: expected CBOR map".into())),
        };

        exact_versioned_map(map, 3, "VcResult")?;
        let accepted = match map.get::<u64, CBOR>(1u64) {
            Some(cbor) => match cbor.as_case() {
                CBORCase::Simple(Simple::True) => true,
                CBORCase::Simple(Simple::False) => false,
                _ => return Err(TrustError::Codec("VcResult.accepted: expected bool".into())),
            },
            None => {
                return Err(TrustError::Codec(
                    "VcResult: missing key 1 (accepted)".into(),
                ))
            }
        };

        let error = match map.get::<u64, CBOR>(2u64) {
            Some(cbor) => match cbor.as_case() {
                CBORCase::Text(s) => {
                    if s.is_empty() || s.len() > MAX_VC_RESULT_ERROR_LEN {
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
            None => return Err(TrustError::Codec("VcResult: missing key 2 (error)".into())),
        };

        let result = VcResult { accepted, error };
        if result.encode() != bytes {
            return Err(TrustError::Codec("noncanonical VcResult".into()));
        }
        Ok(result)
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
    time: prudent_core::clock::DecisionTime,
) -> Result<VerifiedClaim, TrustError> {
    let inner = negotiate_vc_inner(
        connection,
        is_initiator,
        local_vc,
        verifier,
        required_scope,
        time,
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
    time: prudent_core::clock::DecisionTime,
) -> Result<VerifiedClaim, TrustError> {
    // Validate caller-controlled evidence before opening a stream.
    let local_bytes = local_vc.encode()?;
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
        Ok(p) => verify_peer_vc(p, verifier, required_scope, time).await,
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

    // The peer exchange/FIN acknowledgement may outlive the evidence window.
    let claim = verify_outcome?;
    claim.check_time().map_err(|_| TrustError::PeerVcInvalid)?;
    Ok(claim)
}

/// Verify `peer_vc` against the admission verifier and return the
/// [`VerifiedClaim`] on success.
#[cfg(feature = "admission-trust")]
async fn verify_peer_vc(
    peer_vc: &VcPresentation,
    verifier: &Arc<Verifier>,
    required_scope: &Scope,
    time: prudent_core::clock::DecisionTime,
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
        evidence: prudent_admission::verifier::MembershipEvidence {
            envelope,
            chain,
            active_deltas: vec![],
            federation_groups: peer_vc
                .federation_groups_cbor
                .iter()
                .map(|bytes| {
                    LoggedEnvelope44::decode(bytes).map_err(|e| TrustError::Codec(e.to_string()))
                })
                .collect::<Result<_, _>>()?,
        },
        required_capability: required_scope.clone(),
        time,
    };

    verifier
        .verify_async(input)
        .await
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

/// Normalize only bounded input, then cap the normalized UTF-8 output. NFC can
/// expand a string (for example U+0344), so capping only before CBOR is unsafe.
#[cfg(feature = "admission-trust")]
fn bounded_diagnostic(value: &str) -> String {
    let mut result = String::new();
    for ch in truncate_at_char_boundary(value, MAX_VC_RESULT_ERROR_LEN).nfc() {
        if result.len() + ch.len_utf8() > MAX_VC_RESULT_ERROR_LEN {
            break;
        }
        result.push(ch);
    }
    result
}

// --- dCBOR decode helpers ---------------------------------------------------

#[cfg(feature = "admission-trust")]
fn exact_versioned_map(map: &Map, fields: usize, artifact: &str) -> Result<(), TrustError> {
    if map.len() != fields
        || !map
            .get::<u64, CBOR>(0u64)
            .is_some_and(|value| matches!(value.as_case(), CBORCase::Unsigned(1)))
    {
        return Err(TrustError::Codec(format!(
            "{artifact}: expected version 1 and exactly {fields} fields"
        )));
    }
    Ok(())
}

#[cfg(feature = "admission-trust")]
fn capped_bstr(value: &CBOR, field: &str) -> Result<Vec<u8>, TrustError> {
    let CBORCase::ByteString(bytes) = value.as_case() else {
        return Err(TrustError::Codec(format!("{field}: expected bstr")));
    };
    if bytes.len() > MAX_PRESENTED_CREDENTIAL_BYTES {
        return Err(TrustError::Codec(format!(
            "{field}: entry byte cap exceeded"
        )));
    }
    Ok(bytes.to_vec())
}

#[cfg(feature = "admission-trust")]
fn bstr_from_map(map: &Map, key: u64, field: &str) -> Result<Vec<u8>, TrustError> {
    let value = map
        .get::<u64, CBOR>(key)
        .ok_or_else(|| TrustError::Codec(format!("{field}: missing key {key}")))?;
    capped_bstr(&value, field)
}

#[cfg(feature = "admission-trust")]
fn bstr_array_from_map(
    map: &Map,
    key: u64,
    field: &str,
    limit: usize,
) -> Result<Vec<Vec<u8>>, TrustError> {
    let value = map
        .get::<u64, CBOR>(key)
        .ok_or_else(|| TrustError::Codec(format!("{field}: missing key {key}")))?;
    let CBORCase::Array(items) = value.as_case() else {
        return Err(TrustError::Codec(format!("{field}: expected array")));
    };
    if items.len() > limit {
        return Err(TrustError::Codec(format!(
            "{field}: evidence count exceeds {limit}"
        )));
    }
    items.iter().map(|item| capped_bstr(item, field)).collect()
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

    #[test]
    fn vc_result_caps_nfc_expansion_before_emitting_the_wire() {
        // 512 input bytes expand to 1024 bytes under NFC. The old pre-encode
        // cap emitted a result that its own decoder rejected.
        let result = VcResult {
            accepted: false,
            error: Some("\u{0344}".repeat(256)),
        };
        let bytes = result.encode();
        assert!(bytes.len() <= MAX_VC_RESULT_BYTES);
        let decoded = VcResult::decode(&bytes).unwrap();
        let diagnostic = decoded.error.unwrap();
        assert!(diagnostic.len() <= MAX_VC_RESULT_ERROR_LEN);
        assert!(unicode_normalization::is_nfc(&diagnostic));
    }
}

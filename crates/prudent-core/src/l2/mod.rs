//! prudent-l2 control-plane wire types (ADR-0084, `PROTOCOLS.md §9`).
//!
//! The prudent-l2 data plane (an end-to-end payload-encryption shim
//! over flat L2 substrates, first substrate unmodified batman-adv)
//! splits its wire surface in two:
//!
//! - **Data frames** (ethertype [`L2_ETHERTYPE_DATA`]) are packed
//!   binary — `[ver|flags][epoch u16 BE][counter u64 BE]` + AEAD
//!   ciphertext — NOT CBOR, for the same hot-path reason as the
//!   ADR-0048 inter-peer framing. Their codec lives in the plane-tier
//!   `prudent-l2` crate; the layout is pinned by `PROTOCOLS.md §9.2`
//!   and `spec/cddl/l2/data-frame.cddl` (structural enumeration only).
//! - **Control frames** (ethertype [`L2_ETHERTYPE_CTRL`]) are an
//!   ADR-0048-style leading-byte tag ‖ body, where every body is a
//!   canonical dCBOR map wrapped in a hybrid-signed
//!   [`HybridEnvelope44`](crate::codec::cose::HybridEnvelope44)
//!   (dual-verify; L4 — epochs persist past the 24 h COSE_Sign1
//!   ceiling, so single-alg signing is not permitted here). Those
//!   bodies are THIS module: [`PairwiseInit`], [`PairwiseResp`],
//!   [`BootNonceAnnouncement`], [`GroupEpochEnvelope`].
//!
//! # Domain separation (L25)
//!
//! Four tags, one per control frame, each with a shared
//! `*_signing_input` helper both signer and verifier call. All four
//! rows are pinned in the project-wide L25 table in
//! `codec::domain_separated`. Member keys are shared across at least
//! four protocols (L15), so the explicit tag — not the CBOR `"type"`
//! discriminator — is the primary cross-protocol-replay defense.
//!
//! # L7 size caps
//!
//! Every decode goes through `open_map_with_limit` with
//! [`MAX_L2_CONTROL_PAYLOAD`], and every fixed-width byte field is
//! exact-length-checked at decode (wrong length → discriminated
//! `CredentialError::WrongByteLen`). The `epoch` field is decoded as
//! `uint` and range-checked to u16 ([`L2WireError::EpochOutOfRange`]).

mod boot_nonce;
mod epoch_envelope;
mod pairwise;

pub use boot_nonce::{boot_nonce_signing_input, BootNonceAnnouncement, L2_BOOT_NONCE_DOMAIN_TAG};
pub use epoch_envelope::{
    group_epoch_signing_input, GroupEpochEnvelope, L2_GROUP_EPOCH_DOMAIN_TAG,
};
pub use pairwise::{
    pairwise_init_signing_input, pairwise_resp_signing_input, PairwiseInit, PairwiseResp,
    L2_PAIRWISE_INIT_DOMAIN_TAG, L2_PAIRWISE_RESP_DOMAIN_TAG,
};

use alloc::vec::Vec;

use dcbor::Map;

use crate::credentials::CredentialError;

/// Ethertype for prudent-l2 **data** frames — IEEE 802 Local
/// Experimental 1. `PROTOCOLS.md §9.1`; pending a registered ethertype.
pub const L2_ETHERTYPE_DATA: u16 = 0x88B5;

/// Ethertype for prudent-l2 **control** frames — IEEE 802 Local
/// Experimental 2. `PROTOCOLS.md §9.1`.
pub const L2_ETHERTYPE_CTRL: u16 = 0x88B6;

/// Data-frame format version carried in the shim header's `ver`
/// nibble. `PROTOCOLS.md §9.2`.
pub const L2_FRAME_VERSION: u8 = 1;

/// Control-frame leading-byte tag: pairwise KEM exchange message 1.
pub const CTRL_TAG_PAIRWISE_INIT: u8 = 0x01;
/// Control-frame leading-byte tag: pairwise KEM exchange message 2.
pub const CTRL_TAG_PAIRWISE_RESP: u8 = 0x02;
/// Control-frame leading-byte tag: boot-nonce announcement.
pub const CTRL_TAG_BOOT_NONCE: u8 = 0x03;
/// Control-frame leading-byte tag: group-DEK epoch envelope.
pub const CTRL_TAG_GROUP_EPOCH: u8 = 0x04;

/// L7 cap on any single decoded control-frame CBOR payload. The
/// largest body (a [`PairwiseResp`] with two 1120-byte hybrid-KEM
/// ciphertexts) is ~2.3 KiB; 8 KiB is generous headroom.
pub const MAX_L2_CONTROL_PAYLOAD: usize = 8 * 1024;

/// An IEEE 802 MAC address (6 bytes). On the wire: `bstr .size 6`.
///
/// A MAC's 46 usable bits are far too small for key-derived
/// addressing, so the MAC↔identity binding is directory-based (the
/// member VC binds it; ADR-0084 §3 "Identity") — the thumbprint field
/// beside it is always the primary identity.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct MacAddr(pub [u8; 6]);

/// MAC address wire length.
pub const MAC_LEN: usize = 6;

/// Boot-nonce length (`PROTOCOLS.md §9.6`): 8 random bytes drawn once
/// per boot, announced in a signed [`BootNonceAnnouncement`] so
/// per-sender group traffic keys never reuse a nonce space across
/// reboots.
pub const BOOT_NONCE_LEN: usize = 8;

/// Discriminated wire-format error for `prudent_core::l2` decoders
/// (L11). Mirrors `RoutingWireError`: shared decode failures flow
/// through [`CredentialError`]; l2-specific rejections get their own
/// variants.
#[derive(Debug, thiserror::Error)]
pub enum L2WireError {
    /// `type` discriminator field carried the wrong literal.
    #[error("wrong type discriminator: expected `{expected}`, got `{actual}`")]
    WrongTypeDiscriminator {
        expected: &'static str,
        actual: alloc::string::String,
    },

    /// The `epoch` field decoded as a uint that does not fit in u16.
    /// Epochs are u16 by contract (`PROTOCOLS.md §9.6`); wrap is a
    /// full re-establishment event, never modular comparison.
    #[error("epoch {actual} exceeds u16::MAX")]
    EpochOutOfRange { actual: u64 },

    /// Forwarded from the shared `prudent_core::credentials` decode
    /// surface — missing field, wrong CBOR shape, oversize
    /// string/bytes, dcbor parse failure, etc.
    #[error("credential layer rejected l2 wire-type payload: {0}")]
    Credential(#[from] CredentialError),
}

/// Extract a 6-byte MAC address field.
pub(crate) fn extract_mac(map: &Map, key: &'static str) -> Result<MacAddr, L2WireError> {
    let v = crate::credentials::extract_bytes(map, key, Some(MAC_LEN))?;
    let mut mac = [0u8; MAC_LEN];
    mac.copy_from_slice(&v);
    Ok(MacAddr(mac))
}

/// Extract the `epoch` field: wire shape `uint`, contract range u16.
pub(crate) fn extract_epoch(map: &Map, key: &'static str) -> Result<u16, L2WireError> {
    let raw = crate::credentials::extract_u64(map, key)?;
    u16::try_from(raw).map_err(|_| L2WireError::EpochOutOfRange { actual: raw })
}

/// Extract an exact-length byte field into a boxed fixed array
/// (KEM public keys / ciphertexts — large enough to box).
pub(crate) fn extract_bytes_boxed<const N: usize>(
    map: &Map,
    key: &'static str,
) -> Result<alloc::boxed::Box<[u8; N]>, L2WireError> {
    let v: Vec<u8> = crate::credentials::extract_bytes(map, key, Some(N))?;
    let mut out = alloc::boxed::Box::new([0u8; N]);
    out.copy_from_slice(&v);
    Ok(out)
}

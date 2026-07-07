//! Packed prudent-l2 data-frame codec (`PROTOCOLS.md §9.2`, ADR-0084).
//!
//! The on-wire layout after the 14-byte Ethernet header is packed
//! binary — NOT CBOR — for the same hot-path reason as the ADR-0048
//! inter-peer framing (`prudent_core::routing::framing`):
//!
//! ```text
//! [ver:4 | flags:4]   1 B
//! [key-epoch]         2 B  big-endian u16
//! [counter]           8 B  big-endian u64
//! [ciphertext]        var  AEAD(inner_ethertype ‖ payload)
//! [tag]              16 B  Poly1305 tag (part of ciphertext here)
//! ```
//!
//! Round-trip correctness is owned by this module's unit tests; the
//! layout is normatively pinned by `PROTOCOLS.md §9.2` and enumerated
//! (non-executably) in `spec/cddl/l2/data-frame.cddl`.

use prudent_core::l2::{MacAddr, L2_ETHERTYPE_DATA, L2_FRAME_VERSION};

use crate::error::L2FrameError;

/// Length of the packed shim header: `ver|flags(1) ‖ epoch(2) ‖ counter(8)`.
pub const SHIM_HEADER_LEN: usize = 11;

/// Length of the AEAD associated data (`PROTOCOLS.md §9.2`):
/// `dst(6) ‖ src(6) ‖ ethertype(2) ‖ ver|flags(1) ‖ epoch(2) ‖ counter(8)`.
pub const AAD_LEN: usize = 25;

/// ChaCha20-Poly1305 tag length (RFC 8439).
pub const AEAD_TAG_LEN: usize = 16;

/// L7 cap on the inner payload: 1500-byte MTU + 2-byte inner ethertype.
pub const MAX_INNER_PAYLOAD: usize = 1502;

/// L7 cap on the ciphertext (inner payload + tag).
pub const MAX_CIPHERTEXT_LEN: usize = MAX_INNER_PAYLOAD + AEAD_TAG_LEN;

/// Flags bit 0: the frame is group-keyed (1) vs pairwise (0).
pub const FLAG_GROUP_KEYED: u8 = 0b0000_0001;

/// Mask of the reserved flag bits (1–3); any set bit is a counted drop
/// (`PROTOCOLS.md §9.2`).
pub const FLAG_RESERVED_MASK: u8 = 0b0000_1110;

/// The parsed shim header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ShimHeader {
    /// Format version (the `ver` nibble); must equal [`L2_FRAME_VERSION`].
    pub ver: u8,
    /// The `flags` nibble.
    pub flags: u8,
    /// Key epoch (`PROTOCOLS.md §9.6`).
    pub epoch: u16,
    /// Per-key AEAD counter (nonce low half).
    pub counter: u64,
}

impl ShimHeader {
    /// Whether the frame is group-keyed (flags bit 0).
    pub fn is_group_keyed(&self) -> bool {
        self.flags & FLAG_GROUP_KEYED != 0
    }

    fn to_ver_flags_byte(self) -> u8 {
        (self.ver << 4) | (self.flags & 0x0F)
    }
}

/// A borrowed view over a decoded data frame — the shim header plus a
/// slice into the caller's buffer for the ciphertext (zero-copy).
#[derive(Clone, Copy, Debug)]
pub struct DataFrameRef<'a> {
    pub dst: MacAddr,
    pub src: MacAddr,
    pub header: ShimHeader,
    /// `AEAD(inner_ethertype ‖ payload) ‖ tag`.
    pub ciphertext: &'a [u8],
}

/// Build the 25-byte AEAD associated data for a frame. Binds the
/// cleartext Ethernet + shim header so MAC spoofing of an otherwise
/// valid ciphertext fails authentication (`PROTOCOLS.md §9.2`).
pub fn aad_bytes(dst: MacAddr, src: MacAddr, header: &ShimHeader) -> [u8; AAD_LEN] {
    let mut aad = [0u8; AAD_LEN];
    aad[0..6].copy_from_slice(&dst.0);
    aad[6..12].copy_from_slice(&src.0);
    aad[12..14].copy_from_slice(&L2_ETHERTYPE_DATA.to_be_bytes());
    aad[14] = header.to_ver_flags_byte();
    aad[15..17].copy_from_slice(&header.epoch.to_be_bytes());
    aad[17..25].copy_from_slice(&header.counter.to_be_bytes());
    aad
}

/// Encode a full data frame (14-byte Ethernet header + shim header +
/// ciphertext) into `out`. `ciphertext` must already include the AEAD
/// tag. Ethertype is fixed to [`L2_ETHERTYPE_DATA`].
pub fn encode_data_frame(
    dst: MacAddr,
    src: MacAddr,
    header: &ShimHeader,
    ciphertext: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), L2FrameError> {
    if header.ver != L2_FRAME_VERSION {
        return Err(L2FrameError::UnsupportedVersion { ver: header.ver });
    }
    if header.flags & FLAG_RESERVED_MASK != 0 {
        return Err(L2FrameError::ReservedFlagSet {
            flags: header.flags,
        });
    }
    if ciphertext.len() > MAX_CIPHERTEXT_LEN {
        return Err(L2FrameError::FrameTooLarge {
            actual: ciphertext.len(),
            max: MAX_CIPHERTEXT_LEN,
        });
    }
    out.clear();
    out.reserve(14 + SHIM_HEADER_LEN + ciphertext.len());
    out.extend_from_slice(&dst.0);
    out.extend_from_slice(&src.0);
    out.extend_from_slice(&L2_ETHERTYPE_DATA.to_be_bytes());
    out.push(header.to_ver_flags_byte());
    out.extend_from_slice(&header.epoch.to_be_bytes());
    out.extend_from_slice(&header.counter.to_be_bytes());
    out.extend_from_slice(ciphertext);
    Ok(())
}

/// Decode a full Ethernet + shim frame. Validates the ethertype,
/// version, reserved flag bits (MBZ), and the L7 ciphertext cap; all
/// failures are discriminated (L11) so the caller counts the right
/// drop reason.
pub fn decode_data_frame(bytes: &[u8]) -> Result<DataFrameRef<'_>, L2FrameError> {
    // 14-byte Ethernet header + 11-byte shim header + at least the tag.
    const MIN: usize = 14 + SHIM_HEADER_LEN + AEAD_TAG_LEN;
    if bytes.len() < MIN {
        return Err(L2FrameError::FrameTooShort {
            actual: bytes.len(),
            min: MIN,
        });
    }
    let mut dst = [0u8; 6];
    dst.copy_from_slice(&bytes[0..6]);
    let mut src = [0u8; 6];
    src.copy_from_slice(&bytes[6..12]);
    let ethertype = u16::from_be_bytes([bytes[12], bytes[13]]);
    if ethertype != L2_ETHERTYPE_DATA {
        return Err(L2FrameError::UnknownEthertype { ethertype });
    }
    let ver_flags = bytes[14];
    let ver = ver_flags >> 4;
    let flags = ver_flags & 0x0F;
    if ver != L2_FRAME_VERSION {
        return Err(L2FrameError::UnsupportedVersion { ver });
    }
    if flags & FLAG_RESERVED_MASK != 0 {
        return Err(L2FrameError::ReservedFlagSet { flags });
    }
    let epoch = u16::from_be_bytes([bytes[15], bytes[16]]);
    let counter = u64::from_be_bytes(bytes[17..25].try_into().expect("8 bytes"));
    let ciphertext = &bytes[25..];
    if ciphertext.len() > MAX_CIPHERTEXT_LEN {
        return Err(L2FrameError::FrameTooLarge {
            actual: ciphertext.len(),
            max: MAX_CIPHERTEXT_LEN,
        });
    }
    Ok(DataFrameRef {
        dst: MacAddr(dst),
        src: MacAddr(src),
        header: ShimHeader {
            ver,
            flags,
            epoch,
            counter,
        },
        ciphertext,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(group: bool) -> ShimHeader {
        ShimHeader {
            ver: L2_FRAME_VERSION,
            flags: if group { FLAG_GROUP_KEYED } else { 0 },
            epoch: 7,
            counter: 0x0102_0304_0506_0708,
        }
    }

    #[test]
    fn round_trip() {
        let dst = MacAddr([0x11; 6]);
        let src = MacAddr([0x22; 6]);
        let ct = vec![0xAB; 100];
        let mut out = Vec::new();
        encode_data_frame(dst, src, &header(true), &ct, &mut out).unwrap();
        assert_eq!(out.len(), 14 + SHIM_HEADER_LEN + ct.len());

        let f = decode_data_frame(&out).unwrap();
        assert_eq!(f.dst, dst);
        assert_eq!(f.src, src);
        assert_eq!(f.header, header(true));
        assert!(f.header.is_group_keyed());
        assert_eq!(f.ciphertext, &ct[..]);
    }

    #[test]
    fn aad_binds_the_cleartext_header() {
        let h = header(false);
        let a = aad_bytes(MacAddr([1; 6]), MacAddr([2; 6]), &h);
        // Spoofing either MAC or any header field changes the AAD.
        let b = aad_bytes(MacAddr([9; 6]), MacAddr([2; 6]), &h);
        assert_ne!(a, b);
        let mut h2 = h;
        h2.counter += 1;
        assert_ne!(a, aad_bytes(MacAddr([1; 6]), MacAddr([2; 6]), &h2));
        assert_eq!(a.len(), AAD_LEN);
    }

    #[test]
    fn decode_rejects_unknown_ethertype() {
        let mut out = Vec::new();
        encode_data_frame(
            MacAddr([1; 6]),
            MacAddr([2; 6]),
            &header(false),
            &[0; 32],
            &mut out,
        )
        .unwrap();
        // Corrupt the ethertype to 0x0800 (IPv4).
        out[12] = 0x08;
        out[13] = 0x00;
        assert!(matches!(
            decode_data_frame(&out),
            Err(L2FrameError::UnknownEthertype { ethertype: 0x0800 })
        ));
    }

    #[test]
    fn decode_rejects_reserved_flag() {
        let mut out = Vec::new();
        encode_data_frame(
            MacAddr([1; 6]),
            MacAddr([2; 6]),
            &header(false),
            &[0; 32],
            &mut out,
        )
        .unwrap();
        // Set reserved flag bit 1.
        out[14] |= 0b0000_0010;
        assert!(matches!(
            decode_data_frame(&out),
            Err(L2FrameError::ReservedFlagSet { .. })
        ));
    }

    #[test]
    fn decode_rejects_wrong_version() {
        let mut out = Vec::new();
        encode_data_frame(
            MacAddr([1; 6]),
            MacAddr([2; 6]),
            &header(false),
            &[0; 32],
            &mut out,
        )
        .unwrap();
        out[14] = (2 << 4) | (out[14] & 0x0F); // ver = 2
        assert!(matches!(
            decode_data_frame(&out),
            Err(L2FrameError::UnsupportedVersion { ver: 2 })
        ));
    }

    #[test]
    fn decode_rejects_too_short() {
        assert!(matches!(
            decode_data_frame(&[0u8; 20]),
            Err(L2FrameError::FrameTooShort { .. })
        ));
    }

    #[test]
    fn encode_rejects_reserved_flag() {
        let mut h = header(false);
        h.flags = 0b0000_0100;
        let mut out = Vec::new();
        assert!(matches!(
            encode_data_frame(MacAddr([1; 6]), MacAddr([2; 6]), &h, &[0; 8], &mut out),
            Err(L2FrameError::ReservedFlagSet { .. })
        ));
    }
}

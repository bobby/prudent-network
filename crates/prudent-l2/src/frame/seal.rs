//! Frame AEAD seal/open (ADR-0084 §2, `PROTOCOLS.md §9.2/§9.4`).
//!
//! `seal` encrypts `inner_ethertype ‖ payload` under a [`TrafficKey`]
//! with ChaCha20-Poly1305; the 12-byte nonce is `nonce_salt(4) ‖
//! counter_be(8)` (D3 — salt derived from the key schedule, counter in
//! the shim header) and the AAD binds the cleartext header. `open`
//! reverses it. The counter is caller-managed (per-key monotonic); a
//! wrap is refused (`PROTOCOLS.md §9.4`).

use chacha20poly1305::aead::generic_array::GenericArray;
use chacha20poly1305::aead::{Aead as _, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit as _};
use prudent_admission::agents::l2_shim::keys::TrafficKey;
use prudent_core::l2::MacAddr;

use super::codec::{aad_bytes, ShimHeader, MAX_INNER_PAYLOAD};
use crate::error::L2FrameError;

/// Compose the 12-byte AEAD nonce from a traffic key's salt and the
/// frame counter (`PROTOCOLS.md §9.4`).
fn nonce(key: &TrafficKey, counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[0..4].copy_from_slice(&key.nonce_salt());
    n[4..12].copy_from_slice(&counter.to_be_bytes());
    n
}

/// Encrypt `inner_ethertype ‖ payload` into `ciphertext_out` (which
/// receives the AEAD output including the 16-byte tag) and return the
/// shim header to prepend. `flags` carries the group-keyed bit; the
/// caller supplies dst/src (for the AAD) and the per-key `counter`.
#[allow(clippy::too_many_arguments)]
pub fn seal(
    key: &TrafficKey,
    dst: MacAddr,
    src: MacAddr,
    epoch: u16,
    counter: u64,
    flags: u8,
    inner_ethertype: u16,
    payload: &[u8],
    ciphertext_out: &mut Vec<u8>,
) -> Result<ShimHeader, L2FrameError> {
    if counter == u64::MAX {
        return Err(L2FrameError::CounterWrapRefused);
    }
    if payload.len() + 2 > MAX_INNER_PAYLOAD {
        return Err(L2FrameError::InnerPayloadTooLarge {
            actual: payload.len() + 2,
            max: MAX_INNER_PAYLOAD,
        });
    }
    let header = ShimHeader {
        ver: prudent_core::l2::L2_FRAME_VERSION,
        flags,
        epoch,
        counter,
    };
    let aad = aad_bytes(dst, src, &header);

    let mut plaintext = Vec::with_capacity(2 + payload.len());
    plaintext.extend_from_slice(&inner_ethertype.to_be_bytes());
    plaintext.extend_from_slice(payload);

    let cipher = ChaCha20Poly1305::new(GenericArray::from_slice(key.key()));
    let n = nonce(key, counter);
    let ct = cipher
        .encrypt(
            GenericArray::from_slice(&n),
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| L2FrameError::AuthFailed)?;
    ciphertext_out.clear();
    ciphertext_out.extend_from_slice(&ct);
    Ok(header)
}

/// Decrypt a frame's ciphertext, returning `(inner_ethertype, payload)`.
/// The AAD is recomputed from the (cleartext) header + MACs, so a
/// spoofed MAC or mutated header fails authentication (`AuthFailed`).
pub fn open(
    key: &TrafficKey,
    dst: MacAddr,
    src: MacAddr,
    header: &ShimHeader,
    ciphertext: &[u8],
) -> Result<(u16, Vec<u8>), L2FrameError> {
    let aad = aad_bytes(dst, src, header);
    let cipher = ChaCha20Poly1305::new(GenericArray::from_slice(key.key()));
    let n = nonce(key, header.counter);
    let pt = cipher
        .decrypt(
            GenericArray::from_slice(&n),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| L2FrameError::AuthFailed)?;
    if pt.len() < 2 {
        return Err(L2FrameError::AuthFailed);
    }
    let inner = u16::from_be_bytes([pt[0], pt[1]]);
    Ok((inner, pt[2..].to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use prudent_admission::agents::l2_shim::keys::group_traffic_key;

    fn key() -> TrafficKey {
        group_traffic_key(&[0x11; 32], MacAddr([1; 6]), &[0xA0; 8]).unwrap()
    }

    #[test]
    fn seal_open_round_trip() {
        let k = key();
        let dst = MacAddr([0xDD; 6]);
        let src = MacAddr([0x55; 6]);
        let payload = b"cursor on target";
        let mut ct = Vec::new();
        let header = seal(&k, dst, src, 3, 42, 0, 0x0800, payload, &mut ct).unwrap();
        assert_eq!(header.counter, 42);

        let (inner, pt) = open(&k, dst, src, &header, &ct).unwrap();
        assert_eq!(inner, 0x0800);
        assert_eq!(pt, payload);
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let k = key();
        let dst = MacAddr([0xDD; 6]);
        let src = MacAddr([0x55; 6]);
        let mut ct = Vec::new();
        let header = seal(&k, dst, src, 3, 1, 0, 0x0800, b"x", &mut ct).unwrap();
        ct[0] ^= 0x01;
        assert!(matches!(
            open(&k, dst, src, &header, &ct),
            Err(L2FrameError::AuthFailed)
        ));
    }

    #[test]
    fn spoofed_src_mac_fails_auth() {
        let k = key();
        let dst = MacAddr([0xDD; 6]);
        let src = MacAddr([0x55; 6]);
        let mut ct = Vec::new();
        let header = seal(&k, dst, src, 3, 1, 0, 0x0800, b"x", &mut ct).unwrap();
        // Opening with a different src MAC recomputes a different AAD →
        // authentication fails.
        assert!(matches!(
            open(&k, dst, MacAddr([0x99; 6]), &header, &ct),
            Err(L2FrameError::AuthFailed)
        ));
    }

    #[test]
    fn counter_wrap_refused() {
        let k = key();
        let mut ct = Vec::new();
        assert!(matches!(
            seal(
                &k,
                MacAddr([1; 6]),
                MacAddr([2; 6]),
                0,
                u64::MAX,
                0,
                0,
                b"x",
                &mut ct
            ),
            Err(L2FrameError::CounterWrapRefused)
        ));
    }
}

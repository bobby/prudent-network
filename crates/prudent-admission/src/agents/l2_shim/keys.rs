//! Key schedule for the prudent-l2 shim (ADR-0084 §3, `PROTOCOLS.md
//! §9.4/§9.7`).
//!
//! Every traffic/session key is one HKDF-SHA256 Expand of **36 bytes**
//! = `key(32) ‖ nonce_salt(4)` (D3 — the 12-byte AEAD nonce is
//! `nonce_salt ‖ counter_be`, so the salt is derived, never
//! wire-carried). Keys are `Zeroizing` (L10); comparison is
//! constant-time (`subtle`) since a [`TrafficKey`] is secret material.

use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::error::L2ShimError;
use prudent_core::l2::{BootNonceAnnouncement, MacAddr};

/// HKDF info for per-direction pairwise session keys (`PROTOCOLS.md
/// §9.7`); the direction byte + transcript hash are appended.
pub const PAIRWISE_SK_INFO: &[u8] = b"prudent-l2-pairwise-sk-v1";
/// HKDF info for per-sender group traffic keys.
pub const GROUP_TK_INFO: &[u8] = b"prudent-l2-group-tk-v1";

/// Direction byte: initiator → responder.
pub const DIR_INITIATOR_TO_RESPONDER: u8 = 0x00;
/// Direction byte: responder → initiator.
pub const DIR_RESPONDER_TO_INITIATOR: u8 = 0x01;

const HKDF_OUT_LEN: usize = 36; // key(32) ‖ nonce_salt(4)

/// A single directional AEAD traffic key + its derived nonce salt.
/// The 32-byte key is zeroized on drop (L10).
#[derive(Clone)]
pub struct TrafficKey {
    key: Zeroizing<[u8; 32]>,
    nonce_salt: [u8; 4],
}

impl TrafficKey {
    /// The 32-byte ChaCha20-Poly1305 key.
    pub fn key(&self) -> &[u8; 32] {
        &self.key
    }

    /// The 4-byte nonce salt; the 12-byte AEAD nonce is
    /// `nonce_salt ‖ counter.to_be_bytes()`.
    pub fn nonce_salt(&self) -> [u8; 4] {
        self.nonce_salt
    }

    /// Constant-time equality over the key material — for tests /
    /// assertions only; never `==` on secret material (timing oracle).
    pub fn ct_eq(&self, other: &Self) -> bool {
        let k: bool = self.key.ct_eq(other.key.as_slice()).into();
        let s: bool = self.nonce_salt.ct_eq(&other.nonce_salt).into();
        k && s
    }

    /// Split one 36-byte HKDF Expand output into `key(32) ‖ salt(4)`.
    fn from_okm(okm: &[u8; HKDF_OUT_LEN]) -> Self {
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&okm[..32]);
        let mut nonce_salt = [0u8; 4];
        nonce_salt.copy_from_slice(&okm[32..]);
        Self { key, nonce_salt }
    }
}

/// One HKDF-SHA256 Expand of `ikm` under `info` → a [`TrafficKey`].
fn expand(ikm: &[u8], info: &[u8]) -> Result<TrafficKey, L2ShimError> {
    let hk = Hkdf::<Sha256>::new(None, ikm);
    let mut okm = Zeroizing::new([0u8; HKDF_OUT_LEN]);
    hk.expand(info, okm.as_mut_slice())
        .map_err(|_| L2ShimError::Hkdf {
            context: "traffic key",
        })?;
    Ok(TrafficKey::from_okm(&okm))
}

/// Per-sender group traffic key: `HKDF(ikm = DEK_epoch, info =
/// GROUP_TK_INFO ‖ src_mac ‖ boot_nonce)` (ADR-0084 §3 — N senders
/// never share a nonce space; boot_nonce separates reboots).
pub fn group_traffic_key(
    dek: &[u8; 32],
    src_mac: MacAddr,
    boot_nonce: &[u8; 8],
) -> Result<TrafficKey, L2ShimError> {
    let mut info = Vec::with_capacity(GROUP_TK_INFO.len() + 6 + 8);
    info.extend_from_slice(GROUP_TK_INFO);
    info.extend_from_slice(&src_mac.0);
    info.extend_from_slice(boot_nonce);
    expand(dek, &info)
}

/// Both directional session keys for a pairwise SA.
pub struct SessionKeys {
    /// Key for frames this node sends.
    pub tx: TrafficKey,
    /// Key for frames this node receives.
    pub rx: TrafficKey,
}

/// Derive both directional pairwise session keys from the two KEM
/// shared secrets and the exchange transcript.
///
/// `ikm = ss_eph ‖ ss_static`; `info = PAIRWISE_SK_INFO ‖ direction ‖
/// transcript`. The initiator's tx is the initiator→responder
/// direction; the responder's tx is the reverse. Passing
/// `i_am_initiator` swaps tx/rx so both sides agree.
pub fn pairwise_session_keys(
    ss_eph: &[u8; 32],
    ss_static: &[u8; 32],
    transcript: &[u8; 32],
    i_am_initiator: bool,
) -> Result<SessionKeys, L2ShimError> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(ss_eph);
    ikm[32..].copy_from_slice(ss_static);

    let i2r = expand_directional(&ikm, DIR_INITIATOR_TO_RESPONDER, transcript)?;
    let r2i = expand_directional(&ikm, DIR_RESPONDER_TO_INITIATOR, transcript)?;

    Ok(if i_am_initiator {
        SessionKeys { tx: i2r, rx: r2i }
    } else {
        SessionKeys { tx: r2i, rx: i2r }
    })
}

fn expand_directional(
    ikm: &[u8; 64],
    direction: u8,
    transcript: &[u8; 32],
) -> Result<TrafficKey, L2ShimError> {
    let mut info = Vec::with_capacity(PAIRWISE_SK_INFO.len() + 1 + 32);
    info.extend_from_slice(PAIRWISE_SK_INFO);
    info.push(direction);
    info.extend_from_slice(transcript);
    expand(ikm, &info)
}

/// Bind the two exchange messages into the session transcript hash:
/// `SHA-256(init_payload ‖ resp_payload)`.
pub fn exchange_transcript(init_payload: &[u8], resp_payload: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(init_payload);
    h.update(resp_payload);
    let out = h.finalize();
    let mut t = [0u8; 32];
    t.copy_from_slice(&out);
    t
}

/// A sender's boot-nonce state as learned from its announcement.
/// Receivers require per-sender `issued_at_ms` monotonicity (ADR-0084
/// §3); a non-monotonic replay is rejected and counted (L11).
#[derive(Clone, Copy, Debug)]
pub struct BootNonceRecord {
    pub boot_nonce: [u8; 8],
    pub issued_at_ms: u64,
}

impl BootNonceRecord {
    /// Accept a fresh announcement iff it is strictly newer than the
    /// last one seen from this sender.
    pub fn accepts(prev: Option<&BootNonceRecord>, msg: &BootNonceAnnouncement) -> bool {
        match prev {
            None => true,
            Some(p) => msg.issued_at_ms > p.issued_at_ms,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_traffic_key_separates_senders_and_boots() {
        let dek = [0x11; 32];
        let a = group_traffic_key(&dek, MacAddr([1, 1, 1, 1, 1, 1]), &[0xA0; 8]).unwrap();
        let b = group_traffic_key(&dek, MacAddr([2, 2, 2, 2, 2, 2]), &[0xA0; 8]).unwrap();
        let c = group_traffic_key(&dek, MacAddr([1, 1, 1, 1, 1, 1]), &[0xB0; 8]).unwrap();
        // Distinct src MAC and distinct boot nonce both change the key.
        assert!(!a.ct_eq(&b));
        assert!(!a.ct_eq(&c));
        // Same inputs are deterministic.
        let a2 = group_traffic_key(&dek, MacAddr([1, 1, 1, 1, 1, 1]), &[0xA0; 8]).unwrap();
        assert!(a.ct_eq(&a2));
    }

    #[test]
    fn nonce_salt_is_derived_not_zero() {
        let k = group_traffic_key(&[0x22; 32], MacAddr([9; 6]), &[0xCD; 8]).unwrap();
        // Overwhelmingly unlikely to be all-zero if actually derived.
        assert_ne!(k.nonce_salt(), [0u8; 4]);
    }

    #[test]
    fn pairwise_keys_agree_across_the_two_sides() {
        let ss_eph = [0x33; 32];
        let ss_static = [0x44; 32];
        let transcript = [0x55; 32];
        let init = pairwise_session_keys(&ss_eph, &ss_static, &transcript, true).unwrap();
        let resp = pairwise_session_keys(&ss_eph, &ss_static, &transcript, false).unwrap();
        // Initiator's tx == responder's rx, and vice versa.
        assert!(init.tx.ct_eq(&resp.rx));
        assert!(init.rx.ct_eq(&resp.tx));
        // The two directions are distinct keys.
        assert!(!init.tx.ct_eq(&init.rx));
    }

    #[test]
    fn boot_nonce_monotonicity() {
        let msg = |ts: u64| BootNonceAnnouncement {
            sender_thumbprint: [0; 32],
            src_mac: MacAddr([0; 6]),
            boot_nonce: [0; 8],
            issued_at_ms: ts,
        };
        assert!(BootNonceRecord::accepts(None, &msg(100)));
        let rec = BootNonceRecord {
            boot_nonce: [0; 8],
            issued_at_ms: 100,
        };
        assert!(BootNonceRecord::accepts(Some(&rec), &msg(101)));
        assert!(!BootNonceRecord::accepts(Some(&rec), &msg(100)));
        assert!(!BootNonceRecord::accepts(Some(&rec), &msg(99)));
    }
}

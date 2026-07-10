//! Pairwise SA state machine (ADR-0084 §3/§4).
//!
//! Per-peer unicast security associations: a two-message signed
//! hybrid-KEM exchange yields per-direction session keys (true E2E —
//! a relay holds no key for transiting unicast). The manager is a
//! synchronous, no-I/O state machine (L18/L26: all entropy and the
//! wall clock are caller-supplied); the `prudent-l2d` daemon drives it
//! from arriving control frames and the tick loop.
//!
//! - **Establishment:** `initiate` → `PairwiseInit`; the peer's
//!   `handle_init` → `PairwiseResp` (responder derives keys); the
//!   initiator's `handle_resp` completes (initiator derives the same
//!   keys). Both KEM legs feed the schedule: an ephemeral leg (forward
//!   secrecy) and a static leg (authenticates the initiator to its
//!   VC-bound identity).
//! - **Simultaneous init tiebreak:** if both peers initiate, the
//!   **lower thumbprint** is the initiator; the higher yields.
//! - **Revocation:** `on_revocation` tears the SA down immediately —
//!   no grace for unicast (ADR-0084 §5).
//! - **Rekey:** `tick` flags SAs whose generation changed or whose
//!   `REKEY_AFTER_MS` lifetime elapsed.

use std::collections::BTreeMap;

use zeroize::Zeroizing;

use super::error::L2ShimError;
use super::keys::{exchange_transcript, pairwise_session_keys, SessionKeys};
use prudent_core::crypto::hybrid_kem::{self, KEY_MATERIAL_LEN, PUBLIC_KEY_LEN, X25519_SCALAR_LEN};
use prudent_core::identity::PubkeyThumbprint;
use prudent_core::l2::{MacAddr, PairwiseInit, PairwiseResp};

/// Pairwise SA lifetime before a proactive rekey (`PROTOCOLS.md §9.6`).
pub const REKEY_AFTER_MS: u64 = 3_600_000;

/// Why an SA was torn down (L11).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TeardownReason {
    /// The peer's identity was revoked (immediate, no grace).
    Revoked,
    /// A rekey is due (generation change or lifetime elapsed); the
    /// old SA is retired as a fresh exchange begins.
    Rekey,
}

/// The caller's own static KEM secrets (from its `SecretKeyBundle`) —
/// borrowed per call so the manager holds no long-lived key copies.
pub struct StaticKemSecret<'a> {
    /// X25519 static scalar bytes (`StaticSecret::to_bytes`).
    pub x25519_scalar: &'a [u8; X25519_SCALAR_LEN],
    /// The member's ML-KEM-768 decapsulation key.
    pub mlkem_dk: &'a ml_kem::DecapsulationKey768,
}

enum SaState {
    /// An init was sent; awaiting the peer's resp. Holds the ephemeral
    /// KEM secret (zeroized on drop) and the init payload for the
    /// transcript.
    InitSent {
        init_id: [u8; 16],
        eph_material: Zeroizing<[u8; KEY_MATERIAL_LEN]>,
        init_payload: Vec<u8>,
        generation: u64,
    },
    /// The SA is live.
    Established {
        keys: SessionKeys,
        established_at_ms: u64,
        generation: u64,
    },
}

/// Per-peer pairwise SA manager.
#[derive(Default)]
pub struct PairwiseSaManager {
    sas: BTreeMap<PubkeyThumbprint, SaState>,
    /// Per-initiator anti-replay watermark: the highest `issued_at_ms` of an
    /// authentic [`PairwiseInit`] this node has accepted (as responder) from
    /// that initiator (ADR-0084 §3). A later init must be strictly newer;
    /// the watermark is monotonic and never cleared (a teardown/revocation
    /// must not re-open the replay window). Mirrors the boot-nonce
    /// `last_boot_issued` gate in `prudent-l2::control`.
    last_init: BTreeMap<PubkeyThumbprint, u64>,
}

/// An SA the `tick` sweep flagged for action.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RekeyFlag {
    pub peer: PubkeyThumbprint,
    pub reason: TeardownReason,
}

impl PairwiseSaManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether an SA to `peer` is currently established.
    pub fn is_established(&self, peer: &PubkeyThumbprint) -> bool {
        matches!(self.sas.get(peer), Some(SaState::Established { .. }))
    }

    /// Begin an exchange with `peer`. `eph_material` (96 bytes) and
    /// `init_id` (16 bytes) are caller-supplied entropy (L26). Replaces
    /// any prior in-flight or established SA to that peer.
    #[allow(clippy::too_many_arguments)]
    pub fn initiate(
        &mut self,
        my_thumb: PubkeyThumbprint,
        my_mac: MacAddr,
        peer: PubkeyThumbprint,
        now_ms: u64,
        generation: u64,
        eph_material: [u8; KEY_MATERIAL_LEN],
        init_id: [u8; 16],
    ) -> PairwiseInit {
        let eph = hybrid_kem::keypair_from_material(&eph_material);
        let mut eph_kem_pub = Box::new([0u8; PUBLIC_KEY_LEN]);
        eph_kem_pub.copy_from_slice(eph.public.as_slice());
        let msg = PairwiseInit {
            init_id,
            initiator_thumbprint: my_thumb.0,
            responder_thumbprint: peer.0,
            initiator_mac: my_mac,
            eph_kem_pub,
            issued_at_ms: now_ms,
        };
        let init_payload = msg.encode_payload();
        self.sas.insert(
            peer,
            SaState::InitSent {
                init_id,
                eph_material: Zeroizing::new(eph_material),
                init_payload,
                generation,
            },
        );
        msg
    }

    /// Responder path. Encapsulate to the initiator's ephemeral key
    /// (from `msg`) and to its static VC-bound key (`peer_static_pub` =
    /// `x25519_pk ‖ mlkem_ek`), derive the session keys, and produce
    /// the resp. `*_entropy` pairs are caller-supplied (L26): each is
    /// `(x25519_ephemeral_scalar, mlkem_encaps_randomness)`.
    ///
    /// Simultaneous-init tiebreak: if we already hold an in-flight init
    /// to this peer and our thumbprint is **lower**, we are the
    /// initiator and reject their init (`PairwiseState`), leaving our
    /// exchange to complete.
    #[allow(clippy::too_many_arguments)]
    pub fn handle_init(
        &mut self,
        my_thumb: PubkeyThumbprint,
        my_mac: MacAddr,
        msg: &PairwiseInit,
        peer_static_pub: &[u8],
        now_ms: u64,
        generation: u64,
        eph_entropy: (&[u8; 32], &[u8; 32]),
        static_entropy: (&[u8; 32], &[u8; 32]),
    ) -> Result<PairwiseResp, L2ShimError> {
        // The init is addressed to a specific responder; a node that is
        // not that responder must ignore it. On a shared broadcast
        // substrate (802.11s MBSS / batman-adv multicast) the frame
        // reaches every member, so without this check a stray or
        // replayed init forces every other member into two full KEM
        // encapsulations and pollutes its SA table. (Thumbprints are
        // public identifiers, so a plain comparison is fine here.)
        if msg.responder_thumbprint != my_thumb.0 {
            return Err(L2ShimError::PairwiseState(
                "init addressed to a different responder thumbprint",
            ));
        }

        let peer = PubkeyThumbprint(msg.initiator_thumbprint);

        // Anti-replay (ADR-0084 §3, L9/L11). The caller has already verified
        // the init's hybrid signature, so an init reaching here is authentic;
        // an attacker's only lever is to *replay* a captured valid init,
        // which would otherwise force a full re-establish (fresh KEM each
        // time) — a bounded rekey-DoS. Require the `issued_at_ms` to be
        // strictly newer than the last init accepted from this initiator.
        // An exact duplicate (`== last`, e.g. a link-layer broadcast dup) is
        // a benign no-op — reported as `PairwiseState` (→ no reply, no
        // counter), never re-establishing. A strictly-older `issued_at` is a
        // genuine replay/reorder, surfaced distinctly for a dedicated drop
        // counter (L28). Mirrors `apply_boot_nonce`. The watermark is
        // advanced here — before the tiebreak and the expensive KEM work —
        // so a replay is rejected even when this init is yielded below.
        if let Some(last) = self.last_init.get(&peer) {
            if msg.issued_at_ms == *last {
                return Err(L2ShimError::PairwiseState(
                    "pairwise init duplicate (issued_at == last): benign, no re-establish",
                ));
            }
            if msg.issued_at_ms < *last {
                return Err(L2ShimError::PairwiseInitReplay);
            }
        }
        self.last_init.insert(peer, msg.issued_at_ms);

        if matches!(self.sas.get(&peer), Some(SaState::InitSent { .. })) && my_thumb.0 < peer.0 {
            return Err(L2ShimError::PairwiseState(
                "simultaneous init: lower thumbprint is initiator, yielding responder init",
            ));
        }

        let (eph_ss, ct_eph) =
            hybrid_kem::encapsulate(msg.eph_kem_pub.as_slice(), eph_entropy.0, eph_entropy.1)?;
        let (static_ss, ct_static) =
            hybrid_kem::encapsulate(peer_static_pub, static_entropy.0, static_entropy.1)?;

        let resp = PairwiseResp {
            init_id: msg.init_id,
            kem_ct_eph: ct_eph,
            kem_ct_static: ct_static,
            responder_mac: my_mac,
            issued_at_ms: now_ms,
        };
        let transcript = exchange_transcript(&msg.encode_payload(), &resp.encode_payload());
        // Responder is NOT the initiator.
        let keys = pairwise_session_keys(&eph_ss, &static_ss, &transcript, false)?;
        self.sas.insert(
            peer,
            SaState::Established {
                keys,
                established_at_ms: now_ms,
                generation,
            },
        );
        Ok(resp)
    }

    /// Initiator path. Decapsulate the ephemeral ct with the stored
    /// ephemeral secret and the static ct with our own static KEM
    /// secret, derive the (matching) session keys, and go Established.
    pub fn handle_resp(
        &mut self,
        peer: PubkeyThumbprint,
        msg: &PairwiseResp,
        my_static: &StaticKemSecret<'_>,
        now_ms: u64,
    ) -> Result<(), L2ShimError> {
        let (eph_material, init_payload, generation) = match self.sas.get(&peer) {
            Some(SaState::InitSent {
                init_id,
                eph_material,
                init_payload,
                generation,
                ..
            }) if *init_id == msg.init_id => {
                (eph_material.clone(), init_payload.clone(), *generation)
            }
            _ => {
                return Err(L2ShimError::PairwiseState(
                    "resp does not match an in-flight init for this peer",
                ))
            }
        };

        let eph_ss = hybrid_kem::decapsulate(msg.kem_ct_eph.as_slice(), &eph_material)?;
        let static_ss = hybrid_kem::decapsulate_with_keys(
            msg.kem_ct_static.as_slice(),
            my_static.x25519_scalar,
            my_static.mlkem_dk,
        )?;
        let transcript = exchange_transcript(&init_payload, &msg.encode_payload());
        // Initiator IS the initiator.
        let keys = pairwise_session_keys(&eph_ss, &static_ss, &transcript, true)?;
        self.sas.insert(
            peer,
            SaState::Established {
                keys,
                established_at_ms: now_ms,
                generation,
            },
        );
        Ok(())
    }

    /// Borrow the established session keys for `peer` (the daemon's
    /// seal/open path), if any.
    pub fn session_keys(&self, peer: &PubkeyThumbprint) -> Option<&SessionKeys> {
        match self.sas.get(peer) {
            Some(SaState::Established { keys, .. }) => Some(keys),
            _ => None,
        }
    }

    /// Immediate teardown for every revoked peer that has an SA (no
    /// grace for unicast — ADR-0084 §5). Returns the peers actually
    /// torn down, sorted.
    pub fn on_revocation(&mut self, revoked: &[PubkeyThumbprint]) -> Vec<PubkeyThumbprint> {
        let mut torn = Vec::new();
        for r in revoked {
            if self.sas.remove(r).is_some() {
                torn.push(*r);
            }
        }
        torn.sort();
        torn
    }

    /// Sweep for rekey-due SAs: an established SA whose `generation`
    /// is older than `current_generation`, or whose lifetime exceeded
    /// [`REKEY_AFTER_MS`]. Removes the flagged SAs (the daemon
    /// re-initiates). Returns the flags, sorted by peer.
    pub fn tick(&mut self, now_ms: u64, current_generation: u64) -> Vec<RekeyFlag> {
        let mut flags = Vec::new();
        let due: Vec<PubkeyThumbprint> = self
            .sas
            .iter()
            .filter_map(|(peer, st)| match st {
                SaState::Established {
                    established_at_ms,
                    generation,
                    ..
                } if *generation < current_generation
                    || now_ms.saturating_sub(*established_at_ms) >= REKEY_AFTER_MS =>
                {
                    Some(*peer)
                }
                _ => None,
            })
            .collect();
        for peer in due {
            self.sas.remove(&peer);
            flags.push(RekeyFlag {
                peer,
                reason: TeardownReason::Rekey,
            });
        }
        flags.sort_by(|a, b| a.peer.0.cmp(&b.peer.0));
        flags
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prudent_core::identity::{derive_keyset_from_seed, KeySetBytes};

    fn static_pub(kb: &KeySetBytes) -> Vec<u8> {
        prudent_core::crypto::hybrid_kem::hybrid_public_key(&kb.x25519, &kb.mlkem)
    }

    #[test]
    fn full_handshake_yields_matching_session_keys() {
        // Initiator = seed A, responder = seed B.
        let (a_ks, a_sks) = derive_keyset_from_seed([0x0A; 32]);
        let (b_ks, b_sks) = derive_keyset_from_seed([0x0B; 32]);
        let a_thumb = a_ks.thumbprint();
        let b_thumb = b_ks.thumbprint();
        let a_kb: KeySetBytes = (&a_ks).into();

        let mut init_mgr = PairwiseSaManager::new();
        let mut resp_mgr = PairwiseSaManager::new();

        let init = init_mgr.initiate(
            a_thumb,
            MacAddr([1; 6]),
            b_thumb,
            1_000,
            1,
            [0x11; KEY_MATERIAL_LEN],
            [0x1D; 16],
        );

        let resp = resp_mgr
            .handle_init(
                b_thumb,
                MacAddr([2; 6]),
                &init,
                &static_pub(&a_kb),
                1_100,
                1,
                (&[0x20; 32], &[0x21; 32]),
                (&[0x22; 32], &[0x23; 32]),
            )
            .expect("responder handles init");

        let a_x = a_sks.x25519.to_bytes();
        let my_static = StaticKemSecret {
            x25519_scalar: &a_x,
            mlkem_dk: &a_sks.mlkem,
        };
        init_mgr
            .handle_resp(b_thumb, &resp, &my_static, 1_200)
            .expect("initiator completes");

        assert!(init_mgr.is_established(&b_thumb));
        assert!(resp_mgr.is_established(&a_thumb));

        // The two sides agree: initiator tx == responder rx.
        let a_keys = init_mgr.session_keys(&b_thumb).unwrap();
        let b_keys = resp_mgr.session_keys(&a_thumb).unwrap();
        assert!(a_keys.tx.ct_eq(&b_keys.rx));
        assert!(a_keys.rx.ct_eq(&b_keys.tx));

        let _ = b_sks; // silence unused in this path
    }

    #[test]
    fn handle_init_rejects_init_addressed_to_another_responder() {
        // A → C init, delivered to B on a shared broadcast substrate. B
        // is not the addressed responder, so it must reject before doing
        // any KEM work or inserting an SA (finding: responder_thumbprint
        // was never checked).
        let (a_ks, _) = derive_keyset_from_seed([0x0A; 32]);
        let (b_ks, _) = derive_keyset_from_seed([0x0B; 32]);
        let (c_ks, _) = derive_keyset_from_seed([0x0C; 32]);
        let a_kb: KeySetBytes = (&a_ks).into();

        let mut init_mgr = PairwiseSaManager::new();
        // Init addressed to C.
        let init = init_mgr.initiate(
            a_ks.thumbprint(),
            MacAddr([1; 6]),
            c_ks.thumbprint(),
            1_000,
            1,
            [0x11; KEY_MATERIAL_LEN],
            [0x1D; 16],
        );

        let mut b_mgr = PairwiseSaManager::new();
        let err = b_mgr
            .handle_init(
                b_ks.thumbprint(),
                MacAddr([2; 6]),
                &init,
                &static_pub(&a_kb),
                1_100,
                1,
                (&[0x20; 32], &[0x21; 32]),
                (&[0x22; 32], &[0x23; 32]),
            )
            .expect_err("B must reject an init addressed to C");
        assert!(matches!(err, L2ShimError::PairwiseState(_)), "got {err:?}");
        // No SA was inserted for the initiator.
        assert!(!b_mgr.is_established(&a_ks.thumbprint()));
    }

    #[test]
    fn revocation_tears_down_immediately() {
        let (a_ks, _) = derive_keyset_from_seed([0x0A; 32]);
        let (b_ks, _) = derive_keyset_from_seed([0x0B; 32]);
        let mut mgr = PairwiseSaManager::new();
        let _ = mgr.initiate(
            a_ks.thumbprint(),
            MacAddr([1; 6]),
            b_ks.thumbprint(),
            1_000,
            1,
            [0x11; KEY_MATERIAL_LEN],
            [0x1D; 16],
        );
        let torn = mgr.on_revocation(&[b_ks.thumbprint()]);
        assert_eq!(torn, vec![b_ks.thumbprint()]);
        assert!(!mgr.is_established(&b_ks.thumbprint()));
        // Idempotent: a second teardown of the same peer is a no-op.
        assert!(mgr.on_revocation(&[b_ks.thumbprint()]).is_empty());
    }

    #[test]
    fn simultaneous_init_lower_thumbprint_wins() {
        // Construct two peers and find which thumbprint is lower.
        let (a_ks, a_sks) = derive_keyset_from_seed([0x01; 32]);
        let (b_ks, _b_sks) = derive_keyset_from_seed([0x02; 32]);
        let a_kb: KeySetBytes = (&a_ks).into();
        let (lo_thumb, lo_kb, hi_thumb) = if a_ks.thumbprint().0 < b_ks.thumbprint().0 {
            (a_ks.thumbprint(), a_kb, b_ks.thumbprint())
        } else {
            let b_kb: KeySetBytes = (&b_ks).into();
            (b_ks.thumbprint(), b_kb, a_ks.thumbprint())
        };

        // The HIGHER-thumbprint node is mid-exchange (InitSent to lo)
        // and receives lo's init. It must yield (respond), because lo
        // is the designated initiator.
        let mut hi_mgr = PairwiseSaManager::new();
        let _ = hi_mgr.initiate(
            hi_thumb,
            MacAddr([9; 6]),
            lo_thumb,
            1_000,
            1,
            [0x33; KEY_MATERIAL_LEN],
            [0x3D; 16],
        );
        let lo_init = PairwiseSaManager::new().initiate(
            lo_thumb,
            MacAddr([8; 6]),
            hi_thumb,
            1_050,
            1,
            [0x44; KEY_MATERIAL_LEN],
            [0x4D; 16],
        );
        // hi has my_thumb > peer(lo).thumb, so it does NOT yield — it
        // responds to lo's init (lo is initiator, hi is responder).
        let out = hi_mgr.handle_init(
            hi_thumb,
            MacAddr([9; 6]),
            &lo_init,
            &static_pub(&lo_kb),
            1_100,
            1,
            (&[0x50; 32], &[0x51; 32]),
            (&[0x52; 32], &[0x53; 32]),
        );
        assert!(
            out.is_ok(),
            "higher-thumbprint node responds to lower's init"
        );

        // Conversely, the LOWER node mid-exchange that receives hi's
        // init must reject it (lower is the initiator, keeps its
        // exchange).
        let mut lo_mgr = PairwiseSaManager::new();
        let _ = lo_mgr.initiate(
            lo_thumb,
            MacAddr([8; 6]),
            hi_thumb,
            1_000,
            1,
            [0x44; KEY_MATERIAL_LEN],
            [0x4D; 16],
        );
        let hi_init = PairwiseSaManager::new().initiate(
            hi_thumb,
            MacAddr([9; 6]),
            lo_thumb,
            1_050,
            1,
            [0x33; KEY_MATERIAL_LEN],
            [0x3D; 16],
        );
        let hi_kb_pub = {
            // hi's static pub — reconstruct from whichever seed is higher.
            let (a2_ks, _) = derive_keyset_from_seed([0x01; 32]);
            let (b2_ks, _) = derive_keyset_from_seed([0x02; 32]);
            let hi_ks = if a2_ks.thumbprint().0 < b2_ks.thumbprint().0 {
                b2_ks
            } else {
                a2_ks
            };
            let kb: KeySetBytes = (&hi_ks).into();
            static_pub(&kb)
        };
        let out = lo_mgr.handle_init(
            lo_thumb,
            MacAddr([8; 6]),
            &hi_init,
            &hi_kb_pub,
            1_100,
            1,
            (&[0x60; 32], &[0x61; 32]),
            (&[0x62; 32], &[0x63; 32]),
        );
        assert!(matches!(out, Err(L2ShimError::PairwiseState(_))));

        let _ = a_sks;
    }

    #[test]
    fn tick_flags_generation_change_and_lifetime() {
        let (a_ks, a_sks) = derive_keyset_from_seed([0x0A; 32]);
        let (b_ks, b_sks) = derive_keyset_from_seed([0x0B; 32]);
        let a_kb: KeySetBytes = (&a_ks).into();
        let mut init_mgr = PairwiseSaManager::new();
        let mut resp_mgr = PairwiseSaManager::new();
        let init = init_mgr.initiate(
            a_ks.thumbprint(),
            MacAddr([1; 6]),
            b_ks.thumbprint(),
            1_000,
            1,
            [0x11; KEY_MATERIAL_LEN],
            [0x1D; 16],
        );
        let resp = resp_mgr
            .handle_init(
                b_ks.thumbprint(),
                MacAddr([2; 6]),
                &init,
                &static_pub(&a_kb),
                1_100,
                1,
                (&[0x20; 32], &[0x21; 32]),
                (&[0x22; 32], &[0x23; 32]),
            )
            .unwrap();
        let a_x = a_sks.x25519.to_bytes();
        init_mgr
            .handle_resp(
                b_ks.thumbprint(),
                &resp,
                &StaticKemSecret {
                    x25519_scalar: &a_x,
                    mlkem_dk: &a_sks.mlkem,
                },
                1_200,
            )
            .unwrap();

        // Same generation, within lifetime → no flag.
        assert!(init_mgr.tick(1_300, 1).is_empty());
        // Generation advanced → rekey flag, SA removed.
        let flags = init_mgr.tick(1_400, 2);
        assert_eq!(flags.len(), 1);
        assert_eq!(flags[0].reason, TeardownReason::Rekey);
        assert!(!init_mgr.is_established(&b_ks.thumbprint()));

        let _ = b_sks;
    }

    // ── Anti-replay (ADR-0084 §3, L9/L11) ──────────────────────────────
    //
    // A verified init is authentic; the only remaining lever is to replay a
    // captured valid init, which without a freshness gate forces a full
    // re-establish (fresh KEM each time) — a bounded rekey-DoS. The gate
    // requires a strictly-newer `issued_at_ms` per initiator.

    /// Responder side: A → B init at 2_000 accepted; a replayed init from A
    /// carrying a strictly-older `issued_at` (1_500) is rejected distinctly
    /// (`PairwiseInitReplay`), before any KEM work.
    #[test]
    fn handle_init_rejects_strictly_older_issued_at_as_replay() {
        let (a_ks, _) = derive_keyset_from_seed([0x0A; 32]);
        let (b_ks, _) = derive_keyset_from_seed([0x0B; 32]);
        let a_kb: KeySetBytes = (&a_ks).into();
        let (a_thumb, b_thumb) = (a_ks.thumbprint(), b_ks.thumbprint());

        let init0 = PairwiseSaManager::new().initiate(
            a_thumb,
            MacAddr([1; 6]),
            b_thumb,
            2_000,
            1,
            [0x11; KEY_MATERIAL_LEN],
            [0x1D; 16],
        );
        let mut b_mgr = PairwiseSaManager::new();
        b_mgr
            .handle_init(
                b_thumb,
                MacAddr([2; 6]),
                &init0,
                &static_pub(&a_kb),
                2_050,
                1,
                (&[0x20; 32], &[0x21; 32]),
                (&[0x22; 32], &[0x23; 32]),
            )
            .expect("first init accepted");
        assert!(b_mgr.is_established(&a_thumb));

        let replay = PairwiseSaManager::new().initiate(
            a_thumb,
            MacAddr([1; 6]),
            b_thumb,
            1_500,
            1,
            [0x99; KEY_MATERIAL_LEN],
            [0x9D; 16],
        );
        let err = b_mgr
            .handle_init(
                b_thumb,
                MacAddr([2; 6]),
                &replay,
                &static_pub(&a_kb),
                2_100,
                1,
                (&[0x30; 32], &[0x31; 32]),
                (&[0x32; 32], &[0x33; 32]),
            )
            .expect_err("strictly-older init is a replay");
        assert!(
            matches!(err, L2ShimError::PairwiseInitReplay),
            "got {err:?}"
        );
    }

    /// An exact-duplicate init (`== last`, e.g. a link-layer broadcast dup)
    /// is a benign no-op — surfaced as `PairwiseState` (not counted), leaving
    /// the established SA untouched.
    #[test]
    fn handle_init_exact_duplicate_is_benign_not_replay() {
        let (a_ks, _) = derive_keyset_from_seed([0x0A; 32]);
        let (b_ks, _) = derive_keyset_from_seed([0x0B; 32]);
        let a_kb: KeySetBytes = (&a_ks).into();
        let (a_thumb, b_thumb) = (a_ks.thumbprint(), b_ks.thumbprint());

        let init0 = PairwiseSaManager::new().initiate(
            a_thumb,
            MacAddr([1; 6]),
            b_thumb,
            2_000,
            1,
            [0x11; KEY_MATERIAL_LEN],
            [0x1D; 16],
        );
        let mut b_mgr = PairwiseSaManager::new();
        b_mgr
            .handle_init(
                b_thumb,
                MacAddr([2; 6]),
                &init0,
                &static_pub(&a_kb),
                2_050,
                1,
                (&[0x20; 32], &[0x21; 32]),
                (&[0x22; 32], &[0x23; 32]),
            )
            .expect("first init accepted");

        // Re-deliver the very same init.
        let err = b_mgr
            .handle_init(
                b_thumb,
                MacAddr([2; 6]),
                &init0,
                &static_pub(&a_kb),
                2_060,
                1,
                (&[0x40; 32], &[0x41; 32]),
                (&[0x42; 32], &[0x43; 32]),
            )
            .expect_err("exact duplicate is a benign no-op");
        assert!(matches!(err, L2ShimError::PairwiseState(_)), "got {err:?}");
        assert!(
            b_mgr.is_established(&a_thumb),
            "the established SA is undisturbed by a duplicate init"
        );
    }

    /// A strictly-newer init (a legitimate rekey / re-init) is accepted and
    /// re-establishes, proving the gate does not wedge legitimate traffic.
    #[test]
    fn handle_init_accepts_strictly_newer_reinit() {
        let (a_ks, _) = derive_keyset_from_seed([0x0A; 32]);
        let (b_ks, _) = derive_keyset_from_seed([0x0B; 32]);
        let a_kb: KeySetBytes = (&a_ks).into();
        let (a_thumb, b_thumb) = (a_ks.thumbprint(), b_ks.thumbprint());
        let mut b_mgr = PairwiseSaManager::new();
        for (t, mat, id) in [(2_000u64, 0x11u8, 0x1Du8), (3_000, 0x55, 0x5D)] {
            let init = PairwiseSaManager::new().initiate(
                a_thumb,
                MacAddr([1; 6]),
                b_thumb,
                t,
                1,
                [mat; KEY_MATERIAL_LEN],
                [id; 16],
            );
            b_mgr
                .handle_init(
                    b_thumb,
                    MacAddr([2; 6]),
                    &init,
                    &static_pub(&a_kb),
                    t + 50,
                    1,
                    (&[0x60; 32], &[0x61; 32]),
                    (&[0x62; 32], &[0x63; 32]),
                )
                .expect("strictly-newer init accepted");
        }
        assert!(b_mgr.is_established(&a_thumb));
    }

    /// The watermark advances *before* the simultaneous-init tiebreak, so a
    /// replay is caught even when the init was yielded (never established).
    /// Closes the tiebreak replay gap. The dummy static pub is never used —
    /// both the yield and the replay return before any KEM work.
    #[test]
    fn watermark_advances_even_when_tiebreak_yields() {
        let (a_ks, _) = derive_keyset_from_seed([0x01; 32]);
        let (b_ks, _) = derive_keyset_from_seed([0x02; 32]);
        let (lo_thumb, hi_thumb) = if a_ks.thumbprint().0 < b_ks.thumbprint().0 {
            (a_ks.thumbprint(), b_ks.thumbprint())
        } else {
            (b_ks.thumbprint(), a_ks.thumbprint())
        };

        // lo is mid-exchange to hi (lo is the designated initiator) and
        // receives hi's init@1_050 → yields the tiebreak.
        let mut lo_mgr = PairwiseSaManager::new();
        let _ = lo_mgr.initiate(
            lo_thumb,
            MacAddr([8; 6]),
            hi_thumb,
            1_000,
            1,
            [0x44; KEY_MATERIAL_LEN],
            [0x4D; 16],
        );
        let hi_init = PairwiseSaManager::new().initiate(
            hi_thumb,
            MacAddr([9; 6]),
            lo_thumb,
            1_050,
            1,
            [0x33; KEY_MATERIAL_LEN],
            [0x3D; 16],
        );
        let out = lo_mgr.handle_init(
            lo_thumb,
            MacAddr([8; 6]),
            &hi_init,
            &[0u8; 1],
            1_100,
            1,
            (&[0x50; 32], &[0x51; 32]),
            (&[0x52; 32], &[0x53; 32]),
        );
        assert!(
            matches!(out, Err(L2ShimError::PairwiseState(_))),
            "lo yields the tiebreak, got {out:?}"
        );

        // A replay of an older hi-init is now rejected even though lo never
        // established the SA — the watermark advanced on the yield.
        let hi_replay = PairwiseSaManager::new().initiate(
            hi_thumb,
            MacAddr([9; 6]),
            lo_thumb,
            1_000,
            1,
            [0x77; KEY_MATERIAL_LEN],
            [0x7D; 16],
        );
        let err = lo_mgr
            .handle_init(
                lo_thumb,
                MacAddr([8; 6]),
                &hi_replay,
                &[0u8; 1],
                1_150,
                1,
                (&[0x60; 32], &[0x61; 32]),
                (&[0x62; 32], &[0x63; 32]),
            )
            .expect_err("older hi-init replay rejected post-yield");
        assert!(
            matches!(err, L2ShimError::PairwiseInitReplay),
            "got {err:?}"
        );
    }
}

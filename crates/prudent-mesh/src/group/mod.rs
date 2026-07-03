//! MLS-keyed group-transport channel (ADR-0078, M3).
//!
//! This module implements the *keying* layer of the group-transport
//! primitive: an MLS (RFC 9420) group whose epoch secret keys the AEAD over
//! group payloads, carried on the wire by the
//! [`GroupFrame`](prudent_core::routing::group::GroupFrame) envelope (built in
//! M3.1). MLS state machinery comes from **`mls-rs`** (awslabs); the crypto is
//! supplied by a **custom hybrid-PQ `CipherSuiteProvider`** so the suite is
//! Prudent's hybrid ML-KEM-768/X25519 + ML-DSA-44/Ed25519, not classical-only
//! MLS.
//!
//! # Provider architecture (ADR-0078 *Alternatives*, 2026-06-30 spike)
//!
//! The provider is **assembled, not hand-rolled** (see
//! `decisions/ADR-0078-group-transport-primitive.md`):
//!
//! - **Reused** from `mls-rs-crypto-rustcrypto` (RNG-free, no `OsRng`
//!   coupling): `aead::Aead` (AEAD), `kdf::Kdf` (HKDF-SHA256), `mac::Hash`
//!   (SHA-256 + HMAC).
//! - **Implemented here:** a hybrid `KemType` (X25519 + ML-KEM-768, via the
//!   `mls-rs-crypto-hpke` `kem_combiner` over `prudent_core`'s ML-KEM
//!   primitives) and the four signature methods (Ed25519 + ML-DSA-44 over
//!   `prudent_core::crypto::hybrid`).
//! - **Assembled** with `mls_rs_crypto_hpke::Hpke<HybridKem, Kdf, Aead>` inside
//!   one `CipherSuiteProvider`.
//!
//! # Determinism (L18/L26, ADR-0009)
//!
//! `mls-rs` exposes **no RNG parameter** in its trait surface — randomness is
//! pulled internally wherever a key is generated. The provider therefore holds
//! its RNG as a **constructor-injected field** (the `NonceMaterial`/`Clock`
//! discipline applied to randomness), never `OsRng`/`getrandom`. Likewise time
//! is supplied explicitly: every `mls-rs` call uses the `*_with_time` /
//! `commit_time(MlsTime)` entry points — never the bare `commit()` /
//! `process_incoming_message()` wrappers, which fall back to `MlsTime::now()`
//! under the `std` feature. `default-features = false` on the mls-rs crates
//! compiles `MlsTime::now()` out entirely as a belt-and-suspenders guarantee.

pub mod channel;
pub mod kem;
pub mod membership;
pub mod provider;
pub mod rng;
pub mod session;
pub mod sessions;
pub mod signer;

pub use channel::{ControlOutcome, GroupChannel, GroupChannelError, MembershipCommit};
pub use sessions::{GroupInbound, GroupSessions, GroupSessionsError};

/// Prudent's hybrid-PQ MLS ciphersuite codepoint.
///
/// RFC 9420 §17.1 reserves `0xF000..=0xFFFF` for **private use**. `0xF044` is a
/// placeholder for the hybrid suite *X25519+ML-KEM-768 / SHA-256 / AEAD /
/// Ed25519+ML-DSA-44* (the `44` mnemonic = ML-DSA-44, the Level-1 signing leg
/// shared with the rest of Prudent's hybrid-44 artifacts). It is **not** an
/// IANA allocation; ADR-0078 open question 2 tracks promoting a real codepoint
/// into the `PROTOCOLS.md` registry, at which point this constant and every
/// stored group-state artifact cut over together (the same wire-incompatible
/// migration discipline `PROTOCOLS.md §3` mandates for the COSE private-use
/// codepoints).
pub const PRUDENT_HYBRID_MLS_CIPHERSUITE: u16 = 0xF044;

#[cfg(test)]
mod tests {
    use super::*;

    /// The custom codepoint round-trips through `mls-rs-core`'s open
    /// `CipherSuite(u16)` type without a fork (ADR-0078 *Alternatives* — the
    /// load-bearing reason `mls-rs` was chosen over `openmls`'s closed enums).
    #[test]
    fn custom_ciphersuite_codepoint_round_trips() {
        let cs = mls_rs_core::crypto::CipherSuite::from(PRUDENT_HYBRID_MLS_CIPHERSUITE);
        let raw: u16 = cs.into();
        assert_eq!(raw, PRUDENT_HYBRID_MLS_CIPHERSUITE);
        // It is NOT one of the IANA-registered suites (1..=7) — a private-use
        // value the stock providers don't recognise, which is exactly why we
        // supply a custom one.
        assert!(raw >= 0xF000, "must sit in the RFC 9420 private-use range");
    }

    /// `MlsTime` is constructible from an explicit epoch duration with **no
    /// clock read** — the determinism-critical entry point the provider/group
    /// path uses instead of `MlsTime::now()` (ADR-0078 build-time check).
    #[test]
    fn mls_time_is_explicit_no_clock_read() {
        use core::time::Duration;
        let now_ms: u64 = 1_700_000_000_000;
        let t =
            mls_rs_core::time::MlsTime::from_duration_since_epoch(Duration::from_millis(now_ms));
        assert_eq!(t.seconds_since_epoch(), now_ms / 1000);
    }
}

//! Caller-injected RNG for the group `CipherSuiteProvider` (ADR-0078, L18/L26).
//!
//! `mls-rs` exposes **no RNG parameter** in its crypto trait surface —
//! randomness is pulled internally wherever a key or ephemeral is generated
//! ([`CipherSuiteProvider::random_bytes`](mls_rs_core::crypto::CipherSuiteProvider::random_bytes),
//! `KemType::generate`/`encap`, signature keygen). To keep the determinism
//! lane (ADR-0009) sound, every one of those draws from **this** RNG, which is
//! seeded by the constructor — never `OsRng`/`getrandom` (the same discipline
//! the `NonceMaterial` pattern and the `Clock` trait apply to randomness and
//! time elsewhere in Prudent).
//!
//! Production callers seed from any CSPRNG entropy source they trust; tests and
//! the madsim lane seed deterministically so a fixed seed reproduces byte for
//! byte. The backing CSPRNG is `ChaCha20Rng` (the same workspace-pinned PRNG
//! the `RandomReachable` selection policy uses, ADR-0044).

use std::sync::{Arc, Mutex};

use rand_chacha::rand_core::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;

/// A cloneable handle to one shared, seeded CSPRNG.
///
/// Cloning shares the *same* underlying stream (via `Arc`), so the provider,
/// its hybrid KEM, and signature keygen all advance one deterministic stream —
/// reproducible under a fixed seed. `Send + Sync` (required by `KemType`) via
/// `Arc<Mutex<…>>`.
#[derive(Clone)]
pub struct GroupRng(Arc<Mutex<ChaCha20Rng>>);

impl GroupRng {
    /// Seed a fresh stream. Deterministic in `seed`.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self(Arc::new(Mutex::new(ChaCha20Rng::from_seed(seed))))
    }

    /// Fill `out` with pseudorandom bytes from the shared stream.
    ///
    /// The critical section is a single `fill_bytes` call — it cannot panic, so
    /// the `Mutex` can never be poisoned; the `expect` documents that invariant
    /// rather than masking a real failure mode.
    pub fn fill(&self, out: &mut [u8]) {
        self.0
            .lock()
            .expect("GroupRng mutex is never held across a panic")
            .fill_bytes(out);
    }
}

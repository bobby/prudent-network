//! Topology generation helpers. PORT_CLEAN from sylvan/sim-actor with the
//! domain-separator string adjusted for Prudent.

use std::collections::BTreeSet;

use rand::{Rng as _, SeedableRng};
use rand_chacha::ChaCha20Rng;
use sha2::{Digest, Sha256};

/// Per-fixture seed derivation. Workspace top seed → 32-byte per-fixture
/// seed via `SHA-256(top_seed ‖ "prudent-sim-actor" ‖ idx_le_bytes)`.
/// Stable across runs at fixed `(top_seed, idx)`.
///
/// The domain-separator string is **`b"prudent-sim-actor"`** — sylvan
/// uses `b"sylvan-sim-actor"`, so a run replayed through both projects
/// at the same `(top_seed, idx)` yields different per-fixture seeds.
/// That separation is intentional: identical seeds across implementations
/// would let test failures cross-contaminate.
///
/// **Stability across the ADR-0003 rename.** The crate was renamed from
/// `prudent-sim-actor` to `prudent-sim` in the six-crate consolidation,
/// but this domain-separator byte string is **preserved verbatim**.
/// Changing it would shift every node identity in every test and
/// invalidate any captured `spec/vectors/sim-regressions/` entries.
/// The string is now a historical token, not a crate-name expression.
pub fn mix_seed(top_seed: [u8; 32], idx: u32) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(top_seed);
    hasher.update(b"prudent-sim-actor");
    hasher.update(idx.to_le_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Build a random near-d-regular mesh. Each node `a` picks `degree`
/// random neighbours; collisions are tolerated (so the realised degree
/// is `min(degree, distinct_picks)`). Edges are made symmetric so a
/// neighbour of `a` also has `a` as a neighbour.
///
/// Returns `neighbours[idx] = Vec<idx>`. Deterministic given `seed`.
pub fn random_mesh(seed: [u8; 32], n: u32, degree: u32) -> Vec<Vec<u32>> {
    let mut rng = ChaCha20Rng::from_seed(seed);
    let mut neighbour_sets: Vec<BTreeSet<u32>> = (0..n).map(|_| BTreeSet::new()).collect();
    for a in 0..n {
        for _ in 0..degree {
            // gen_range avoids the modulo bias of `next_u32() % n`.
            let b = rng.gen_range(0..n);
            if b != a {
                neighbour_sets[a as usize].insert(b);
                neighbour_sets[b as usize].insert(a);
            }
        }
    }
    neighbour_sets
        .into_iter()
        .map(|s| s.into_iter().collect())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mix_seed_is_deterministic() {
        let top = [7u8; 32];
        assert_eq!(mix_seed(top, 0), mix_seed(top, 0));
        assert_ne!(mix_seed(top, 0), mix_seed(top, 1));
    }

    #[test]
    fn mix_seed_uses_prudent_domain_separator() {
        // Compute the expected digest by hand to lock in the domain
        // separator. If a porter accidentally drops back to sylvan's
        // string this fires immediately.
        let top = [0u8; 32];
        let mut h = Sha256::new();
        h.update(top);
        h.update(b"prudent-sim-actor");
        h.update(0u32.to_le_bytes());
        let want = h.finalize();
        let mut want_arr = [0u8; 32];
        want_arr.copy_from_slice(&want);
        assert_eq!(mix_seed(top, 0), want_arr);
    }

    #[test]
    fn mesh_is_symmetric() {
        let seed = [0xAAu8; 32];
        let neighbours = random_mesh(seed, 50, 5);
        for (a, ns) in neighbours.iter().enumerate() {
            for &b in ns {
                assert!(
                    neighbours[b as usize].contains(&(a as u32)),
                    "edge {a}->{b} is not mirrored as {b}->{a}"
                );
            }
        }
    }

    #[test]
    fn mesh_excludes_self_loops() {
        let neighbours = random_mesh([0u8; 32], 20, 5);
        for (a, ns) in neighbours.iter().enumerate() {
            assert!(!ns.contains(&(a as u32)));
        }
    }
}

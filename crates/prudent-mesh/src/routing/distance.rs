//! Distance metrics for routing decisions (Phase 2B.2).
//!
//! Two metrics:
//!
//! - [`tree_distance`] — number of tree edges between two
//!   [`TreeCoordinate`] values, used by the greedy step in
//!   `MESH_ROUTING §3.5`. Defined only when both coordinates name
//!   the same root (different roots → unrelated trees → distance
//!   is undefined; the caller treats this as "snake fallback").
//! - [`xor_distance`] — bitwise XOR of two thumbprints, compared
//!   lexicographically. The snake fallback's "numerically closest"
//!   thumbprint comparison uses this. Kademlia-style XOR
//!   distance has the nice symmetric property `d(a,b)=d(b,a)`,
//!   the triangle inequality, and a unique zero (a == b ⇔
//!   distance is zero).

use prudent_core::identity::PubkeyThumbprint;
use prudent_core::routing::TreeCoordinate;

/// Number of tree edges between two coordinates. Returns `None`
/// when the two coordinates name *different roots* — under
/// `MESH_ROUTING §3.4` only one root is elected per connected
/// component, but during partition healing two halves can
/// transiently report different roots; the caller should fall
/// back to snake routing in that case.
///
/// The metric for same-root coordinates is the standard
/// tree-graph distance:
///
/// ```text
/// distance(a, b) = (a.path.len() - common_prefix_len)
///               + (b.path.len() - common_prefix_len)
/// ```
///
/// Two coordinates with identical paths have distance `0`; a
/// node's distance to itself is `0`; the root's coordinate
/// (`path = []`) has distance `n` to any node at depth `n`.
pub fn tree_distance(a: &TreeCoordinate, b: &TreeCoordinate) -> Option<usize> {
    if a.root_pubkey_thumbprint != b.root_pubkey_thumbprint {
        return None;
    }
    let common = a
        .path
        .iter()
        .zip(b.path.iter())
        .take_while(|(x, y)| x == y)
        .count();
    Some((a.path.len() - common) + (b.path.len() - common))
}

/// Lexicographic XOR distance between two thumbprints. Returns a
/// 32-byte big-endian value; callers compare via `<`/`>` on the
/// array (lex order on `[u8; 32]` is big-endian magnitude order).
///
/// Used by the snake fallback in `MESH_ROUTING §3.5` for
/// "numerically closest" comparisons. XOR satisfies:
///
/// * `xor_distance(a, b) = xor_distance(b, a)` (symmetric)
/// * `xor_distance(a, b) = [0; 32]` iff `a == b` (identity)
/// * Triangle inequality (Kademlia-style; for any `a,b,c`,
///   `xor(a,b) ≤ xor(a,c) ⊕ xor(c,b)` — sufficient for
///   greedy progress).
pub fn xor_distance(a: &PubkeyThumbprint, b: &PubkeyThumbprint) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = a.0[i] ^ b.0[i];
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn coord(root: [u8; 32], path: Vec<u16>) -> TreeCoordinate {
        TreeCoordinate {
            root_pubkey_thumbprint: root,
            root_sequence: 1,
            path,
        }
    }

    #[test]
    fn same_path_distance_zero() {
        let r = [0xAA; 32];
        let a = coord(r, vec![1, 2, 3]);
        let b = coord(r, vec![1, 2, 3]);
        assert_eq!(tree_distance(&a, &b), Some(0));
    }

    #[test]
    fn root_to_leaf_distance_equals_depth() {
        let r = [0xAA; 32];
        let root = coord(r, vec![]);
        let leaf = coord(r, vec![1, 2, 3, 4]);
        assert_eq!(tree_distance(&root, &leaf), Some(4));
    }

    #[test]
    fn sibling_subtrees_distance_is_sum() {
        let r = [0xAA; 32];
        let a = coord(r, vec![1, 2, 3]);
        let b = coord(r, vec![1, 4, 5]);
        // common prefix is [1] (length 1); a goes up 2, b goes
        // down 2 → 4
        assert_eq!(tree_distance(&a, &b), Some(4));
    }

    #[test]
    fn different_roots_returns_none() {
        let a = coord([0xAA; 32], vec![1]);
        let b = coord([0xBB; 32], vec![1]);
        assert!(tree_distance(&a, &b).is_none());
    }

    #[test]
    fn xor_distance_is_symmetric() {
        let a = PubkeyThumbprint([0x12; 32]);
        let b = PubkeyThumbprint([0x34; 32]);
        assert_eq!(xor_distance(&a, &b), xor_distance(&b, &a));
    }

    #[test]
    fn xor_distance_to_self_is_zero() {
        let a = PubkeyThumbprint([0xAB; 32]);
        assert_eq!(xor_distance(&a, &a), [0; 32]);
    }

    #[test]
    fn xor_distance_lex_order_distinguishes_neighbours() {
        // `target` = 0x80...00. Two candidates differ from target
        // by varying amounts; lex order on XOR should reflect
        // proximity to target.
        let target = PubkeyThumbprint({
            let mut t = [0u8; 32];
            t[0] = 0x80;
            t
        });
        let near = PubkeyThumbprint({
            let mut t = [0u8; 32];
            t[0] = 0x81;
            t
        });
        let far = PubkeyThumbprint({
            let mut t = [0u8; 32];
            t[0] = 0xFF;
            t
        });
        let d_near = xor_distance(&target, &near);
        let d_far = xor_distance(&target, &far);
        assert!(d_near < d_far);
    }
}

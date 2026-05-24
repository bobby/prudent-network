use crate::varint;
use crate::Item;

/// 16-byte fingerprint of a bucket's contents.
///
/// Computed as SHA-256(Σ ids mod 2^256 ‖ varint(n)) truncated to 16 bytes.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Fingerprint(pub [u8; 16]);

impl Fingerprint {
    /// The all-zero fingerprint (used as a sentinel).
    pub const ZERO: Self = Self([0u8; 16]);

    /// Compute the fingerprint of a slice of items.
    ///
    /// Items must be sorted; the order does not affect the fingerprint
    /// because the sum is commutative.
    pub fn of_items(items: &[Item]) -> Self {
        if items.is_empty() {
            return Self::ZERO;
        }

        // 1. Sum all IDs as big integers mod 2^256.
        let mut sum = [0u8; 32];
        for item in items {
            let mut carry: u16 = 0;
            for i in (0..32).rev() {
                let total = sum[i] as u16 + item.id[i] as u16 + carry;
                sum[i] = total as u8;
                carry = total >> 8;
            }
            // Mod 2^256: the final carry (if any) is intentionally
            // discarded — the sum wraps naturally.
        }

        // 2. Append varint-encoded count.
        let count_varint = varint::encode_varint(items.len() as u64);

        // 3. SHA-256 over the concatenation.
        let hash = sha256(&sum, &count_varint);

        // 4. Truncate to 16 bytes.
        let mut fp = [0u8; 16];
        fp.copy_from_slice(&hash[..16]);
        Self(fp)
    }
}

/// SHA-256 of concatenated byte slices.
fn sha256(a: &[u8], b: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    hasher.update(a);
    hasher.update(b);
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Item;

    #[test]
    fn empty_set_is_zero() {
        assert_eq!(Fingerprint::of_items(&[]), Fingerprint::ZERO);
    }

    #[test]
    fn single_item_is_deterministic() {
        let item = Item::new(1, [0xabu8; 32]);
        let fp1 = Fingerprint::of_items(&[item]);
        let fp2 = Fingerprint::of_items(&[item]);
        assert_eq!(fp1, fp2);
        assert_ne!(fp1, Fingerprint::ZERO);
    }

    #[test]
    fn two_items_order_independent() {
        let a = Item::new(1, [0x01u8; 32]);
        let b = Item::new(2, [0x02u8; 32]);
        let fp_ab = Fingerprint::of_items(&[a, b]);
        let fp_ba = Fingerprint::of_items(&[b, a]);
        assert_eq!(fp_ab, fp_ba);
    }
}

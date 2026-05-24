use crate::modulus::MODULUS;
use crate::tables::{basis_tables, BasisTables};

/// A finite field GF(2^b) with a given irreducible modulus.
///
/// `bits` is the field degree (2..=16 initially; extendable to 64).
/// `modulus` is the polynomial without the x^b term (always 1).
pub struct Gf2Field {
    pub bits: u8,
    pub modulus: u64,
    tables: BasisTables,
}

impl Gf2Field {
    pub fn new(bits: u8) -> Option<Self> {
        if bits as usize >= MODULUS.len() {
            return None;
        }
        let modulus = MODULUS[bits as usize];
        if modulus == 0 {
            return None;
        }
        let tables = basis_tables(bits)?;
        Some(Self {
            bits,
            modulus,
            tables,
        })
    }

    /// Mask a u64 to the field's element range.
    #[inline]
    pub fn mask(&self, x: u64) -> u64 {
        if self.bits == 64 {
            x
        } else {
            x & ((1u64 << self.bits) - 1)
        }
    }

    /// LFSR step: (a << 1) ^ MODULUS if top bit set.
    #[inline]
    pub fn mul2(&self, a: u64) -> u64 {
        let a = self.mask(a);
        let mut r = a << 1;
        if a >> (self.bits - 1) != 0 {
            r ^= self.modulus;
        }
        self.mask(r)
    }

    /// Full multiplication via shift-and-XOR.
    pub fn mul(&self, a: u64, b: u64) -> u64 {
        let mut a = self.mask(a);
        let mut b = self.mask(b);
        let mut result = 0u64;
        while b != 0 {
            if b & 1 != 0 {
                result ^= a;
            }
            b >>= 1;
            a = self.mul2(a);
        }
        self.mask(result)
    }

    /// Squaring via linear combination of basis images.
    #[inline]
    pub fn sqr(&self, a: u64) -> u64 {
        let mut result = 0u64;
        let mut a = a;
        for &basis in self.tables.sqr {
            if a & 1 != 0 {
                result ^= basis;
            }
            a >>= 1;
        }
        self.mask(result)
    }

    /// Half-trace: solve x^2 + x = a (via linear combination of basis images).
    #[inline]
    pub fn qrt(&self, a: u64) -> u64 {
        let mut result = 0u64;
        let mut a = a;
        for &basis in self.tables.qrt {
            if a & 1 != 0 {
                result ^= basis;
            }
            a >>= 1;
        }
        self.mask(result)
    }

    /// Multiplicative inverse via extended Euclidean algorithm over GF(2).
    ///
    /// Ported from C++ `InvExtGCD` in int_utils.h.  Works on polynomials
    /// over GF(2) using the irreducible polynomial as modulus.
    pub fn inv(&self, x: u64) -> u64 {
        let x = self.mask(x);
        assert!(x != 0, "multiplicative inverse of zero is undefined");

        // The irreducible polynomial is x^b + MODULUS.  We store it as a
        // (b+1)-bit value with the x^b term explicit.
        let poly = self.modulus | (1u64 << self.bits);

        let mut r = poly; // remainder, degree up to b
        let mut new_r = x; // element to invert, degree < b
        let mut t: u64 = 0; // Bezout coefficient
        let mut new_t: u64 = 1; // Bezout coefficient

        while new_r != 0 {
            let r_deg = 63 - r.leading_zeros() as i32;
            let new_r_deg = 63 - new_r.leading_zeros() as i32;
            let q = r_deg - new_r_deg;

            // r = r - new_r * x^q  (in GF(2), subtraction = XOR)
            r ^= new_r << q;
            // t = t - new_t * x^q
            t ^= new_t << q;

            // If deg(r) < deg(new_r), swap
            let new_r_deg_after = 63 - new_r.leading_zeros() as i32;
            let r_deg_after = if r == 0 {
                -1
            } else {
                63 - r.leading_zeros() as i32
            };
            if r_deg_after < new_r_deg_after {
                core::mem::swap(&mut r, &mut new_r);
                core::mem::swap(&mut t, &mut new_t);
            }
        }

        self.mask(t)
    }

    /// Generate a random nonzero field element from a seed.
    pub fn gen_from_seed(&self, seed: u64) -> u64 {
        let k0 = 0x496e744669656c64u64; // "IntField"
        let k1 = seed;
        let mut count = (self.bits as u64) << 32;
        let mut ret;
        loop {
            ret = self.mask(crate::hash::siphash(k0, k1, count));
            count += 1;
            if ret != 0 {
                break;
            }
        }
        ret
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqr_10th_iterate_is_identity() {
        let field = Gf2Field::new(10).unwrap();
        for a in 0..1024u64 {
            let mut x = field.mask(a);
            for _ in 0..10 {
                x = field.sqr(x);
            }
            assert_eq!(field.mask(a), x, "sqr^10({a}) should equal {a} in GF(2^10)");
        }
    }

    #[test]
    fn qrt_satisfies_quadratic_for_valid_elements() {
        let field = Gf2Field::new(10).unwrap();
        // Only test elements in the image of x → x^2 + x.
        // These are exactly the elements with trace = 0.
        // For simplicity, generate all a = b^2 + b and verify qrt(a).
        let mut valid_count = 0;
        for b in 0..1024u64 {
            let a = field.sqr(b) ^ b;
            let q = field.qrt(a);
            let lhs = field.sqr(q) ^ q;
            assert_eq!(
                field.mask(lhs),
                field.mask(a),
                "qrt({a})^2 + qrt({a}) should equal {a} in GF(2^10)"
            );
            valid_count += 1;
        }
        assert_eq!(valid_count, 1024); // all elements are generated, but with duplicates
    }

    #[test]
    fn inv_is_multiplicative_inverse() {
        let field = Gf2Field::new(10).unwrap();
        for a in 1..1024u64 {
            let inv = field.inv(a);
            let product = field.mul(a, inv);
            assert_eq!(product, 1, "{a} * inv({a}) should equal 1 in GF(2^10)");
        }
    }
}

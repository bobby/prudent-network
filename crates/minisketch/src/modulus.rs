/// Irreducible polynomial moduli for GF(2^b), b = 2..=16.
///
/// Each value is the polynomial coefficients for x^(b-1) down to x^0,
/// i.e. the modulus *without* the x^b term (which is always 1).
///
/// Extracted verbatim from the C++ minisketch source files.
pub const MODULUS: [u64; 17] = [
    0,  // 0: invalid
    0,  // 1: invalid
    3,  // 2: x^2 + x + 1
    3,  // 3: x^3 + x + 1
    3,  // 4: x^4 + x + 1
    5,  // 5: x^5 + x^2 + 1
    3,  // 6: x^6 + x + 1
    3,  // 7: x^7 + x + 1
    27, // 8: x^8 + x^4 + x^3 + x^2 + 1
    3,  // 9: x^9 + x + 1
    9,  // 10: x^10 + x^3 + 1
    5,  // 11: x^11 + x^2 + 1
    9,  // 12: x^12 + x^3 + 1
    27, // 13: x^13 + x^4 + x^3 + x + 1
    33, // 14: x^14 + x^5 + 1
    3,  // 15: x^15 + x + 1
    43, // 16: x^16 + x^5 + x^3 + x^2 + 1
];

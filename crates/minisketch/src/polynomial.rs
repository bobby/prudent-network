use crate::field::Gf2Field;

/// Polynomial remainder: `val = val mod mod_poly`.
///
/// Both `mod_poly` and `val` are coefficient vectors (low-degree first).
/// `mod_poly.back()` must be 1 (monic).
pub fn poly_mod(val: &mut Vec<u64>, mod_poly: &[u64], field: &Gf2Field) {
    let modsize = mod_poly.len();
    assert!(modsize > 0 && mod_poly[modsize - 1] == 1);
    if val.len() < modsize {
        return;
    }
    assert!(val.last().copied().unwrap_or(0) != 0);
    while val.len() >= modsize {
        let term = val[val.len() - 1];
        val.pop();
        if term != 0 {
            for (x, &mp) in mod_poly.iter().enumerate().take(modsize - 1) {
                let idx = val.len() + 1 + x - modsize;
                val[idx] ^= field.mul(term, mp);
            }
        }
    }
    while !val.is_empty() && val[val.len() - 1] == 0 {
        val.pop();
    }
}

/// Polynomial division: `val = val mod mod_poly`, `div = val / mod_poly`.
pub fn div_mod(mod_poly: &[u64], val: &mut Vec<u64>, div: &mut Vec<u64>, field: &Gf2Field) {
    let modsize = mod_poly.len();
    assert!(modsize > 0 && mod_poly[modsize - 1] == 1);
    if val.len() < modsize {
        div.clear();
        return;
    }
    assert!(val.last().copied().unwrap_or(0) != 0);
    div.resize(val.len() - modsize + 1, 0);
    while val.len() >= modsize {
        let term = val[val.len() - 1];
        div[val.len() - modsize] = term;
        val.pop();
        if term != 0 {
            for (x, &mp) in mod_poly.iter().enumerate().take(modsize - 1) {
                let idx = val.len() + 1 + x - modsize;
                val[idx] ^= field.mul(term, mp);
            }
        }
    }
}

/// Make a polynomial monic (leading coefficient = 1).
/// Returns the inverse of the original leading coefficient.
pub fn make_monic(a: &mut [u64], field: &Gf2Field) -> u64 {
    let last = *a.last().unwrap();
    assert!(last != 0);
    if last == 1 {
        return 0;
    }
    let inv = field.inv(last);
    let idx = a.len() - 1;
    a[idx] = 1;
    for ai in a.iter_mut().take(idx) {
        *ai = field.mul(*ai, inv);
    }
    inv
}

/// Polynomial GCD.  Result is placed in `a`; `b` is cleared.
pub fn gcd(a: &mut Vec<u64>, b: &mut Vec<u64>, field: &Gf2Field) {
    if a.len() < b.len() {
        core::mem::swap(a, b);
    }
    while !b.is_empty() {
        if b.len() == 1 {
            a.resize(1, 0);
            a[0] = 1;
            return;
        }
        make_monic(b, field);
        poly_mod(a, b, field);
        core::mem::swap(a, b);
    }
}

/// Square a polynomial: `poly(x)^2 = poly(x^2)` in characteristic 2.
pub fn sqr_poly(poly: &mut Vec<u64>, field: &Gf2Field) {
    if poly.is_empty() {
        return;
    }
    let old_len = poly.len();
    poly.resize(old_len * 2 - 1, 0);
    for x in (0..poly.len()).rev() {
        poly[x] = if x % 2 == 0 {
            field.sqr(poly[x / 2])
        } else {
            0
        };
    }
}

/// Trace map: compute `trace(param * x) mod mod_poly`.
///
/// In GF(2^b), trace(y) = y + y^2 + y^4 + ... + y^(2^(b-1)).
/// This function computes trace(param * x) mod `mod_poly` symbolically.
pub fn trace_mod(mod_poly: &[u64], out: &mut Vec<u64>, param: u64, field: &Gf2Field) {
    out.clear();
    out.resize(2, 0);
    out[0] = 0;
    out[1] = param;
    for _ in 0..field.bits - 1 {
        sqr_poly(out, field);
        if out.len() < 2 {
            out.resize(2, 0);
        }
        out[1] = param;
        poly_mod(out, mod_poly, field);
    }
}

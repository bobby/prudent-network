use alloc::vec::Vec;

use crate::field::Gf2Field;
use crate::polynomial;

/// Reconstruct all syndromes from odd-power syndromes.
///
/// Given odd syndromes (s1, s3, s5, ...), compute even syndromes as
/// s_{2k} = s_k^2 (Frobenius endomorphism).
pub fn reconstruct_all_syndromes(odd_syndromes: &[u64], field: &Gf2Field) -> Vec<u64> {
    let n = odd_syndromes.len();
    let mut all = Vec::with_capacity(n * 2);
    for i in 0..n {
        all.push(odd_syndromes[i]);
        all.push(field.sqr(all[i]));
    }
    all
}

/// Berlekamp-Massey algorithm: find the error-locator polynomial.
///
/// Returns the polynomial coefficients (low-degree first) or empty
/// on failure.
pub fn berlekamp_massey(syndromes: &[u64], max_degree: usize, field: &Gf2Field) -> Vec<u64> {
    let mut current = vec![1u64];
    let mut prev = vec![1u64];
    let mut tmp = Vec::new();
    let mut b = 1u64;
    let mut b_have_inv = true;

    for n in 0..syndromes.len() {
        let mut discrepancy = syndromes[n];
        for i in 1..current.len() {
            discrepancy ^= field.mul(syndromes[n - i], current[i]);
        }
        if discrepancy != 0 {
            let x = n as i32 + 1 - (current.len() as i32 - 1) - (prev.len() as i32 - 1);
            if !b_have_inv {
                b = field.inv(b);
                b_have_inv = true;
            }
            let swap = 2 * (current.len() - 1) <= n;
            if swap {
                if prev.len() as i32 + x - 1 > max_degree as i32 {
                    return Vec::new();
                }
                tmp.clone_from(&current);
                current.resize((prev.len() as i32 + x) as usize, 0);
            }
            let mul_val = field.mul(discrepancy, b);
            for (i, &prev_i) in prev.iter().enumerate() {
                let idx = i as i32 + x;
                if idx >= 0 {
                    current[idx as usize] ^= field.mul(mul_val, prev_i);
                }
            }
            if swap {
                std::mem::swap(&mut prev, &mut tmp);
                b = discrepancy;
                b_have_inv = false;
            }
        }
    }

    if current.is_empty() || current[current.len() - 1] == 0 {
        return Vec::new();
    }
    current
}

/// Find all roots of a fully factorizable polynomial.
///
/// Returns the roots as field elements, or empty if the polynomial
/// is not fully factorizable.
pub fn find_roots(poly: &[u64], basis: u64, field: &Gf2Field) -> Vec<u64> {
    if poly.is_empty() {
        return Vec::new();
    }
    if basis == 0 {
        return Vec::new();
    }
    if poly.len() == 1 {
        return Vec::new(); // constant polynomial has no roots
    }

    let roots = rec_find_roots(poly.to_vec(), false, 0, basis, field);
    if let Some(roots) = roots {
        if poly.len() - 1 == roots.len() {
            return roots;
        }
    }
    Vec::new()
}

fn rec_find_roots(
    poly: Vec<u64>,
    mut fully_factorizable: bool,
    mut depth: i32,
    mut randv: u64,
    field: &Gf2Field,
) -> Option<Vec<u64>> {
    assert!(poly.len() > 1);

    // 1st degree: constant term is the root.
    if poly.len() == 2 {
        return Some(vec![poly[0]]);
    }

    // 2nd degree: use direct quadratic solver.
    if poly.len() == 3 {
        if poly[1] == 0 {
            return None;
        }
        let inv_p1 = field.inv(poly[1]);
        let input = field.mul(poly[0], field.sqr(inv_p1));
        let root = field.qrt(input);
        if (field.sqr(root) ^ root) != input {
            return None;
        }
        let sol = field.mul(root, poly[1]);
        return Some(vec![sol, sol ^ poly[1]]);
    }

    let mut iter = 0;
    let mut trace = Vec::new();
    let mut tmp = Vec::new();
    loop {
        trace.clear();
        polynomial::trace_mod(&poly, &mut trace, randv, field);

        if iter >= 1 && !fully_factorizable {
            tmp.clone_from(&trace);
            polynomial::sqr_poly(&mut tmp, field);
            for i in 0..trace.len() {
                if i < tmp.len() {
                    tmp[i] ^= trace[i];
                }
            }
            while !tmp.is_empty() && tmp[tmp.len() - 1] == 0 {
                tmp.pop();
            }
            polynomial::poly_mod(&mut tmp, &poly, field);

            if !tmp.is_empty() {
                return None;
            }
            fully_factorizable = true;
        }

        if fully_factorizable {
            let check = (poly.len() as i32 - 2) >> (field.bits as i32 - depth);
            if check != 0 {
                return None;
            }
        }

        depth += 1;
        randv = field.mul2(randv);
        tmp.clone_from(&poly);
        polynomial::gcd(&mut trace, &mut tmp, field);

        if trace.len() != poly.len() && trace.len() > 1 {
            break;
        }
        iter += 1;
    }

    // `trace` now contains the GCD; make it monic.
    polynomial::make_monic(&mut trace, field);

    // Compute the quotient `poly / trace`.
    let mut poly_copy = poly.clone();
    let mut quotient = Vec::new();
    polynomial::div_mod(&trace, &mut poly_copy, &mut quotient, field);

    // Recurse on quotient first, then on the GCD factor.
    let mut roots = rec_find_roots(quotient, fully_factorizable, depth, randv, field)?;
    let mut roots2 = rec_find_roots(trace, true, depth, randv, field)?;
    roots.append(&mut roots2);
    Some(roots)
}

/// Full decode: reconstruct syndromes, run Berlekamp-Massey, find roots.
pub fn full_decode(
    odd_syndromes: &[u64],
    basis: u64,
    max_count: usize,
    field: &Gf2Field,
) -> Option<Vec<u64>> {
    let all_syndromes = reconstruct_all_syndromes(odd_syndromes, field);
    let poly = berlekamp_massey(&all_syndromes, max_count, field);
    if poly.is_empty() {
        return None;
    }
    if poly.len() == 1 {
        return Some(Vec::new()); // empty set
    }
    if poly.len() > 1 + max_count {
        return None;
    }

    let mut rev_poly = poly.clone();
    rev_poly.reverse();
    let roots = find_roots(&rev_poly, basis, field);
    if roots.is_empty() {
        return None;
    }
    Some(roots)
}

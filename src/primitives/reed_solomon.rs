//! Decoding of Reed-Solomon codes (stage 5).
//!
//! A word (x_k, y_k)_k belongs to the RS code of degree d if there is f with
//! deg f <= d and f(x_k) = y_k for every k. The FRI only guarantees that psi
//! is CLOSE to the code, so GetShare (FRI mode) decodes with all the values it
//! has. The x_k must be pairwise distinct.
//!
//! In C++ the kernel of the linear system was computed by `NTL::kernel`. Here
//! there is a dedicated Gaussian elimination ([`kernel_vector`]): any non-zero
//! kernel vector gives the same f (see the comment of [`rs_decode`]), so the
//! result is the same as in C++.

use ark_ff::Field;

use super::domain::Domain;
use super::field::F;
use super::matrix::Matrix;
use super::polynomial::Poly;
use crate::error::{Error, Result};

/// A non-zero vector v with M v = 0, or `None` if M has full column rank.
fn kernel_vector(mut m: Matrix) -> Option<Vec<F>> {
    let (rows, cols) = (m.rows(), m.cols());
    let zero = F::from(0u64);
    // Reduced row echelon form; pivot_cols[r] = pivot column of row r.
    let mut pivot_cols = Vec::new();
    let mut r = 0;
    for c in 0..cols {
        if r == rows {
            break;
        }
        let Some(p) = (r..rows).find(|&i| m[(i, c)] != zero) else { continue };
        if p != r {
            for j in 0..cols {
                let tmp = m[(p, j)];
                m[(p, j)] = m[(r, j)];
                m[(r, j)] = tmp;
            }
        }
        let inv = m[(r, c)].inverse().unwrap();
        for j in c..cols {
            m[(r, j)] *= inv;
        }
        for i in 0..rows {
            if i != r && m[(i, c)] != zero {
                let factor = m[(i, c)];
                for j in c..cols {
                    let sub = factor * m[(r, j)];
                    m[(i, j)] -= sub;
                }
            }
        }
        pivot_cols.push(c);
        r += 1;
    }
    // First free column: set to 1, the other free ones to 0, and solve for the pivots.
    let free = (0..cols).find(|c| !pivot_cols.contains(c))?;
    let mut v = vec![zero; cols];
    v[free] = F::from(1u64);
    for (row, &pc) in pivot_cols.iter().enumerate() {
        v[pc] = -m[(row, free)];
    }
    Some(v)
}

/// Berlekamp-Welch [WB86]. Looks for f with deg f <= `degree` that agrees
/// with (xs, ys) except at most at `max_errors` points; if it exists it is
/// unique. `Ok(None)` if it does not exist. Error if
/// xs.len() < degree + 1 + 2 max_errors.
///
/// Unknowns: E(X) (error locator, degree max_errors) and Q(X) (degree
/// degree + max_errors), with Q(x_k) - y_k E(x_k) = 0. If f exists, every
/// non-zero solution satisfies Q = f E, so it does not matter which kernel
/// vector is chosen.
pub fn rs_decode(xs: &[F], ys: &[F], degree: usize, max_errors: usize) -> Result<Option<Poly>> {
    let m = xs.len();
    if ys.len() != m {
        return Err(Error::InvalidArgument("RS decode: xs and ys have different sizes."));
    }
    let needed = max_errors.checked_mul(2).and_then(|e| e.checked_add(degree)).and_then(|d| d.checked_add(1));
    if needed.is_none_or(|needed| m < needed) {
        return Err(Error::InvalidArgument("RS decode: not enough points for that many errors."));
    }
    if has_repeated(xs) {
        return Err(Error::InvalidArgument("RS decode: a point is repeated."));
    }
    let ne = max_errors + 1;
    let nq = degree + max_errors + 1;
    let mut sys = Matrix::zeros(m, ne + nq);
    for k in 0..m {
        let mut pw = F::from(1u64);
        for l in 0..ne.max(nq) {
            if l < ne {
                sys[(k, l)] = -ys[k] * pw;
            }
            if l < nq {
                sys[(k, ne + l)] = pw;
            }
            pw *= xs[k];
        }
    }
    let Some(v) = kernel_vector(sys) else { return Ok(None) };
    let e = Poly::from_coeffs(v[..ne].to_vec());
    let q = Poly::from_coeffs(v[ne..].to_vec());
    if e.is_zero() {
        return Ok(None);
    }
    let (f, rem) = q.div_rem(&e);
    if !rem.is_zero() || f.degree().is_some_and(|d| d > degree) {
        return Ok(None);
    }
    // The C++ code checked here that f agrees with ys except at max_errors
    // points. It always holds: Q(x_k) = y_k E(x_k) and Q = E f give
    // E(x_k)(f(x_k) - y_k) = 0, so f can only be wrong at roots of E, which is
    // non-zero and of degree <= max_errors. Mutation testing confirmed it
    // (removing the check changed nothing); it is kept as a debug assertion.
    debug_assert!(rs_agreement(&f, xs, ys) + max_errors >= m);
    Ok(Some(f))
}

/// Whether some x appears twice. A repeated point would count twice as an
/// agreement, and interpolating through it divides by zero (change 18).
fn has_repeated(xs: &[F]) -> bool {
    let mut sorted = xs.to_vec();
    sorted.sort_unstable();
    sorted.windows(2).any(|w| w[0] == w[1])
}

/// Number of points k with f(x_k) = y_k.
pub fn rs_agreement(f: &Poly, xs: &[F], ys: &[F]) -> usize {
    xs.iter().zip(ys).filter(|&(&x, &y)| f.evaluate(x) == y).count()
}

/// Do all the (x_k, y_k) lie on one polynomial of degree <= degree?
/// Interpolates the first degree+1 and checks the rest: O(n degree).
pub fn rs_is_codeword(xs: &[F], ys: &[F], degree: usize) -> Result<bool> {
    if xs.len() <= degree {
        return Err(Error::InvalidArgument("RS check: not enough points."));
    }
    if has_repeated(xs) {
        return Err(Error::InvalidArgument("RS check: a point is repeated."));
    }
    if ys.len() != xs.len() {
        return Ok(false);
    }
    let f = Poly::interpolate(&xs[..=degree], &ys[..=degree]);
    Ok(xs[degree + 1..].iter().zip(&ys[degree + 1..]).all(|(&x, &y)| f.evaluate(x) == y))
}

fn high_coefficients_zero(c: &[F], degree: usize) -> bool {
    c.iter().skip(degree + 1).all(|&x| x == F::from(0u64))
}

/// The same over the full domain x_k = omega^k (with the FFT, change 11): ys
/// is a codeword if and only if its interpolation has zero coefficients above
/// `degree`. False if ys does not have exactly n values. The domain must be a
/// whole subgroup (n a power of 2, as in FRI mode); otherwise always false.
pub fn rs_is_codeword_on_domain(domain: &Domain, ys: &[F], degree: usize) -> bool {
    domain.interpolate(ys).is_ok_and(|c| high_coefficients_zero(&c, degree))
}

/// Is M (n x n, M[i][j] = value at (omega^i, omega^j)) a codeword of the
/// product code RS (x) RS of degree <= degree in X and in Y? (Exact mode,
/// change 10.)
///  1. interpolate each row: all must have degree <= degree;
///  2. each coefficient column l <= degree must have degree <= degree in X.
///
/// O(n^2 log n). The domain must be a whole subgroup; otherwise always false.
pub fn rs_is_tensor_codeword(domain: &Domain, m: &Matrix, degree: usize) -> bool {
    let n = domain.size();
    if !m.is_square(n) || !domain.is_whole_subgroup() {
        return false;
    }
    let mut r = Vec::with_capacity(n);
    for row in m.row_iter() {
        let c = domain.interpolate(row).expect("row has n values");
        if !high_coefficients_zero(&c, degree) {
            return false;
        }
        r.push(c);
    }
    let mut col = vec![F::from(0u64); n];
    for l in 0..=degree.min(n - 1) {
        for (i, ri) in r.iter().enumerate() {
            col[i] = ri[l];
        }
        if !high_coefficients_zero(&domain.interpolate(&col).expect("n values"), degree) {
            return false;
        }
    }
    true
}

/// Online decoding (Ben-Or-Canetti-Goldreich). Assumes at most `max_wrong`
/// values are wrong and returns f only if it agrees with at least
/// degree + 1 + max_wrong of them (hence with >= degree + 1 correct ones).
/// `None` if there are not enough yet: more values must be awaited.
pub fn rs_online_decode(xs: &[F], ys: &[F], degree: usize, max_wrong: usize) -> Option<Poly> {
    let m = xs.len();
    let needed = degree + 1 + max_wrong;
    if m < needed || ys.len() != m {
        return None;
    }
    let e = max_wrong.min((m - degree - 1) / 2);
    let f = rs_decode(xs, ys, degree, e).ok()??;
    (rs_agreement(&f, xs, ys) >= needed).then_some(f)
}

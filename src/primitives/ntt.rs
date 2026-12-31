//! FFT over F_p (NTT, radix 2). Change 11.
//!
//! Evaluating f(X) = c_0 + ... + c_{n-1} X^{n-1} at every omega^k is the
//! discrete Fourier transform f(omega^k) = sum_j c_j omega^(jk). The FFT
//! computes it in O(n log n): f(X) = f_even(X^2) + X f_odd(X^2), and since
//! (omega^k)^2 runs over the domain of size n/2, it solves two problems of
//! half the size (the same x -> x^2 folding the FRI uses).
//! The inverse (interpolation) is the same transform with omega^-1, divided by n.
//!
//! When n is not a power of 2 (change 29) the transform has size N, the next
//! one, and only the first n values are kept.

use zeroize::Zeroize;

use super::domain::Domain;
use super::field::F;
use super::matrix::Matrix;
use super::polynomial::BivPoly;
use crate::error::{Error, Result};

/// Iterative in-place Cooley-Tukey: afterwards a[k] = sum_j a_j w^(jk),
/// where `powers[j]` = w^j (the domain table, j < n).
///  1. Reorder by bit reversal.
///  2. For len = 2, 4, ..., n combine two transforms of size len/2:
///     F[k] = u + w^k v, F[k + len/2] = u - w^k v (w^(k+len/2) = -w^k).
///
/// Difference with the C++ code: there each level recomputed w_len = w^(n/len)
/// with an exponentiation and filled a vector of powers; here the power
/// w_len^k = w^(k n/len) is read directly from the domain table.
fn transform(a: &mut [F], powers: &[F]) {
    let n = a.len();
    debug_assert!(n.is_power_of_two() && powers.len() >= n);
    let mut j = 0usize;
    for i in 1..n {
        let mut bit = n >> 1;
        while j & bit != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if i < j {
            a.swap(i, j);
        }
    }
    let mut len = 2;
    while len <= n {
        let half = len / 2;
        let step = n / len;
        for block in a.chunks_exact_mut(len) {
            let (lo, hi) = block.split_at_mut(half);
            for k in 0..half {
                let u = lo[k];
                let v = hi[k] * powers[k * step];
                lo[k] = u + v;
                hi[k] = u - v;
            }
        }
        len <<= 1;
    }
}

impl Domain {
    /// (f(omega^0), ..., f(omega^(n-1))) from the coefficients of f
    /// (at most n; missing ones are taken as 0).
    pub fn evaluate(&self, coeffs: &[F]) -> Result<Vec<F>> {
        let n = self.size();
        if coeffs.len() > n {
            return Err(Error::InvalidArgument("NTT: more coefficients than points."));
        }
        let mut a = Vec::with_capacity(self.order());
        a.extend_from_slice(coeffs);
        a.resize(self.order(), F::from(0u64));
        transform(&mut a, self.powers());
        // The values past n belong to no party; they may come from a secret
        // polynomial, so they are erased before being dropped.
        a[n..].iter_mut().for_each(Zeroize::zeroize);
        a.truncate(n);
        Ok(a)
    }

    /// Coefficients c_0..c_{n-1} of the unique f of degree < n with f(omega^k) = values[k].
    /// Only when the points are the whole subgroup (n a power of 2).
    pub fn interpolate(&self, values: &[F]) -> Result<Vec<F>> {
        if !self.is_whole_subgroup() {
            return Err(Error::InvalidArgument("NTT: interpolation needs n to be a power of two."));
        }
        if values.len() != self.size() {
            return Err(Error::InvalidArgument("NTT: need exactly n values."));
        }
        let mut a = values.to_vec();
        // sum_k w^(-jk) f(w^k) = n c_j.
        transform(&mut a, self.inv_powers());
        let order_inv = self.order_inv();
        for v in &mut a {
            *v *= order_inv;
        }
        Ok(a)
    }
}

/// M[i][j] = P(omega^i, omega^j), in O(n^2 log n).
/// P = sum_i X^i c_i(Y): first each c_i(Y) is evaluated on the domain (t+1
/// FFTs) and then, for each column j, the polynomial in X with coefficients
/// c_i(omega^j) (n FFTs).
pub fn evaluate_on_grid(domain: &Domain, p: &BivPoly) -> Result<Matrix> {
    let n = domain.size();
    let rows_x = p.coeffs_x().len();
    if rows_x > n {
        return Err(Error::InvalidArgument("evaluate_on_grid: degree in X too large for the domain."));
    }
    // e[i][j] = c_i(omega^j)
    let e: Vec<Vec<F>> = p.coeffs_x().iter().map(|c| domain.evaluate(c)).collect::<Result<_>>()?;
    let mut m = Matrix::zeros(n, n);
    let mut col = vec![F::from(0u64); rows_x];
    for j in 0..n {
        for (i, ei) in e.iter().enumerate() {
            col[i] = ei[j];
        }
        for (i, v) in domain.evaluate(&col)?.into_iter().enumerate() {
            m[(i, j)] = v;
        }
    }
    Ok(m)
}

//! Univariate polynomials F_p[X] and bivariate polynomials F_t[X, Y].
//!
//! In C++ the univariate type was `NTL::ZZ_pX`. Here [`Poly`] is a NORMALISED
//! coefficient vector (no trailing zeros), like NTL: two equal polynomials are
//! equal as vectors and `==` is mathematical equality. The degree of the zero
//! polynomial is `None` (NTL used -1).

use ark_ff::Field;
use rand::{CryptoRng, RngCore};
use zeroize::Zeroize;

use super::field::{F, random_element};

/// Univariate polynomial c_0 + c_1 X + ... (coefficients from low to high degree).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Poly {
    coeffs: Vec<F>,
}

impl Poly {
    pub fn zero() -> Self {
        Poly { coeffs: Vec::new() }
    }

    /// Normalises: drops the zero leading coefficients.
    pub fn from_coeffs(mut coeffs: Vec<F>) -> Self {
        while coeffs.last() == Some(&F::from(0u64)) {
            coeffs.pop();
        }
        Poly { coeffs }
    }

    pub fn coeffs(&self) -> &[F] {
        &self.coeffs
    }

    pub fn is_zero(&self) -> bool {
        self.coeffs.is_empty()
    }

    /// Degree; `None` for the zero polynomial.
    pub fn degree(&self) -> Option<usize> {
        self.coeffs.len().checked_sub(1)
    }

    /// Coefficient of X^i (0 if i > degree).
    pub fn coeff(&self, i: usize) -> F {
        self.coeffs.get(i).copied().unwrap_or(F::from(0u64))
    }

    /// f(x) by Horner.
    pub fn evaluate(&self, x: F) -> F {
        self.coeffs.iter().rev().fold(F::from(0u64), |acc, &c| acc * x + c)
    }

    /// Euclidean division: (quotient, remainder). Panics if `divisor` is zero.
    pub fn div_rem(&self, divisor: &Poly) -> (Poly, Poly) {
        let d = divisor.degree().expect("division by the zero polynomial");
        let lead_inv = divisor.coeffs[d].inverse().expect("leading coefficient != 0");
        let mut rem = self.coeffs.clone();
        if rem.len() <= d {
            return (Poly::zero(), Poly::from_coeffs(rem));
        }
        let mut quot = vec![F::from(0u64); rem.len() - d];
        for k in (0..quot.len()).rev() {
            let q = rem[k + d] * lead_inv;
            quot[k] = q;
            for (j, &c) in divisor.coeffs.iter().enumerate() {
                rem[k + j] -= q * c;
            }
        }
        rem.truncate(d);
        (Poly::from_coeffs(quot), Poly::from_coeffs(rem))
    }

    /// Unique polynomial of degree < m through the m points (x_k, y_k), with
    /// distinct x_k (Lagrange in O(m^2), like `NTL::interpolate`).
    pub fn interpolate(xs: &[F], ys: &[F]) -> Poly {
        assert_eq!(xs.len(), ys.len(), "interpolate: xs and ys must have the same length");
        let m = xs.len();
        // M(X) = prod (X - x_k), of degree m.
        let mut master = vec![F::from(1u64)];
        for &x in xs {
            master.push(F::from(0u64));
            for j in (1..master.len()).rev() {
                let prev = master[j - 1];
                master[j] = master[j] * -x + prev;
            }
            master[0] *= -x;
        }
        let mut result = vec![F::from(0u64); m];
        let mut quot = vec![F::from(0u64); m];
        for (k, (&xk, &yk)) in xs.iter().zip(ys).enumerate() {
            // q(X) = M(X) / (X - x_k) (synthetic division) and q(x_k) = prod_{j != k}(x_k - x_j).
            let mut carry = F::from(0u64);
            for j in (0..m).rev() {
                carry = master[j + 1] + carry * xk;
                quot[j] = carry;
            }
            let qk = quot.iter().rev().fold(F::from(0u64), |acc, &c| acc * xk + c);
            let w = yk * qk.inverse().unwrap_or_else(|| panic!("interpolate: repeated point at {k}"));
            for (r, &q) in result.iter_mut().zip(&quot) {
                *r += w * q;
            }
        }
        Poly::from_coeffs(result)
    }
}

/// Bivariate polynomial of F_t[X,Y]: degree at most t in X and at most t in Y
/// (not total degree), as the paper requires (Sec. 2.2).
/// P(X,Y) = sum_i X^i c_i(Y); `coeffs_x[i]` are the coefficients of c_i(Y).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BivPoly {
    coeffs_x: Vec<Vec<F>>,
}

/// Change 21: a polynomial that holds a secret (phi, r, a share) is wiped
/// by its owner. Public ones (psi) do not need it, so `Poly` and `BivPoly`
/// do not wipe themselves on drop.
impl Zeroize for Poly {
    fn zeroize(&mut self) {
        self.coeffs.zeroize();
    }
}

impl Zeroize for BivPoly {
    fn zeroize(&mut self) {
        self.coeffs_x.iter_mut().for_each(Zeroize::zeroize);
        self.coeffs_x.zeroize();
    }
}

impl BivPoly {
    /// `coeffs_x[i][j]` = coefficient of X^i Y^j.
    pub fn from_coeffs(coeffs_x: Vec<Vec<F>>) -> Self {
        BivPoly { coeffs_x }
    }

    pub fn coeffs_x(&self) -> &[Vec<F>] {
        &self.coeffs_x
    }

    /// Coefficient of X^i Y^j (0 if absent).
    pub fn coeff(&self, i: usize, j: usize) -> F {
        self.coeffs_x.get(i).and_then(|c| c.get(j)).copied().unwrap_or(F::from(0u64))
    }

    /// P(x, y): each c_i(Y) at y by Horner, then Horner in X.
    pub fn evaluate(&self, x: F, y: F) -> F {
        self.coeffs_x
            .iter()
            .rev()
            .fold(F::from(0u64), |acc, c| acc * x + c.iter().rev().fold(F::from(0u64), |a, &cij| a * y + cij))
    }

    /// Degree <= t in X and <= t in Y (at most t+1 coefficients in each variable).
    pub fn fits_degree(&self, t: usize) -> bool {
        self.coeffs_x.len() <= t + 1 && self.coeffs_x.iter().all(|c| c.len() <= t + 1)
    }

    /// Exactly (t+1) x (t+1) coefficients: the format of a published psi
    /// (change 14). Any such table is a polynomial of degree <= t in X and in Y.
    pub fn has_square_shape(&self, t: usize) -> bool {
        self.coeffs_x.len() == t + 1 && self.coeffs_x.iter().all(|c| c.len() == t + 1)
    }

    /// Coefficients in Y of the row P(x, Y): entry j is sum_i coeff(i,j) x^i.
    pub fn row_at(&self, x: F) -> Vec<F> {
        let width = self.coeffs_x.iter().map(Vec::len).max().unwrap_or(0);
        let mut row = vec![F::from(0u64); width];
        for c in self.coeffs_x.iter().rev() {
            for (j, r) in row.iter_mut().enumerate() {
                *r = *r * x + c.get(j).copied().unwrap_or(F::from(0u64));
            }
        }
        row
    }

    /// Coefficients in X of the column P(X, y): entry i is c_i(y).
    pub fn column_at(&self, y: F) -> Vec<F> {
        self.coeffs_x.iter().map(|c| c.iter().rev().fold(F::from(0u64), |a, &cij| a * y + cij)).collect()
    }
}

/// Random polynomial of F_t[X,Y]: (t+1)^2 coefficients X^i Y^j with
/// i, j <= t, uniform in F_p.
///
/// Total degree <= t must not be used: each party receives its row phi(x_i,Y)
/// and, through the Echo messages, its column phi(X,x_i); with total degree,
/// more than t/2 colluding parties determine phi completely (PoC 1 of the audit).
pub fn rand_biv_poly<R: RngCore + CryptoRng>(t: usize, rng: &mut R) -> BivPoly {
    BivPoly { coeffs_x: (0..=t).map(|_| (0..=t).map(|_| random_element(rng)).collect()).collect() }
}

/// Secret polynomial phi(X,Y) with phi(0,0) = `secret`.
pub fn rand_biv_poly_with_secret<R: RngCore + CryptoRng>(t: usize, secret: F, rng: &mut R) -> BivPoly {
    let mut p = rand_biv_poly(t, rng);
    p.coeffs_x[0][0] = secret;
    p
}

//! Evaluation domain of the AVSS (stage 0).
//!
//! The public points are the n-th roots of unity
//! L = {omega^0, ..., omega^(n-1)}, with omega of order exactly n. This is the
//! domain the FRI needs: squaring maps L onto the subgroup of order n/2, and
//! x and -x = omega^(n/2) x land on the same point.
//! The point 0 is not in L, so phi(0,0) (the secret) is never handed out.
//!
//! Difference with the C++ code: there `make_evaluation_points(n)` and the FFT
//! recomputed omega every time (or looked it up in a static global cache).
//! Here [`Domain`] computes omega, omega^-1, n^-1, the points and the power
//! tables used by the FFT ONCE, and is passed by reference.

use ark_ff::{BigInteger, Field, PrimeField};

use super::field::F;
use super::system_parameters::{SYSTEM_QUADRATIC_NON_RESIDUE, SYSTEM_TWO_ADICITY};
use crate::error::{Error, Result};

/// Primitive root of order `order` (a power of 2 dividing p-1):
/// omega = 7^((p-1)/order), with omega^order = 1 and omega^(order/2) = -1.
pub fn root_of_unity(order: usize) -> Result<F> {
    if !order.is_power_of_two() {
        return Err(Error::InvalidArgument("root_of_unity: order must be a power of two."));
    }
    let log2 = order.trailing_zeros();
    if log2 > SYSTEM_TWO_ADICITY {
        return Err(Error::InvalidArgument("root_of_unity: the field has no multiplicative subgroup of this order."));
    }
    // (p - 1) / 2^log2, as a 128-bit integer.
    let mut exponent = F::MODULUS;
    exponent.sub_with_borrow(&1u64.into());
    exponent >>= log2;
    let omega = F::from(SYSTEM_QUADRATIC_NON_RESIDUE).pow(exponent);

    // Cheap defensive check that the order is exactly `order`.
    let one = F::from(1u64);
    let pow2 = |mut x: F, k: u32| {
        for _ in 0..k {
            x.square_in_place();
        }
        x
    };
    if pow2(omega, log2) != one || (order > 1 && pow2(omega, log2 - 1) != -one) {
        return Err(Error::InvalidArgument("root_of_unity: wrong order."));
    }
    Ok(omega)
}

/// Domain {omega^0, ..., omega^(n-1)} with everything it needs precomputed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Domain {
    n: usize,
    omega: F,
    n_inv: F,
    /// points[k] = omega^k (the public x_k).
    points: Vec<F>,
    /// inv_points[k] = omega^-k (for the inverse FFT).
    inv_points: Vec<F>,
}

impl Domain {
    /// Fails if n is not a power of 2 or the field has no subgroup of order n.
    pub fn new(n: usize) -> Result<Self> {
        let omega = root_of_unity(n)?;
        let omega_inv = omega.inverse().expect("omega != 0");
        let powers = |w: F| {
            let mut v = Vec::with_capacity(n);
            let mut x = F::from(1u64);
            for _ in 0..n {
                v.push(x);
                x *= w;
            }
            v
        };
        let n_inv = F::from(n as u64).inverse().expect("n < p");
        Ok(Domain { n, omega, n_inv, points: powers(omega), inv_points: powers(omega_inv) })
    }

    pub fn size(&self) -> usize {
        self.n
    }

    /// Generator omega (order exactly n).
    pub fn omega(&self) -> F {
        self.omega
    }

    /// The public points x_i = omega^i, i = 0..n-1.
    pub fn points(&self) -> &[F] {
        &self.points
    }

    pub(crate) fn n_inv(&self) -> F {
        self.n_inv
    }

    pub(crate) fn inv_points(&self) -> &[F] {
        &self.inv_points
    }
}

/// Public points x_i = omega^i (shortcut for `Domain::new(n)?.points()`).
pub fn make_evaluation_points(n: usize) -> Result<Vec<F>> {
    Ok(Domain::new(n)?.points)
}

/// Lagrange interpolation at 0 using ALL the given points:
/// f(0) = sum_i y_i prod_{j != i} (-x_j) / (x_i - x_j).
///
/// In C++ it took a separate `count` and checked it did not exceed the vector
/// sizes; here the caller passes the slices directly (`&x[..t+1]`).
pub fn interpolate_at_zero(xs: &[F], ys: &[F]) -> F {
    assert_eq!(xs.len(), ys.len(), "interpolate_at_zero: xs and ys must have the same length");
    let mut result = F::from(0u64);
    for (i, (&xi, &yi)) in xs.iter().zip(ys).enumerate() {
        let mut num = F::from(1u64);
        let mut den = F::from(1u64);
        for (j, &xj) in xs.iter().enumerate() {
            if i != j {
                num *= -xj;
                den *= xi - xj;
            }
        }
        result += yi * num * den.inverse().expect("points must be distinct");
    }
    result
}

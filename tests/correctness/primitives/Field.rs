//! The prime, the domain of points omega^i and interpolation.

use crate::common::*;
use ark_ff::{BigInteger, Field, PrimeField};
use dkg_avss::F;
use dkg_avss::primitives::domain::{interpolate_at_zero, make_evaluation_points, root_of_unity};
use dkg_avss::primitives::polynomial::Poly;
use dkg_avss::primitives::system_parameters::*;

/// p as a u128 (it fits: p < 2^128).
fn p_u128() -> u128 {
    u128::from_le_bytes(F::MODULUS.to_bytes_le().try_into().unwrap())
}

/// Miller-Rabin with the given bases. The arithmetic modulo p is done by the
/// type F itself (Montgomery works with any odd modulus, prime or not).
fn miller_rabin(bases: &[u64]) -> bool {
    let s = SYSTEM_TWO_ADICITY;
    let d = (p_u128() - 1) >> s;
    let d_limbs = [d as u64, (d >> 64) as u64];
    let (one, minus_one) = (F::from(1u64), -F::from(1u64));
    bases.iter().all(|&a| {
        let mut x = F::from(a).pow(d_limbs);
        if x == one || x == minus_one {
            return true;
        }
        for _ in 1..s {
            x.square_in_place();
            if x == minus_one {
                return true;
            }
        }
        false
    })
}

#[test]
fn prime() {
    let expected = u128::MAX - (1 << 68) - (1 << 67) - (1 << 66) + 2; // 2^128 - ... + 1
    assert_eq!(p_u128(), expected, "p = 2^128 - 2^68 - 2^67 - 2^66 + 1");
    assert_eq!(p_u128().to_string(), SYSTEM_PRIME_DECIMAL);
    assert_eq!(128 - p_u128().leading_zeros(), 128, "p has 128 bits");
    let bases: Vec<u64> = vec![2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71];
    assert!(miller_rabin(&bases), "p is prime (Miller-Rabin, 20 bases)");
    assert_eq!((p_u128() - 1).trailing_zeros(), SYSTEM_TWO_ADICITY, "2-adicity of p-1 is exactly 66");
}

#[test]
fn n_and_t_parameters() {
    const { assert!(N > 3 * T, "n >= 3t+1 (asynchronous resilience)") };
    const { assert!(N.is_power_of_two(), "the default n is a power of 2, so that it runs in FRI mode too") };
    const { assert!((T + 1).is_power_of_two(), "and so is t+1 (exact degree folding)") };
}

#[test]
fn root_of_unity_and_domain() {
    let w = root_of_unity(N).unwrap();
    assert!(w.pow([N as u64]) == one() && w.pow([(N / 2) as u64]) == -one(), "omega has order exactly n");
    let mut big = root_of_unity(1 << 62).unwrap();
    for _ in 0..61 {
        big.square_in_place();
    }
    assert_eq!(big, -one(), "a root of order 2^62 exists");

    let x = points();
    let mut sorted = x.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), N, "the n points are distinct");
    assert!(x.iter().all(|&xi| xi != F::from(0u64)), "0 is not an evaluation point");

    let x_half = make_evaluation_points(N / 2).unwrap();
    assert!((0..N / 2).all(|i| x[i + N / 2] == -x[i]), "x_{{i+n/2}} = -x_i (folding fibers)");
    assert!((0..N / 2).all(|i| x[i] * x[i] == x_half[i]), "x -> x^2 maps the domain of order n onto that of order n/2");
}

#[test]
fn interpolation_at_zero() {
    let f = Poly::from_coeffs((0..=T).map(|_| rand_f()).collect());
    let x = points();
    let y: Vec<F> = x.iter().map(|&xi| f.evaluate(xi)).collect();
    assert_eq!(interpolate_at_zero(&x[..=T], &y[..=T]), f.coeff(0), "interpolate_at_zero recovers f(0)");
}

#[test]
fn invalid_inputs() {
    assert!(root_of_unity(10).is_err(), "root_of_unity(10) is rejected");
    assert!(make_evaluation_points(0).is_err(), "make_evaluation_points(0) is rejected");
}

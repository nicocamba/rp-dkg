//! The bivariate FRI with an honest prover: folding, parameters, completeness.

use crate::common::BivariateFriSetup::{grid_n, run};
use crate::common::*;
use ark_ff::Field;
use dkg_avss::F;
use dkg_avss::primitives::fri_bivariate::{fold_fiber, fri_proximity_delta, fri_query_count};

#[test]
fn folding_matches_decomposition() {
    let k = 8;
    let f = random_poly(k, k);
    let (x, y, p1, p2) = (rand_f(), rand_f(), rand_f(), rand_f());
    let v = [f.evaluate(x, y), f.evaluate(-x, y), f.evaluate(x, -y), f.evaluate(-x, -y)];
    let (u, w) = (x * x, y * y);
    let mut expected = F::from(0u64);
    for i in 0..k {
        for j in 0..k {
            // c_{i,j} X^i Y^j contributes the monomial u^(i/2) w^(j/2) to g_{i%2, j%2}.
            let mut term = f.coeff(i, j) * u.pow([(i / 2) as u64]) * w.pow([(j / 2) as u64]);
            if i % 2 == 1 {
                term *= p1;
            }
            if j % 2 == 1 {
                term *= p2;
            }
            expected += term;
        }
    }
    assert_eq!(fold_fiber(&v, x, y, p1, p2), expected, "fold = g00 + p1 g10 + p2 g01 + p1 p2 g11");
}

#[test]
fn fri_parameters() {
    let d = fri_proximity_delta(16, 3).unwrap();
    assert!(d > 0.1093 && d < 0.1094, "delta(16,3) = 168/1536");
    assert_eq!(fri_query_count(16, 3, 128).unwrap(), 1067, "queries for 2^-128 with n=16, t=3 (paper, eq. 27)");
}

#[test]
fn completeness() {
    for (n, k) in [(16, 4), (16, 2), (32, 8), (64, 16), (16, 16)] {
        let m = grid_n(&random_poly(k, k), n);
        // k = n (rate 1) has no proximity radius: completeness only.
        let q = if k < n { fri_query_count(n, k - 1, 128).unwrap() } else { 64 };
        assert!(run(&m, k, q), "honest prover accepted: n={n}, k={k}");
    }
}

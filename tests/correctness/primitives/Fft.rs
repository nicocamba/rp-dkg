//! The FFT against direct evaluation, and the degree checks built on it.

use crate::common::*;
use dkg_avss::F;
use dkg_avss::primitives::domain::Domain;
use dkg_avss::primitives::matrix::Matrix;
use dkg_avss::primitives::ntt::evaluate_on_grid;
use dkg_avss::primitives::polynomial::{BivPoly, rand_biv_poly, rand_biv_poly_with_secret};
use dkg_avss::primitives::reed_solomon::{rs_is_codeword, rs_is_codeword_on_domain, rs_is_tensor_codeword};

fn random_vec(len: usize) -> Vec<F> {
    (0..len).map(|_| rand_f()).collect()
}

fn naive_evaluate(c: &[F], xs: &[F]) -> Vec<F> {
    xs.iter().map(|&x| c.iter().rev().fold(F::from(0u64), |acc, &cj| acc * x + cj)).collect()
}

fn naive_grid(p: &BivPoly, n: usize) -> Matrix {
    let x = Domain::new(n).unwrap().points().to_vec();
    Matrix::from_fn(n, n, |i, j| p.evaluate(x[i], x[j]))
}

/// All rows and columns with Lagrange interpolation.
fn naive_tensor(m: &Matrix, t: usize) -> bool {
    let xs = points();
    m.row_iter().all(|row| rs_is_codeword(&xs, row, t).unwrap())
        && (0..N).all(|j| rs_is_codeword(&xs, &(0..N).map(|i| m[(i, j)]).collect::<Vec<_>>(), t).unwrap())
}

fn monomial(t: usize, dx: usize, dy: usize) -> BivPoly {
    let mut c = vec![vec![F::from(0u64); t.max(dy) + 1]; t.max(dx) + 1];
    c[dx][dy] = nonzero();
    BivPoly::from_coeffs(c)
}

#[test]
fn transform() {
    for n in [1usize, 2, 4, 8, 16, 64, 256] {
        let d = Domain::new(n).unwrap();
        let c = random_vec(n);
        let v = d.evaluate(&c).unwrap();
        assert_eq!(v, naive_evaluate(&c, d.points()), "evaluate = direct evaluation, n = {n}");
        assert_eq!(d.interpolate(&v).unwrap(), c, "interpolate(evaluate(c)) = c, n = {n}");
        let short = random_vec(n.div_ceil(2));
        assert_eq!(d.evaluate(&short).unwrap(), naive_evaluate(&short, d.points()), "padded with zeros");
    }
    assert!(Domain::new(4).unwrap().evaluate(&random_vec(5)).is_err(), "more coefficients than points: rejected");
}

/// Change 29: with any other n, the first n points of the next power of 2.
#[test]
fn any_number_of_points() {
    for n in [3usize, 5, 7, 12, 14, 17, 20, 100] {
        let (d, whole) = (Domain::new(n).unwrap(), Domain::new(n.next_power_of_two()).unwrap());
        assert!(!d.is_whole_subgroup() && whole.is_whole_subgroup());
        assert_eq!(d.points(), &whole.points()[..n], "the first n points of the larger domain");
        let c = random_vec(n);
        let v = d.evaluate(&c).unwrap();
        assert_eq!(v, naive_evaluate(&c, d.points()), "evaluate = direct evaluation, n = {n}");
        assert!(d.interpolate(&v).is_err(), "the inverse FFT needs the whole subgroup");
        assert!(!rs_is_codeword_on_domain(&d, &v, n - 1), "and so does the check built on it");
        assert!(!rs_is_tensor_codeword(&d, &Matrix::zeros(n, n), 1));
        assert!(d.evaluate(&random_vec(n + 1)).is_err(), "more coefficients than points: rejected");
    }
}

#[test]
fn grid() {
    let rng = &mut rng();
    for (n, t) in [(16, 3), (32, 7), (64, 15), (14, 4), (17, 5), (20, 6)] {
        let p = rand_biv_poly_with_secret(t, rand_f(), rng);
        assert_eq!(evaluate_on_grid(&Domain::new(n).unwrap(), &p).unwrap(), naive_grid(&p, n), "n = {n}");
    }
}

#[test]
fn codeword_check() {
    let d = domain();
    let xs = points();
    let good = d.evaluate(&random_vec(T + 1)).unwrap();
    assert!(rs_is_codeword_on_domain(&d, &good, T), "row of degree t: in the code");
    let mut bad = good.clone();
    bad[11] += nonzero();
    assert!(!rs_is_codeword_on_domain(&d, &bad, T), "one value changed: no longer");
    assert!(!rs_is_codeword_on_domain(&d, &d.evaluate(&random_vec(T + 2)).unwrap(), T), "degree t+1: no");
    for k in 0..50 {
        let mut v = d.evaluate(&random_vec(T + 1)).unwrap();
        if k % 2 == 1 {
            v[k % N] += nonzero();
        }
        assert_eq!(rs_is_codeword_on_domain(&d, &v, T), rs_is_codeword(&xs, &v, T).unwrap(), "FFT = Lagrange");
    }
}

#[test]
fn tensor_check() {
    let d = domain();
    let rng = &mut rng();
    let m = evaluate_on_grid(&d, &rand_biv_poly_with_secret(T, rand_f(), rng)).unwrap();
    assert!(rs_is_tensor_codeword(&d, &m, T), "grid of degree (t,t): in the product code");
    for i in 0..N {
        for j in 0..N {
            let mut b = m.clone();
            b[(i, j)] += nonzero();
            assert!(!rs_is_tensor_codeword(&d, &b, T), "one value changed at ({i},{j}): rejected");
        }
    }
    let on_grid = |p: &BivPoly| evaluate_on_grid(&d, p).unwrap();
    assert!(!rs_is_tensor_codeword(&d, &on_grid(&monomial(T, T + 1, 0)), T), "degree t+1 in X only: rejected");
    assert!(!rs_is_tensor_codeword(&d, &on_grid(&monomial(T, 0, T + 1)), T), "degree t+1 in Y only: rejected");
    assert!(rs_is_tensor_codeword(&d, &on_grid(&monomial(T, T, T)), T), "X^t Y^t: accepted");

    let mut junk_col = m.clone();
    let junk = nonzero();
    for i in 0..N {
        junk_col[(i, T + 1)] += junk;
    }
    assert!(!rs_is_tensor_codeword(&d, &junk_col, T), "PoC 3 (junk column): rejected");

    for k in 0..20 {
        let mut r = on_grid(&rand_biv_poly(T, rng));
        if k % 2 == 1 {
            r[(k % N, (3 * k) % N)] += nonzero();
        }
        assert_eq!(rs_is_tensor_codeword(&d, &r, T), naive_tensor(&r, T), "FFT = rows and columns with Lagrange");
    }
    assert!(!rs_is_tensor_codeword(&d, &Matrix::zeros(N, N - 1), T), "non-square matrix: rejected");
}

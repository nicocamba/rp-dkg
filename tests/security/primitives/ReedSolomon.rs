//! Entry point PR-RS: decoding adversarial values never gives a wrong polynomial.

use crate::common::*;
use dkg_avss::F;
use dkg_avss::primitives::polynomial::Poly;
use dkg_avss::primitives::reed_solomon::{rs_decode, rs_is_codeword, rs_online_decode};

fn random_upoly(degree: usize) -> Poly {
    Poly::from_coeffs((0..=degree).map(|_| rand_f()).collect())
}

fn evals(f: &Poly, xs: &[F]) -> Vec<F> {
    xs.iter().map(|&x| f.evaluate(x)).collect()
}

fn corrupt(mut ys: Vec<F>, at: &[usize]) -> Vec<F> {
    for &k in at {
        ys[k] += nonzero();
    }
    ys
}

/// Covers: PR-RS.FORGE.
#[test]
fn berlekamp_welch() {
    let xs = points();
    let f = random_upoly(T);
    let ys = evals(&f, &xs);
    assert_eq!(rs_decode(&xs, &ys, T, 0).unwrap(), Some(f.clone()), "no errors: returns f");
    for e in 1..=6 {
        let at: Vec<usize> = (0..e).map(|k| (5 * k + 2) % N).collect();
        assert_eq!(rs_decode(&xs, &corrupt(ys.clone(), &at), T, e).unwrap(), Some(f.clone()), "corrects {e} errors");
    }
    let seven = [0, 2, 4, 6, 8, 10, 12];
    assert_eq!(rs_decode(&xs, &corrupt(ys.clone(), &seven), T, 6).unwrap(), None, "7 errors: None");
    assert_eq!(rs_decode(&xs, &corrupt(ys.clone(), &[1, 9]), T, 1).unwrap(), None, "2 errors with max 1: None");

    assert!(!rs_is_codeword(&xs, &evals(&random_upoly(T + 1), &xs), T).unwrap(), "degree t+1 is not in the code");
    assert!(rs_is_codeword(&xs, &ys, T).unwrap(), "degree t is in the code");
    assert!(!rs_is_codeword(&xs, &corrupt(ys.clone(), &[7]), T).unwrap(), "one changed point no longer is");
    assert!(rs_decode(&xs[..6], &ys[..6], T, 2).is_err(), "6 points and 2 errors: parameter error");

    // Unordered subset (like V in GetShare).
    let idx = [15usize, 3, 8, 0, 11, 6, 13, 1, 9];
    let sx: Vec<F> = idx.iter().map(|&k| xs[k]).collect();
    let mut sy: Vec<F> = idx.iter().map(|&k| ys[k]).collect();
    sy[0] += nonzero();
    sy[4] += nonzero();
    assert_eq!(rs_decode(&sx, &sy, T, 2).unwrap(), Some(f), "9 unordered points with 2 errors");
}

/// Covers: PR-RS.FORGE, PR-RS.ORDER.
#[test]
fn online() {
    let xs = points();
    let f = random_upoly(T);
    let mut ys = evals(&f, &xs);
    for y in ys.iter_mut().take(T) {
        *y += nonzero(); // those of the corrupt parties arrive first
    }
    let mut first = 0;
    for m in 1..=N {
        if let Some(g) = rs_online_decode(&xs[..m], &ys[..m], T, T) {
            if first == 0 {
                first = m;
            }
            assert_eq!(g, f, "whenever it returns something, it is the correct polynomial");
        }
    }
    assert_eq!(first, 3 * T + 1, "decodes on reaching 3t+1 = 10 values (7 correct)");

    // 4 points of g and 3 of f: agreeing with 4 is not enough, 2t+1 = 7 are required.
    let g = random_upoly(T);
    let py: Vec<F> = (0..7).map(|k| if k < 4 { g.evaluate(xs[k]) } else { f.evaluate(xs[k]) }).collect();
    assert_eq!(rs_online_decode(&xs[..7], &py, T, T), None, "two mixed polynomials: picks neither");
    assert_eq!(rs_online_decode(&xs[..7], &evals(&f, &xs[..7]), T, T), Some(f), "2t+1 correct values suffice");
}

/// The decoder trusts nothing about its input: a point given twice must not
/// count as two agreements. (In the AVSS, V holds one value per sender, so
/// this cannot happen through the protocol; the decoder must not rely on it.)
/// Covers: PR-RS.DUP.
#[test]
fn a_repeated_point_does_not_count_twice() {
    let (t, xs_all) = (T, points());
    let f = random_upoly(t);
    // g: degree t, through 3 good points of f and one wrong point (x*, y*).
    let good: Vec<usize> = vec![0, 1, 2];
    let star = 5;
    let y_star = f.evaluate(xs_all[star]) + one();
    let mut gx: Vec<F> = good.iter().map(|&i| xs_all[i]).collect();
    let mut gy: Vec<F> = good.iter().map(|&i| f.evaluate(xs_all[i])).collect();
    gx.push(xs_all[star]);
    gy.push(y_star);
    let g = Poly::interpolate(&gx, &gy);
    assert_ne!(g, f);
    // 3 good points and the wrong one 4 times: 7 = 2t+1 "agreements" with g.
    let mut xs = gx[..3].to_vec();
    let mut ys = gy[..3].to_vec();
    for _ in 0..4 {
        xs.push(xs_all[star]);
        ys.push(y_star);
    }
    assert!(rs_decode(&xs, &ys, t, 0).is_err(), "repeated x: refused");
    assert!(rs_decode(&xs, &ys, t, 1).is_err());
    assert_eq!(rs_online_decode(&xs, &ys, t, t), None, "never g");
    assert!(rs_is_codeword(&xs, &ys, t).is_err(), "the codeword check refuses repeated x too");
}

/// Covers: PR-RS.MALF.
#[test]
fn malformed_inputs_are_rejected_without_panicking() {
    let xs = points();
    let f = random_upoly(T);
    let ys = evals(&f, &xs);
    assert!(rs_decode(&xs, &ys[..N - 1], T, 2).is_err(), "ys shorter than xs");
    assert!(rs_decode(&xs[..T], &ys[..T], T, 0).is_err(), "fewer than t+1 points");
    assert!(rs_decode(&[], &[], 0, 0).is_err(), "no points");
    assert!(rs_decode(&xs, &ys, N, 0).is_err(), "degree >= number of points");
    assert!(rs_decode(&xs, &ys, T, N).is_err(), "more errors than possible");
    assert_eq!(rs_online_decode(&xs, &ys[..3], T, T), None);
    assert_eq!(rs_online_decode(&[], &[], T, T), None);
    assert!(!rs_is_codeword(&xs, &ys[..N - 1], T).unwrap_or(false));
    assert!(rs_is_codeword(&xs[..T], &ys[..T], T).is_err());
}

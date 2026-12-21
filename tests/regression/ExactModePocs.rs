//! PoC 3 and 4 against the exact mode.

use crate::common::ExactModeSetup::{combine, forge, party, polys, row_msg};
use crate::common::*;

/// Covers: AV-DEAL.FORGE.
#[test]
fn poc3_exact_mode() {
    let (phi, r, mut a, b) = polys();
    let junk = rand_f();
    for i in 0..N {
        a[(i, T + 1)] += junk;
    }
    // The best the Dealer can publish is a psi of degree t; no row with junk matches it.
    let (bc, _) = forge(&a, &b, |alpha| combine_polys(&phi, &r, alpha));
    assert!(
        (0..N).all(|i| !party(i, &bc, &row_msg(&a, &b, i)).hon_d()),
        "PoC 3: junk column, every party rejects its row and nobody sends Echo"
    );
}

/// Covers: AV-ECHO.FORGE.
#[test]
fn poc4_exact_mode() {
    let (phi, r_true, a, b_true) = polys();
    let mut b = b_true.clone();
    for j in 0..N {
        b[(0, j)] = rand_f();
    }
    let (bc, alpha) = forge(&a, &b, |alpha| combine_polys(&phi, &r_true, alpha));
    let victim = 9;
    let p = party(victim, &bc, &row_msg(&a, &b, victim));
    let w = combine(&a, &b_true, alpha);
    let a_fake = w[(0, victim)] - alpha * b[(0, victim)];
    let fake = exact_echo_from_rows(victim, a_fake, b[(0, victim)], a.row(0), b.row(0));
    let real_a = exact_echo_from_rows(victim, a[(0, victim)], b[(0, victim)], a.row(0), b.row(0));
    assert!(
        p.hon_d() && !echo_accepted(&p, 0, &fake) && !echo_accepted(&p, 0, &real_a),
        "PoC 4: both variants rejected"
    );
}

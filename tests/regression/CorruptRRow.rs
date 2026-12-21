//! PoC 4 built step by step: a corrupt row of r with an exact psi.

use crate::common::*;
use dkg_avss::F;
use dkg_avss::primitives::fri_bivariate::fri_prove;
use dkg_avss::primitives::matrix::Matrix;
use dkg_avss::primitives::merkle::{Commitment, MerkleTree, commit};
use dkg_avss::primitives::polynomial::{BivPoly, rand_biv_poly, rand_biv_poly_with_secret};
use dkg_avss::protocol::avss::deal::{
    AvssSessionContext, BroadcastMessage, PrivateMessage, ProximityMode, ProximityProof, absorb_psi_commitments,
    avss_fri_query_count, derive_alpha, start_avss_transcript,
};
use dkg_avss::protocol::avss::getshare::ParticipantState;

fn test_ctx() -> AvssSessionContext {
    ctx(b"echo", ProximityMode::Fri)
}

/// Deal a Dealer would publish with rows A, B committed and EXACT psi =
/// phi + alpha r_true (it passes the FRI) even though B is not r_true.
fn forge(a: &Matrix, b: &Matrix, phi: &BivPoly, r_true: &BivPoly) -> (BroadcastMessage, F, Matrix) {
    let x = points();
    let c_phi_y: Vec<Commitment> = a.row_iter().map(commit).collect();
    let c_r_y: Vec<Commitment> = b.row_iter().map(commit).collect();
    let mut tr = start_avss_transcript(&test_ctx(), N, T, &x);
    let alpha = derive_alpha(&mut tr, &c_phi_y, &c_r_y);
    let w = Matrix::from_fn(N, N, |i, j| phi.evaluate(x[i], x[j]) + alpha * r_true.evaluate(x[i], x[j]));
    let rows: Vec<MerkleTree> = w.row_iter().map(MerkleTree::from_field).collect();
    let c_psi_y: Vec<Commitment> = rows.iter().map(MerkleTree::root).collect();
    absorb_psi_commitments(&mut tr, &c_psi_y);
    let pi = fri_prove(&w, &rows, T + 1, avss_fri_query_count(N, T).unwrap(), &mut tr).unwrap();
    (BroadcastMessage { c_phi_y, c_r_y, proof: ProximityProof::Fri { c_psi_y, pi } }, alpha, w)
}

/// Covers: AV-ECHO.FORGE.
#[test]
fn echo_with_false_a_is_rejected() {
    let rng = &mut rng();
    let phi = rand_biv_poly_with_secret(T, rand_f(), rng);
    let r = rand_biv_poly(T, rng);
    let a = grid(&phi);
    let mut b = grid(&r);
    for j in 0..N {
        b[(0, j)] = rand_f(); // r row of P_1: junk
    }
    let (bc, alpha, w) = forge(&a, &b, &phi, &r);
    let victim = 9;
    let mut p = ParticipantState::new(victim, N, T, &test_ctx()).unwrap();
    p.receive_deal(&bc, &PrivateMessage { a_i: a.row(victim).to_vec(), b_i: b.row(victim).to_vec() });
    assert!(p.hon_d(), "PoC 4: P_10 accepts the Deal (exact psi, passes the FRI)");

    let a_fake = w[(0, victim)] - alpha * b[(0, victim)];
    assert_ne!(a_fake, a[(0, victim)], "the false a is not phi(x_1, x_10)");
    let e1 = echo_from_rows(victim, a_fake, b[(0, victim)], a.row(0), b.row(0), w.row(0));
    assert!(!echo_accepted(&p, 0, &e1), "PoC 4: Echo with false a is rejected (not in c_phi_Y[0])");
    let e2 = echo_from_rows(victim, a[(0, victim)], b[(0, victim)], a.row(0), b.row(0), w.row(0));
    assert!(!echo_accepted(&p, 0, &e2), "PoC 4: Echo with true a and junk b is rejected");
    let e3 = echo_from_rows(victim, a[(1, victim)], b[(1, victim)], a.row(1), b.row(1), w.row(1));
    assert!(echo_accepted(&p, 1, &e3), "PoC 4: the honest Echo of P_2 is accepted");
}

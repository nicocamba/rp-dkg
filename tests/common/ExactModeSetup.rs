//! Setup shared by the tests that came from `tests/avss/ExactMode.rs`
//! (they are now split between several files).
#![allow(dead_code)]

use crate::common::*;
use dkg_avss::F;
use dkg_avss::primitives::domain::interpolate_at_zero;
use dkg_avss::primitives::matrix::Matrix;
use dkg_avss::primitives::merkle::{Commitment, commit};
use dkg_avss::primitives::polynomial::{BivPoly, rand_biv_poly, rand_biv_poly_with_secret};
use dkg_avss::primitives::reed_solomon::{rs_agreement, rs_is_codeword, rs_is_tensor_codeword};
use dkg_avss::protocol::avss::deal::{
    AvssSessionContext, BroadcastMessage, FRI_MIN_PARTICIPANTS, PrivateMessage, ProximityMode, ProximityProof,
    default_proximity_mode, derive_alpha, run_deal, start_avss_transcript,
};
use dkg_avss::protocol::avss::getshare::{ParticipantState, min_participants};

pub fn exact_ctx() -> AvssSessionContext {
    ctx(b"exact", ProximityMode::Exact)
}

/// Exact Deal with A, B committed and psi = make_psi(alpha).
pub fn forge(a: &Matrix, b: &Matrix, make_psi: impl Fn(F) -> BivPoly) -> (BroadcastMessage, F) {
    let c_phi_y: Vec<Commitment> = a.row_iter().map(commit).collect();
    let c_r_y: Vec<Commitment> = b.row_iter().map(commit).collect();
    let mut tr = start_avss_transcript(&exact_ctx(), N, T, &points());
    let alpha = derive_alpha(&mut tr, &c_phi_y, &c_r_y);
    (BroadcastMessage { c_phi_y, c_r_y, proof: ProximityProof::Exact { psi: make_psi(alpha) } }, alpha)
}

pub fn combine(a: &Matrix, b: &Matrix, alpha: F) -> Matrix {
    Matrix::from_fn(N, N, |i, j| a[(i, j)] + alpha * b[(i, j)])
}

pub fn row_msg(a: &Matrix, b: &Matrix, i: usize) -> PrivateMessage {
    PrivateMessage { a_i: a.row(i).to_vec(), b_i: b.row(i).to_vec() }
}

pub fn party(i: usize, bc: &BroadcastMessage, msg: &PrivateMessage) -> ParticipantState {
    let mut p = ParticipantState::new(i, N, T, &exact_ctx()).unwrap();
    p.receive_deal(bc, msg);
    p
}

/// phi, r and their grids A, B.
pub fn polys() -> (BivPoly, BivPoly, Matrix, Matrix) {
    let rng = &mut rng();
    let (phi, r) = (rand_biv_poly_with_secret(T, rand_f(), rng), rand_biv_poly(T, rng));
    let (a, b) = (grid(&phi), grid(&r));
    (phi, r, a, b)
}

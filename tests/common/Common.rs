//! Helpers shared by the tests (what the C++ code repeated in every file).
#![allow(dead_code)]

use dkg_avss::F;
use dkg_avss::primitives::domain::{Domain, make_evaluation_points};
use dkg_avss::primitives::field::{random_element, random_nonzero};
use dkg_avss::primitives::matrix::Matrix;
use dkg_avss::primitives::merkle::MerkleTree;
use dkg_avss::primitives::polynomial::BivPoly;
use dkg_avss::primitives::system_parameters::{SYSTEM_PARTICIPANTS, SYSTEM_THRESHOLD};
use dkg_avss::protocol::avss::deal::{AvssSessionContext, DealResult, ProximityMode, run_deal};
use dkg_avss::protocol::avss::getshare::{DealResponse, EchoMessage, EchoResult, ParticipantState};
use rand::rngs::ThreadRng;

pub const N: usize = SYSTEM_PARTICIPANTS;
pub const T: usize = SYSTEM_THRESHOLD;

pub fn rng() -> ThreadRng {
    rand::thread_rng()
}

pub fn one() -> F {
    F::from(1u64)
}

pub fn nonzero() -> F {
    random_nonzero(&mut rng())
}

pub fn rand_f() -> F {
    random_element(&mut rng())
}

pub fn ctx(session: &[u8], mode: ProximityMode) -> AvssSessionContext {
    AvssSessionContext { session_id: session.to_vec(), dealer_index: 0, proximity: mode }
}

pub fn points() -> Vec<F> {
    make_evaluation_points(N).unwrap()
}

pub fn domain() -> Domain {
    Domain::new(N).unwrap()
}

/// M[(i,j)] = P(x_i, x_j) evaluated point by point (without the FFT).
pub fn grid(p: &BivPoly) -> Matrix {
    let x = points();
    Matrix::from_fn(N, N, |i, j| p.evaluate(x[i], x[j]))
}

/// Polynomial of degree < kx in X and < ky in Y, with uniform coefficients.
pub fn random_poly(kx: usize, ky: usize) -> BivPoly {
    BivPoly::from_coeffs((0..kx).map(|_| (0..ky).map(|_| rand_f()).collect()).collect())
}

/// FRI-mode Echo towards `to` built from the given rows (paths of those rows).
pub fn echo_from_rows(to: usize, a: F, b: F, a_row: &[F], b_row: &[F], w_row: &[F]) -> EchoMessage {
    EchoMessage {
        a_ij: a,
        b_ij: b,
        path_phi: MerkleTree::from_field(a_row).path(to),
        path_r: MerkleTree::from_field(b_row).path(to),
        path_psi: Some(MerkleTree::from_field(w_row).path(to)),
    }
}

/// Exact-mode Echo towards `to`: no path of psi, which is public (change 14).
pub fn exact_echo_from_rows(to: usize, a: F, b: F, a_row: &[F], b_row: &[F]) -> EchoMessage {
    EchoMessage {
        a_ij: a,
        b_ij: b,
        path_phi: MerkleTree::from_field(a_row).path(to),
        path_r: MerkleTree::from_field(b_row).path(to),
        path_psi: None,
    }
}

/// p with `delta` added to the coefficient of X^i Y^j (inside its shape).
pub fn with_coeff(p: &BivPoly, i: usize, j: usize, delta: F) -> BivPoly {
    let mut c = p.coeffs_x().to_vec();
    c[i][j] += delta;
    BivPoly::from_coeffs(c)
}

/// p with one more row of coefficients: degree t+1 in X (outside the code).
pub fn with_extra_degree(p: &BivPoly) -> BivPoly {
    let mut c = p.coeffs_x().to_vec();
    c.push(vec![one(); c[0].len()]);
    BivPoly::from_coeffs(c)
}

/// psi = phi + alpha r, coefficient by coefficient ((t+1) x (t+1)).
pub fn combine_polys(phi: &BivPoly, r: &BivPoly, alpha: F) -> BivPoly {
    BivPoly::from_coeffs((0..=T).map(|i| (0..=T).map(|j| phi.coeff(i, j) + alpha * r.coeff(i, j)).collect()).collect())
}

/// Would this Echo enter V? (on a copy of the state).
pub fn echo_accepted(state: &ParticipantState, sender: usize, e: &EchoMessage) -> bool {
    let mut s = state.clone();
    matches!(s.receive_echo(sender, e), EchoResult::Accepted { .. })
}

/// Honest Deal and the responses (Echo) of the n parties.
pub struct Honest {
    pub ctx: AvssSessionContext,
    pub deal: DealResult,
    pub responses: Vec<DealResponse>,
}

impl Honest {
    pub fn run(ctx: AvssSessionContext) -> Self {
        let deal = run_deal(rand_f(), N, T, &ctx, &mut rng()).unwrap();
        let responses = (0..N)
            .map(|i| ParticipantState::new(i, N, T, &ctx).unwrap().receive_deal(&deal.broadcast, &deal.private[i]))
            .collect();
        Honest { ctx, deal, responses }
    }

    /// Honest Echo from `s` to `r`.
    pub fn echo(&self, s: usize, r: usize) -> EchoMessage {
        self.responses[s].echo_for(r).unwrap().clone()
    }

    /// Freshly initialised participant `i` that has already processed the honest Deal.
    pub fn with_deal(&self, i: usize) -> ParticipantState {
        let mut p = ParticipantState::new(i, N, T, &self.ctx).unwrap();
        p.receive_deal(&self.deal.broadcast, &self.deal.private[i]);
        p
    }

    pub fn fresh(&self, i: usize) -> ParticipantState {
        ParticipantState::new(i, N, T, &self.ctx).unwrap()
    }
}

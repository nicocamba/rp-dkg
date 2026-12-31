//! An honest Deal: the default mode and the published psi.

use crate::common::ExactModeSetup::{combine, exact_ctx, forge, polys};
use crate::common::*;
use dkg_avss::primitives::reed_solomon::rs_is_tensor_codeword;
use dkg_avss::protocol::avss::deal::{FRI_MIN_PARTICIPANTS, ProximityMode, ProximityProof, default_proximity_mode};

#[test]
fn default_mode() {
    for (n, t) in [(16, 3), (14, 4), (512, 127), (2048, 511)] {
        assert_eq!(default_proximity_mode(n, t), ProximityMode::Exact, "n = {n}");
    }
    assert_eq!(FRI_MIN_PARTICIPANTS, 4096, "measured in change 29");
    assert_eq!(default_proximity_mode(4096, 1023), ProximityMode::Fri);
    assert_eq!(default_proximity_mode(8192, 1023), ProximityMode::Fri);
    // Large, but the FRI cannot prove it: n or t+1 is not a power of 2, or n < 4t+1.
    for (n, t) in [(5000, 1023), (4096, 1000), (4096, 1365), (4096, 0), (8192, 2730), (4096, 2047)] {
        assert_eq!(default_proximity_mode(n, t), ProximityMode::Exact, "n = {n}, t = {t}");
    }
}

#[test]
fn honest_deal() {
    let h = Honest::run(exact_ctx());
    assert!(
        matches!(&h.deal.broadcast.proof, ProximityProof::Exact { psi } if psi.has_square_shape(T)),
        "the exact Deal publishes the (t+1) x (t+1) coefficients of psi and no FRI proof"
    );
    assert!((0..N).all(|i| h.responses[i].echoes.len() == N - 1), "the n parties accept it");
    assert!(
        h.responses.iter().all(|r| r.echoes.iter().all(|(_, e)| e.path_psi.is_none())),
        "exact mode: no Echo carries a path of psi"
    );
}

/// Change 14: the coefficients carry exactly the information of the old
/// n x n grid. Evaluated on the grid they give A + alpha B, which passes the
/// old degree check.
#[test]
fn coefficients_give_the_old_grid() {
    let (phi, r, a, b) = polys();
    let (bc, alpha) = forge(&a, &b, |alpha| combine_polys(&phi, &r, alpha));
    let ProximityProof::Exact { psi } = &bc.proof else { unreachable!() };
    let old = combine(&a, &b, alpha);
    assert_eq!(grid(psi), old, "grid of the published psi = A + alpha B");
    assert!(rs_is_tensor_codeword(&domain(), &old, T), "and it passes the change-10 check");
}

//! Entry point PR-FRI: a cheating prover or a tampered proof is rejected, and
//! what the proof opens reveals nothing about the secret.

use crate::common::BivariateFriSetup::{cheating_prove, commit_rows, context, grid_n, prove, run, verify, verify_l};
use crate::common::*;
use ark_ff::Field;
use dkg_avss::F;
use dkg_avss::primitives::fri_bivariate::{fri_prove, fri_query_count};
use dkg_avss::primitives::matrix::Matrix;
use dkg_avss::primitives::merkle::{Commitment, MerkleTree, commit};
use dkg_avss::primitives::polynomial::{BivPoly, Poly};
use dkg_avss::protocol::avss::deal::{
    AvssSessionContext, ProximityMode, ProximityProof, absorb_psi_commitments, avss_fri_query_count,
    deal_from_polynomials, derive_alpha, start_avss_transcript,
};

/// Covers: PR-FRI.FORGE.
#[test]
fn soundness() {
    let (n, k) = (N, T + 1);
    let q = fri_query_count(n, T, 128).unwrap();
    assert!(!run(&grid_n(&random_poly(k + 1, k), n), k, q), "degree t+1 in X is rejected");
    assert!(!run(&grid_n(&random_poly(k, k + 1), n), k, q), "degree t+1 in Y is rejected");
    assert!(!run(&grid_n(&random_poly(n, n), n), k, q), "degree n-1 is rejected");

    let mut m = grid_n(&random_poly(k, k), n);
    let junk = rand_f();
    for a in 0..n {
        m[(a, T + 1)] += junk;
    }
    assert!(!run(&m, k, q), "PoC 3: junk in column t+1 is rejected");

    let mut single = grid_n(&random_poly(k, k), n);
    single[(5, 9)] += junk;
    assert!(!run(&single, k, q), "a single wrong point is detected (failure prob. ~2^-24)");
}

/// Covers: PR-FRI.FORGE, PR-FRI.MALF, PR-FRI.ORDER.
#[test]
fn tampered_proofs() {
    let (n, k) = (N, T + 1);
    let q = fri_query_count(n, T, 128).unwrap();
    let m = grid_n(&random_poly(k, k), n);
    let c = commit_rows(&m);
    let good = prove(&m, &c, k, q);
    assert!(verify(&good, &c, n, k, q), "the honest proof verifies");

    let mut p = good.clone();
    p.final_value += one();
    assert!(!verify(&p, &c, n, k, q), "altered beta is rejected");

    let mut p = good.clone();
    p.layer_roots[0].0[0] ^= 1;
    assert!(!verify(&p, &c, n, k, q), "altered layer root is rejected");

    let mut p = good.clone();
    p.layers[0].values_mut().next().unwrap().values[2] += one();
    assert!(!verify(&p, &c, n, k, q), "altered value of a layer-1 fiber is rejected");

    let mut p = good.clone();
    p.layer0.values_mut().next().unwrap().values[0] += one();
    assert!(!verify(&p, &c, n, k, q), "altered value of a layer-0 fiber is rejected");

    let mut p = good.clone();
    p.layer0.values_mut().next().unwrap().paths.swap(0, 1);
    assert!(!verify(&p, &c, n, k, q), "swapped layer-0 paths are rejected");

    let mut p = good.clone();
    p.layer0.pop_first();
    assert!(!verify(&p, &c, n, k, q), "a needed fiber is missing -> rejected");

    let mut p = good.clone();
    let first = good.layer0.values().next().unwrap().clone();
    p.layer0.insert(n * n, first);
    assert!(!verify(&p, &c, n, k, q), "extra fiber -> rejected (canonical proof)");

    assert!(!verify_l(&good, &c, n, k, q, "other-context"), "rejected with another transcript");
    assert!(!verify(&good, &c, n, k, q - 1), "rejected with another number of queries");
    assert!(!verify(&good, &c, n, 2, q), "rejected with another k");
    let mut other = c.clone();
    other.roots[3].0[0] ^= 1;
    assert!(!verify(&good, &other, n, k, q), "rejected with another row root");
}

/// Covers: PR-FRI.FORGE.
#[test]
fn cheating_prover_inconsistent_layer() {
    let (n, k) = (N, T + 1);
    let q = fri_query_count(n, T, 128).unwrap();
    let bad = grid_n(&random_poly(n, n), n);
    let good = grid_n(&random_poly(k, k), n);
    let c = commit_rows(&bad);
    let pf = cheating_prove(&bad, &c.trees, &good, q, &mut context(&c.roots, "fri-test"));
    assert!(!verify(&pf, &c, n, k, q), "layer 1 that is not the folding of layer 0: rejected");

    // Control: the same prover with bad = good is honest and must be accepted
    // (otherwise the test would prove nothing).
    let cg = commit_rows(&good);
    let honest = cheating_prove(&good, &cg.trees, &good, q, &mut context(&cg.roots, "fri-test"));
    assert!(verify(&honest, &cg, n, k, q), "control: the hand-written prover with bad = good is accepted");
}

/// Two Deals with different secrets that t parties cannot tell apart through
/// psi. Corrupt parties C = {P_1..P_t} know their rows phi(x_i, Y), r(x_i, Y)
/// (private rows) and their columns phi(X, x_i), r(X, x_i) (the Echo values
/// the others send them). Add to phi the polynomial
/// delta = c * Z(X) * Z(Y), with Z(X) = prod_{i in C} (X - x_i): degree t in
/// each variable, zero on those rows and columns, and delta(0,0) = c * Z(0)^2
/// != 0. Take r' = r - delta / alpha. Then psi' = phi' + alpha r' = psi, the
/// rows and columns of C do not change, and phi'(0,0) is any value we want.
fn second_world(phi: &BivPoly, r: &BivPoly, alpha: F, secret: F, corrupt: &[usize]) -> (BivPoly, BivPoly) {
    let x = points();
    let z = corrupt.iter().fold(Poly::from_coeffs(vec![one()]), |acc, &i| {
        let mut c = vec![F::from(0u64); acc.coeffs().len() + 1];
        for (k, &a) in acc.coeffs().iter().enumerate() {
            c[k + 1] += a;
            c[k] -= a * x[i];
        }
        Poly::from_coeffs(c)
    });
    let z0 = z.coeff(0);
    let c = (secret - phi.coeff(0, 0)) / (z0 * z0);
    let delta = |i: usize, j: usize| c * z.coeff(i) * z.coeff(j);
    let alpha_inv = alpha.inverse().unwrap();
    let phi2 =
        BivPoly::from_coeffs((0..=T).map(|i| (0..=T).map(|j| phi.coeff(i, j) + delta(i, j)).collect()).collect());
    let r2 = BivPoly::from_coeffs(
        (0..=T).map(|i| (0..=T).map(|j| r.coeff(i, j) - delta(i, j) * alpha_inv).collect()).collect(),
    );
    (phi2, r2)
}

/// Everything about psi that the FRI mode publishes (the roots of its rows
/// and the proof: every opened value, every folded layer) for a given psi,
/// continuing the transcript of the real Deal of (phi, r).
fn fri_view(phi: &BivPoly, r: &BivPoly, psi: &Matrix, ctx: &AvssSessionContext) -> ProximityProof {
    let d = domain();
    let (a, b) = (grid(phi), grid(r));
    let mut tr = start_avss_transcript(ctx, N, T, d.points());
    let _alpha = derive_alpha(
        &mut tr,
        &a.row_iter().map(commit).collect::<Vec<_>>(),
        &b.row_iter().map(commit).collect::<Vec<_>>(),
    );
    let trees: Vec<MerkleTree> = psi.row_iter().map(MerkleTree::from_field).collect();
    let c_psi_y: Vec<Commitment> = trees.iter().map(MerkleTree::root).collect();
    absorb_psi_commitments(&mut tr, &c_psi_y);
    let pi = fri_prove(psi, &trees, T + 1, avss_fri_query_count(N, T).unwrap(), &mut tr).unwrap();
    ProximityProof::Fri { c_psi_y, pi }
}

/// Covers: PR-FRI.LEAK.
#[test]
fn psi_and_its_openings_reveal_nothing_about_the_secret_to_t_parties() {
    let corrupt = [0, 4, 9];
    assert_eq!(corrupt.len(), T);
    for mode in [ProximityMode::Exact, ProximityMode::Fri] {
        let c = ctx(b"leak", mode);
        let (phi, r) = (random_poly(T + 1, T + 1), random_poly(T + 1, T + 1));
        let deal = deal_from_polynomials(&phi, &r, N, T, &c).unwrap();
        // The alpha of the real Deal (Fiat-Shamir over the roots of phi and r).
        let alpha = {
            let mut tr = start_avss_transcript(&c, N, T, domain().points());
            derive_alpha(&mut tr, &deal.broadcast.c_phi_y, &deal.broadcast.c_r_y)
        };
        let other_secret = rand_f();
        let (phi2, r2) = second_world(&phi, &r, alpha, other_secret, &corrupt);

        assert!(phi2.fits_degree(T) && r2.fits_degree(T), "the second world is a valid Dealer");
        assert_eq!(phi2.coeff(0, 0), other_secret);
        assert_ne!(phi.coeff(0, 0), phi2.coeff(0, 0), "two different secrets");
        let x = points();
        for &i in &corrupt {
            assert_eq!(phi.row_at(x[i]), phi2.row_at(x[i]), "same private row of phi for P_{}", i + 1);
            assert_eq!(r.row_at(x[i]), r2.row_at(x[i]), "same private row of r for P_{}", i + 1);
            assert_eq!(phi.column_at(x[i]), phi2.column_at(x[i]), "same Echo values (a) for P_{}", i + 1);
            assert_eq!(r.column_at(x[i]), r2.column_at(x[i]), "same Echo values (b) for P_{}", i + 1);
        }
        let psi = combine_polys(&phi, &r, alpha);
        let psi2 = combine_polys(&phi2, &r2, alpha);
        assert_eq!(psi, psi2, "psi is the same polynomial in both worlds");

        // What the Deal publishes about psi is a function of psi alone (given
        // the transcript): the same in both worlds.
        match &deal.broadcast.proof {
            ProximityProof::Exact { psi: published } => assert_eq!(published, &psi, "exact mode publishes psi itself"),
            fri @ ProximityProof::Fri { .. } => {
                assert_eq!(fri, &fri_view(&phi, &r, &grid(&psi), &c), "the helper rebuilds the real FRI proof");
                assert_eq!(fri, &fri_view(&phi, &r, &grid(&psi2), &c), "same roots of psi and same openings");
            }
        }
        // What differs is only the hash roots of the rows of honest parties:
        // they hide the rows in the random-oracle model (02 change 22, limits).
        let deal2 = deal_from_polynomials(&phi2, &r2, N, T, &c).unwrap();
        for i in 0..N {
            let same = deal.broadcast.c_phi_y[i] == deal2.broadcast.c_phi_y[i];
            assert_eq!(same, corrupt.contains(&i), "root of row {} of phi", i + 1);
        }
    }
}

/// Covers: PR-FRI.MALF, WIRE.MALF.
#[test]
fn a_dealer_that_changes_any_byte_of_its_fri_proof_crashes_nobody() {
    use dkg_avss::protocol::avss::deal::{AvssSessionContext, ProximityMode, run_deal};
    use dkg_avss::protocol::avss::getshare::ParticipantState;
    use dkg_avss::wire::{Body, WireParams, decode, encode};
    use rand::{Rng, RngCore};
    use std::rc::Rc;
    let (n, t) = (16, 3);
    let mut rng = rand::thread_rng();
    let ctx = AvssSessionContext { session_id: b"fri fuzz".to_vec(), dealer_index: 2, proximity: ProximityMode::Fri };
    let deal = run_deal(dkg_avss::primitives::field::random_element(&mut rng), n, t, &ctx, &mut rng).unwrap();
    let p = WireParams { n, t, mode: ProximityMode::Fri };
    let honest = encode(&Body::PublicDeal(Rc::new(deal.broadcast)), &p).unwrap();
    // Whatever still decodes goes through the whole verification.
    let (mut decoded, mut accepted) = (0, 0);
    for k in 0..1500 {
        let mut bytes = honest.clone();
        for _ in 0..1 + k % 4 {
            let at = rng.gen_range(1..bytes.len());
            bytes[at] = if k % 3 == 0 { rng.next_u32() as u8 } else { bytes[at] ^ (1 << rng.gen_range(0..8)) };
        }
        if bytes == honest {
            continue; // the changes undid each other
        }
        if let Ok(Body::PublicDeal(b)) = decode(&bytes, &p) {
            decoded += 1;
            let mut part = ParticipantState::new(5, n, t, &ctx).unwrap();
            part.receive_public_deal(&b);
            accepted += usize::from(part.deal_verified());
        }
    }
    assert!(decoded > 500, "{decoded} changed proofs still decoded");
    assert_eq!(accepted, 0, "a changed proof was accepted");
}

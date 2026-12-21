//! The 4 attacks of the audit of the original code; each must keep failing.

use crate::common::*;
use ark_ff::Field;
use dkg_avss::F;
use dkg_avss::primitives::fri_bivariate::fri_prove;
use dkg_avss::primitives::matrix::Matrix;
use dkg_avss::primitives::merkle::{Commitment, MerkleTree, commit};
use dkg_avss::primitives::polynomial::{BivPoly, Poly, rand_biv_poly, rand_biv_poly_with_secret};
use dkg_avss::protocol::avss::deal::{
    AvssSessionContext, BroadcastMessage, PrivateMessage, ProximityMode, ProximityProof, absorb_psi_commitments,
    avss_fri_query_count, derive_alpha, run_deal, start_avss_transcript,
};
use dkg_avss::protocol::avss::getshare::{EchoMessage, EchoResult, ParticipantState};

fn poc_ctx() -> AvssSessionContext {
    ctx(b"poc", ProximityMode::Fri)
}

/// Rank and solution (if the system is determined) of [M | rhs] by Gaussian elimination.
fn solve(mut rows: Vec<Vec<F>>, unknowns: usize) -> (usize, Option<Vec<F>>) {
    let zero = F::from(0u64);
    let mut r = 0;
    for c in 0..unknowns {
        let Some(p) = (r..rows.len()).find(|&i| rows[i][c] != zero) else { continue };
        rows.swap(r, p);
        let inv = rows[r][c].inverse().unwrap();
        for v in rows[r].iter_mut() {
            *v *= inv;
        }
        let pivot_row = rows[r].clone();
        for (i, row) in rows.iter_mut().enumerate() {
            if i != r && row[c] != zero {
                let f = row[c];
                for (x, &y) in row.iter_mut().zip(&pivot_row) {
                    *x -= f * y;
                }
            }
        }
        r += 1;
    }
    if r < unknowns {
        return (r, None);
    }
    (r, Some((0..unknowns).map(|i| rows[i][unknowns]).collect()))
}

/// PoC 1 (privacy): t corrupt parties know their row and their column and try
/// to solve the linear system to obtain phi(0,0). With phi in F_t[X,Y]
/// ((t+1)^2 unknowns) the system is not determined.
fn attack_privacy() -> bool {
    let x = points();
    let secret = rand_f();
    let d = run_deal(secret, N, T, &poc_ctx(), &mut rng()).unwrap();
    let mon: Vec<(u64, u64)> = (0..=T as u64).flat_map(|a| (0..=T as u64).map(move |b| (a, b))).collect();
    let mut rows = Vec::new();
    let mut add_eq = |xx: F, yy: F, v: F| {
        let mut r: Vec<F> = mon.iter().map(|&(a, b)| xx.pow([a]) * yy.pow([b])).collect();
        r.push(v);
        rows.push(r);
    };
    for c in 0..T {
        for j in 0..N {
            add_eq(x[c], x[j], d.private[c].a_i[j]); // their private row
        }
        for k in T..N {
            add_eq(x[k], x[c], d.private[k].a_i[c]); // Echo from the honest parties
        }
    }
    let m = rows.len();
    let (rank, sol) = solve(rows, mon.len());
    println!("   [PoC 1] {T} corrupt parties: {m} equations, {} unknowns, rank {rank}", mon.len());
    sol.is_some_and(|s| s[0] == secret)
}

/// PoC 2: a Byzantine P_1 sends P_10 the VALID opening of the position of P_5.
fn attack_echo_position_swap() -> bool {
    let h = Honest::run(poc_ctx());
    let victim = 9;
    let mut p = h.with_deal(victim);
    let evil = h.echo(0, 4); // valid opening meant for P_5
    p.receive_echo(0, &evil);
    for s in (1..N).filter(|&s| s != victim) {
        p.receive_echo(s, &h.echo(s, victim));
    }
    for s in 0..N {
        p.receive_ready(s);
    }
    let Some(res) = p.reconstruct() else { return false };
    let got = res.phi_share.evaluate(F::from(0u64));
    let xs = points();
    let col: Vec<F> = (0..=T).map(|k| h.deal.private[k].a_i[victim]).collect();
    let expected = Poly::interpolate(&xs[..=T], &col).evaluate(F::from(0u64));
    got != expected
}

struct Forged {
    bc: BroadcastMessage,
    rows: Vec<MerkleTree>,
    alpha: F,
    w: Matrix,
}

/// What a Dealer would publish from A and B, like run_deal. If phi and r_true
/// are given, psi = phi + alpha r_true (EXACT even though B is not r_true).
fn forge_deal(a: &Matrix, b: &Matrix, exact: Option<(&BivPoly, &BivPoly)>) -> Forged {
    let x = points();
    let c_r_y: Vec<Commitment> = b.row_iter().map(commit).collect();
    let c_phi_y: Vec<Commitment> = a.row_iter().map(commit).collect();
    let mut tr = start_avss_transcript(&poc_ctx(), N, T, &x);
    let alpha = derive_alpha(&mut tr, &c_phi_y, &c_r_y);
    let w = Matrix::from_fn(N, N, |i, j| match exact {
        Some((phi, r)) => phi.evaluate(x[i], x[j]) + alpha * r.evaluate(x[i], x[j]),
        None => a[(i, j)] + alpha * b[(i, j)],
    });
    let rows: Vec<MerkleTree> = w.row_iter().map(MerkleTree::from_field).collect();
    let c_psi_y: Vec<Commitment> = rows.iter().map(MerkleTree::root).collect();
    absorb_psi_commitments(&mut tr, &c_psi_y);
    let pi = fri_prove(&w, &rows, T + 1, avss_fri_query_count(N, T).unwrap(), &mut tr).unwrap();
    Forged { bc: BroadcastMessage { c_phi_y, c_r_y, proof: ProximityProof::Fri { c_psi_y, pi } }, rows, alpha, w }
}

fn deliver(victim: usize, f: &Forged, a: &Matrix, b: &Matrix) -> ParticipantState {
    let mut p = ParticipantState::new(victim, N, T, &poc_ctx()).unwrap();
    p.receive_deal(&f.bc, &PrivateMessage { a_i: a.row(victim).to_vec(), b_i: b.row(victim).to_vec() });
    p
}

/// PoC 3: junk in column t+1 of ALL the rows of A; the FRI must reject.
fn attack_proximity_proof() -> bool {
    let rng = &mut rng();
    let mut a = grid(&rand_biv_poly_with_secret(T, rand_f(), rng));
    let b = grid(&rand_biv_poly(T, rng));
    let victim = 9;
    // Control: the same Deal WITHOUT junk must be accepted (otherwise the PoC would be wrong).
    let ok = deliver(victim, &forge_deal(&a, &b, None), &a, &b);
    assert!(ok.deal_verified() && ok.hon_d(), "[PoC 3] CONTROL FAILED: the honest Deal is not accepted");

    let junk = rand_f();
    for i in 0..N {
        a[(i, T + 1)] += junk;
    }
    let p = deliver(victim, &forge_deal(&a, &b, None), &a, &b);
    let row = Poly::interpolate(&points(), a.row(victim));
    // The FRI is measured (deal_verified), not hon_d.
    p.deal_verified() && row.degree().is_some_and(|d| d > T)
}

/// PoC 4: exact psi but junk r row for P_1; its Echo with a = psi - alpha b.
fn attack_corrupt_r_row() -> bool {
    let rng = &mut rng();
    let x = points();
    let phi = rand_biv_poly_with_secret(T, rand_f(), rng);
    let r = rand_biv_poly(T, rng);
    let a = grid(&phi);
    let mut b = grid(&r);
    for j in 0..N {
        b[(0, j)] = rand_f();
    }
    let f = forge_deal(&a, &b, Some((&phi, &r)));
    let victim = 9;
    let mut p = deliver(victim, &f, &a, &b);
    if !p.hon_d() {
        return false;
    }
    let e = EchoMessage {
        b_ij: b[(0, victim)],
        a_ij: f.w[(0, victim)] - f.alpha * b[(0, victim)],
        path_phi: MerkleTree::from_field(a.row(0)).path(victim),
        path_r: MerkleTree::from_field(b.row(0)).path(victim),
        path_psi: Some(f.rows[0].path(victim)),
    };
    let accepted = matches!(p.receive_echo(0, &e), EchoResult::Accepted { .. });
    accepted && e.a_ij != phi.evaluate(x[0], x[victim])
}

/// Covers: AV-DEAL.LEAK, AV-ROW.LEAK, AV-ECHO.LEAK.
#[test]
fn poc1_t_corrupt_parties_cannot_recover_secret() {
    assert!(!attack_privacy());
}

/// Covers: AV-ECHO.REPLAY.
#[test]
fn poc2_echo_with_swapped_position_does_not_change_share() {
    assert!(!attack_echo_position_swap());
}

/// Covers: AV-DEAL.FORGE, PR-FRI.FORGE.
#[test]
fn poc3_rows_of_degree_above_t_fail_fri() {
    assert!(!attack_proximity_proof());
}

/// Covers: AV-ECHO.FORGE.
#[test]
fn poc4_corrupt_r_row_cannot_sneak_false_point() {
    assert!(!attack_corrupt_r_row());
}

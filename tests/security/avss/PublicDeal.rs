//! Entry point AV-DEAL: the public part of the Deal (commitments and proof).

use crate::common::AvssOrdersSetup::{N, T, all_orders};
use crate::common::EchoRobustnessSetup::{VICTIM, honest};
use crate::common::ExactModeSetup::{forge, party, polys, row_msg};
use crate::common::*;
use dkg_avss::primitives::fri_bivariate::fri_verify;
use dkg_avss::primitives::polynomial::BivPoly;
use dkg_avss::protocol::avss::deal::{
    AvssSessionContext, BroadcastMessage, DealResult, ProximityMode, ProximityProof, absorb_psi_commitments,
    avss_fri_query_count, derive_alpha, run_deal, start_avss_transcript,
};
use dkg_avss::protocol::avss::getshare::{EchoResult, ParticipantState};
use dkg_avss::runs::avss::AvssFaultPlan;
use dkg_avss::simulator::InstanceOutcome;

fn accepts(deal: &DealResult, i: usize, ctx: &AvssSessionContext, bc: &BroadcastMessage) -> bool {
    let mut p = ParticipantState::new(i, N, T, ctx).unwrap();
    let r = p.receive_deal(bc, &deal.private[i]);
    p.hon_d() && r.echoes.len() == N - 1
}

fn avss_binding(mode: ProximityMode) {
    let ctx = AvssSessionContext { session_id: b"session-A".to_vec(), dealer_index: 2, proximity: mode };
    let deal = run_deal(rand_f(), N, T, &ctx, &mut rng()).unwrap();
    let bc = &deal.broadcast;
    assert!((0..N).all(|i| accepts(&deal, i, &ctx, bc)), "[{mode}] honest Deal: the n parties accept it");

    let other_session = AvssSessionContext { session_id: b"session-B".to_vec(), ..ctx.clone() };
    assert!(!accepts(&deal, 5, &other_session, bc), "[{mode}] the same Deal in ANOTHER session is rejected");
    let other_dealer = AvssSessionContext { dealer_index: 7, ..ctx.clone() };
    assert!(!accepts(&deal, 5, &other_dealer, bc), "[{mode}] the Deal of P_3 as the Deal of P_8 is rejected");
    let other_mode = AvssSessionContext {
        proximity: if mode == ProximityMode::Exact { ProximityMode::Fri } else { ProximityMode::Exact },
        ..ctx.clone()
    };
    assert!(!accepts(&deal, 5, &other_mode, bc), "[{mode}] the same Deal in the other mode is rejected");

    let mut bad_r = bc.clone();
    bad_r.c_r_y[0].0[0] ^= 1;
    assert!(!accepts(&deal, 5, &ctx, &bad_r), "[{mode}] changing c_r_Y of another party is rejected");
    let mut bad_phi = bc.clone();
    bad_phi.c_phi_y[0].0[0] ^= 1;
    assert!(!accepts(&deal, 5, &ctx, &bad_phi), "[{mode}] changing c_phi_Y of another party is rejected");

    let mut bad_psi = bc.clone();
    match &mut bad_psi.proof {
        ProximityProof::Fri { c_psi_y, .. } => c_psi_y[3].0[7] ^= 1,
        // Any (t+1) x (t+1) table has the right degree (change 14), but no
        // longer equals phi + alpha r: P_6 sees it in its own row.
        ProximityProof::Exact { psi } => *psi = with_coeff(psi, 1, 2, one()),
    }
    assert!(!accepts(&deal, 5, &ctx, &bad_psi), "[{mode}] changing psi / c_psi_Y of another party is rejected");
    if let ProximityProof::Exact { psi } = &bc.proof {
        let mut too_high = bc.clone();
        too_high.proof = ProximityProof::Exact { psi: with_extra_degree(psi) };
        let mut p = ParticipantState::new(5, N, T, &ctx).unwrap();
        p.receive_deal(&too_high, &deal.private[5]);
        assert!(!p.deal_verified(), "[{mode}] a psi of degree t+1 is rejected as a public Deal");
    }

    // alpha (and, in FRI mode, the FRI challenges) come from the transcript each participant redoes.
    let mut tr = start_avss_transcript(&ctx, N, T, &points());
    let alpha = derive_alpha(&mut tr, &bc.c_phi_y, &bc.c_r_y);
    let mut p0 = ParticipantState::new(0, N, T, &ctx).unwrap();
    p0.receive_deal(bc, &deal.private[0]);
    assert_eq!(p0.alpha(), Some(alpha), "[{mode}] alpha = transcript challenge");
    if let ProximityProof::Fri { c_psi_y, pi } = &bc.proof {
        absorb_psi_commitments(&mut tr, c_psi_y);
        assert!(fri_verify(pi, c_psi_y, N, T + 1, avss_fri_query_count(N, T).unwrap(), &mut tr));
    }
}

/// Covers: AV-DEAL.REPLAY, AV-DEAL.SPOOF.
#[test]
fn avss_binding_exact() {
    avss_binding(ProximityMode::Exact);
}

/// Covers: AV-DEAL.REPLAY, AV-DEAL.SPOOF, PR-FRI.REPLAY.
#[test]
fn avss_binding_fri() {
    avss_binding(ProximityMode::Fri);
}

/// Covers: AV-DEAL.DUP, AV-DEAL.FORGE.
#[test]
fn deal_only_once() {
    let h = honest();
    let mut p = h.with_deal(VICTIM);
    let again = p.receive_deal(&h.deal.broadcast, &h.deal.private[VICTIM]);
    assert!(again.echoes.is_empty() && p.valid_pairs().len() == 1, "a repeated Deal is ignored");

    let mut bad = h.deal.broadcast.clone();
    let ProximityProof::Exact { psi } = &mut bad.proof else { panic!("exact mode") };
    *psi = with_extra_degree(psi);
    let mut q = h.fresh(VICTIM);
    q.receive_deal(&bad, &h.deal.private[VICTIM]);
    assert_eq!(q.receive_echo(1, &h.echo(1, VICTIM)), EchoResult::Ignored);
    assert!(!q.deal_verified() && q.valid_pairs().is_empty(), "rejected Deal: the Echo messages are discarded");
}

/// Covers: AV-DEAL.MALF.
#[test]
fn wrong_shape_is_rejected() {
    let (phi, r, a, b) = polys();
    let (good, _) = forge(&a, &b, |alpha| combine_polys(&phi, &r, alpha));
    let ProximityProof::Exact { psi } = &good.proof else { unreachable!() };
    let mut shapes = vec![with_extra_degree(psi)];
    let mut c = psi.coeffs_x().to_vec();
    c[2].push(one()); // degree t+1 in Y in one row only
    shapes.push(BivPoly::from_coeffs(c));
    let mut c = psi.coeffs_x().to_vec();
    c.pop(); // t rows: a short table is not accepted either
    shapes.push(BivPoly::from_coeffs(c));
    for bad in shapes {
        let bc = BroadcastMessage { proof: ProximityProof::Exact { psi: bad }, ..good.clone() };
        assert!(
            (0..N).all(|i| !party(i, &bc, &row_msg(&a, &b, i)).deal_verified()),
            "a psi that is not (t+1) x (t+1): ALL reject the public Deal"
        );
    }
}

/// Covers: AV-DEAL.FORGE.
#[test]
fn invalid_proof_nobody_finishes() {
    let plan = AvssFaultPlan { corrupt_dealer_proximity_proof: true, ..Default::default() };
    all_orders(&plan, InstanceOutcome::NotCompleted);
}

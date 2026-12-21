//! The thresholds of each mode (Ready, reconstruction, minimum n).

use crate::common::ExactModeSetup::exact_ctx;
use crate::common::ReadyAndReconstructionSetup::test_ctx;
use crate::common::*;
use dkg_avss::F;
use dkg_avss::primitives::reed_solomon::rs_agreement;
use dkg_avss::protocol::avss::deal::ProximityMode;
use dkg_avss::protocol::avss::getshare::{ParticipantState, min_participants};

#[test]
fn paper_thresholds() {
    assert_eq!(min_participants(T, ProximityMode::Exact), 3 * T + 1);
    assert_eq!(min_participants(T, ProximityMode::Fri), 4 * T + 1);
    assert!(ParticipantState::new(0, 16, 5, &exact_ctx()).is_ok(), "exact mode allows t = 5");
    assert!(ParticipantState::new(0, 16, 6, &exact_ctx()).is_err(), "exact mode rejects t = 6");
    assert!(ParticipantState::new(0, 16, 4, &ctx(b"exact", ProximityMode::Fri)).is_err(), "FRI rejects t = 4");

    let h = Honest::run(exact_ctx());
    let victim = 9;
    let mut p = h.with_deal(victim);
    let mut ready_at = 0;
    for s in (0..N).filter(|&s| s != victim) {
        if ready_at == 0 && p.receive_echo(s, &h.echo(s, victim)).send_ready() {
            ready_at = p.valid_pairs().len();
        }
    }
    assert_eq!(ready_at, 2 * T + 1, "exact mode: Ready on reaching |V| = 2t+1 = 7");
}

#[test]
fn reconstruct_with_t_plus_1() {
    let victim = 9;
    for mode in [ProximityMode::Exact, ProximityMode::Fri] {
        let h = Honest::run(ctx(b"exact", mode));
        let mut p = h.with_deal(victim);
        let mut s = 0;
        while p.valid_pairs().len() < T + 1 {
            if s != victim {
                p.receive_echo(s, &h.echo(s, victim));
            }
            s += 1;
        }
        for s in 0..=2 * T {
            p.receive_ready(s);
        }
        let res = p.reconstruct();
        let col: Vec<F> = (0..N).map(|j| h.deal.private[j].a_i[victim]).collect();
        match mode {
            ProximityMode::Exact => assert_eq!(
                res.map(|r| rs_agreement(&r.phi_share, &points(), &col)),
                Some(N),
                "exact mode: with |V| = t+1 it interpolates the correct column"
            ),
            ProximityMode::Fri => assert!(res.is_none(), "FRI mode: with |V| = t+1 it still waits"),
        }
    }
}

#[test]
fn ready_threshold() {
    let h = Honest::run(test_ctx());
    let victim = 4;
    let mut p = h.with_deal(victim);
    let mut ready_at = 0;
    for s in (0..N).filter(|&s| s != victim) {
        if p.receive_echo(s, &h.echo(s, victim)).send_ready() {
            ready_at = p.valid_pairs().len();
        }
    }
    assert_eq!(ready_at, N - T, "Ready through the Echo path on reaching |V| = n - t = 13");
}

#[test]
fn n_below_4t_plus_1_is_rejected() {
    assert!(ParticipantState::new(0, 12, 3, &test_ctx()).is_err(), "rejects n = 12 < 4t+1 = 13");
}

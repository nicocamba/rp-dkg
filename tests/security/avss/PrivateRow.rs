//! Entry point AV-ROW: the private row each party gets from the Dealer.

use crate::common::AvssOrdersSetup::{N, T, all_orders, run, seeds};
use crate::common::DealSplitSetup::{VICTIM, both_modes};
use crate::common::EchoRobustnessSetup::honest;
use crate::common::ExactModeSetup::{forge, party, polys, row_msg};
use crate::common::ReadyAndReconstructionSetup::test_ctx;
use crate::common::*;
use dkg_avss::F;
use dkg_avss::primitives::polynomial::Poly;
use dkg_avss::protocol::avss::deal::ProximityMode;
use dkg_avss::runs::avss::AvssFaultPlan;
use dkg_avss::simulator::{InstanceOutcome, Random};

/// Covers: AV-ROW.OMIT.
#[test]
fn row_never_arrives() {
    for c in both_modes() {
        let h = Honest::run(c);
        let mut p = h.fresh(VICTIM);
        p.receive_public_deal(&h.deal.broadcast);
        for s in (0..N).filter(|&s| s != VICTIM) {
            assert!(!p.receive_echo(s, &h.echo(s, VICTIM)).send_ready(), "no row: no Ready through the Echo path");
        }
        for s in 0..=2 * T {
            p.receive_ready(s);
        }
        let col: Vec<_> = (0..N).map(|j| h.deal.private[j].a_i[VICTIM]).collect();
        let share = p.reconstruct().expect("the share comes from the Echo of the others");
        assert!(col.iter().zip(points()).all(|(v, x)| share.phi_share.evaluate(x) == *v), "the correct column");
    }
}

/// Covers: AV-ROW.DUP.
#[test]
fn only_the_first_row_counts() {
    for c in both_modes() {
        let h = Honest::run(c);
        let good = h.deal.private[VICTIM].clone();
        let mut bad = good.clone();
        bad.a_i[0] += one();

        let mut p = h.fresh(VICTIM);
        p.receive_public_deal(&h.deal.broadcast);
        p.receive_private_row(&bad);
        let r = p.receive_private_row(&good);
        assert!(!p.hon_d() && r.echoes.is_empty(), "bad row first: a later good row is ignored");

        let mut q = h.fresh(VICTIM);
        q.receive_private_row(&good);
        q.receive_private_row(&bad);
        q.receive_public_deal(&h.deal.broadcast);
        assert!(q.hon_d(), "good row first (stored before the public Deal): the second is ignored");
    }
}

/// Covers: AV-ROW.ORDER, AV-DEAL.FORGE.
#[test]
fn row_after_rejected_deal_is_ignored() {
    for c in both_modes() {
        let h = Honest::run(c.clone());
        let mut bad = h.deal.broadcast.clone();
        bad.c_r_y.pop(); // n-1 commitments: invalid public Deal in both modes
        let mut p = h.fresh(VICTIM);
        p.receive_public_deal(&bad);
        let r = p.receive_private_row(&h.deal.private[VICTIM]);
        assert!(!p.deal_verified() && r.echoes.is_empty() && !p.private_row_received());
    }
}

/// Covers: AV-ROW.FORGE.
#[test]
fn bad_row_with_buffer() {
    let h = honest();
    let mut p = h.fresh(VICTIM);
    for s in (0..N).filter(|&s| s != VICTIM) {
        p.receive_echo(s, &h.echo(s, VICTIM));
    }
    let mut wrong = h.deal.private[VICTIM].clone();
    wrong.a_i[0] += one();
    let r = p.receive_deal(&h.deal.broadcast, &wrong);
    assert!(!p.hon_d() && r.echoes.is_empty() && !r.send_ready && p.valid_pairs().len() == N - 1);
    for s in 0..=2 * T {
        p.receive_ready(s);
    }
    assert!(p.reconstruct().is_some(), "and with 2t+1 Ready it obtains its share");
}

/// Before change 14 a Dealer could publish psi = A + alpha B with one wrong
/// value, and the degree check made everyone reject it. Now it can only
/// publish a psi of the right degree, and the wrong value shows up where it
/// is: in one private row and in the Echo that carries it.
/// Covers: AV-ROW.FORGE.
#[test]
fn single_error_is_caught() {
    let (phi, r, a_true, b) = polys();
    let mut a = a_true.clone();
    a[(5, 9)] += nonzero();
    let (bc, _) = forge(&a, &b, |alpha| combine_polys(&phi, &r, alpha));
    assert!(!party(5, &bc, &row_msg(&a, &b, 5)).hon_d(), "P_6 rejects its row: no psi of degree t can match it");
    assert!((0..N).filter(|&i| i != 5).all(|i| party(i, &bc, &row_msg(&a, &b, i)).hon_d()), "the others accept");
    let p10 = party(9, &bc, &row_msg(&a, &b, 9));
    let e = exact_echo_from_rows(9, a[(5, 9)], b[(5, 9)], a.row(5), b.row(5));
    assert!(!echo_accepted(&p10, 5, &e), "the wrong value does not enter V of P_10");
}

/// Covers: AV-ROW.REPLAY.
#[test]
fn bad_private_row_still_gets_share() {
    let h = Honest::run(test_ctx());
    let victim = 4;
    let mut p = h.fresh(victim);
    let r = p.receive_deal(&h.deal.broadcast, &h.deal.private[3]); // the row of P_4
    assert!(!p.hon_d() && r.echoes.is_empty(), "P_5 with the row of P_4: hon_d = false, sends no Echo");
    assert_eq!(p.verified_deal().unwrap().c_phi_y.len(), N, "keeps the commitments (the FRI passed)");
    for s in (0..N).filter(|&s| s != victim) {
        p.receive_echo(s, &h.echo(s, victim));
    }
    for s in 0..=2 * T {
        p.receive_ready(s);
    }
    let col: Vec<F> = (0..N).map(|j| h.deal.private[j].a_i[victim]).collect();
    let expected = Poly::interpolate(&points(), &col);
    assert_eq!(
        p.reconstruct().map(|r| r.phi_share.clone()),
        Some(expected),
        "obtains its share from the Echo messages of the others"
    );
}

/// Covers: AV-ROW.FORGE.
#[test]
fn bad_rows() {
    let plan = AvssFaultPlan { bad_row_receivers: vec![5, 6, 7], ..Default::default() };
    all_orders(&plan, InstanceOutcome::Completed);
}

/// Change 15: rows that never arrive. The parties without a row get their
/// share from the Echo of the others, in any order.
/// Covers: AV-ROW.OMIT.
#[test]
fn missing_rows() {
    let plan = AvssFaultPlan { missing_row_receivers: vec![5, 6, 7], ..Default::default() };
    all_orders(&plan, InstanceOutcome::Completed);
}

/// Missing rows and corrupt parties that withhold their Echo at once: in
/// exact mode 16 - 3 - 3 = 10 >= 2t+1 Echo still arrive; in FRI mode they
/// are fewer than n - t = 13, nobody sends Ready and nobody finishes. Either
/// way, agreement holds: all honest parties end the same way.
/// Covers: AV-ROW.OMIT, AV-ECHO.OMIT.
#[test]
fn missing_rows_and_silent_parties() {
    let plan =
        AvssFaultPlan { missing_row_receivers: vec![5, 6, 7], echo_withholders: vec![2, 3, 4], ..Default::default() };
    for (mode, expected) in
        [(ProximityMode::Exact, InstanceOutcome::Completed), (ProximityMode::Fri, InstanceOutcome::NotCompleted)]
    {
        for seed in 0..seeds(mode) {
            assert_eq!(run(&plan, mode, &mut Random::new(seed), seed), expected, "[{mode}] seed {seed}");
        }
    }
}

/// Covers: AV-ROW.MALF.
#[test]
fn malformed_rows_are_rejected() {
    use dkg_avss::protocol::avss::deal::PrivateMessage;
    for ctx in both_modes() {
        let h = Honest::run(ctx.clone());
        let good = &h.deal.private[VICTIM];
        let short: Vec<F> = good.a_i[..N - 1].to_vec();
        let long: Vec<F> = [good.a_i.clone(), vec![one()]].concat();
        let rows = [
            PrivateMessage { a_i: vec![], b_i: vec![] },
            PrivateMessage { a_i: short.clone(), b_i: good.b_i.clone() },
            PrivateMessage { a_i: good.a_i.clone(), b_i: short },
            PrivateMessage { a_i: long.clone(), b_i: long },
        ];
        for (k, row) in rows.iter().enumerate() {
            // After the public part ...
            let mut p = h.fresh(VICTIM);
            p.receive_public_deal(&h.deal.broadcast);
            let r = p.receive_private_row(row);
            assert!(r.echoes.is_empty() && !p.hon_d(), "[{}] row {k} after the Deal", ctx.proximity);
            // ... and before it (stored, then checked).
            let mut p = h.fresh(VICTIM);
            p.receive_private_row(row);
            let r = p.receive_public_deal(&h.deal.broadcast);
            assert!(r.echoes.is_empty() && !p.hon_d(), "[{}] row {k} before the Deal", ctx.proximity);
            assert!(p.deal_verified(), "a bad row does not spoil the public Deal");
        }
    }
}

/// A corrupt party that is not the Dealer sends everyone a "private row" of
/// the instance before the real one arrives (reverse order: the last message
/// sent is the first delivered). The engine takes rows only from the Dealer.
/// Covers: AV-ROW.SPOOF.
#[test]
fn a_row_from_anyone_but_the_dealer_is_ignored() {
    use dkg_avss::protocol::avss::deal::{AvssSessionContext, PrivateMessage};
    use dkg_avss::simulator::{Adversary, Envelope, InstanceOutcome, Payload, Reverse, Simulation};
    use rand::SeedableRng;

    #[derive(Debug)]
    struct RowSpoofer {
        sent: bool,
    }
    impl Adversary for RowSpoofer {
        fn is_corrupt(&self, p: usize) -> bool {
            (1..=3).contains(&p)
        }
        fn on_receive(&mut self, msg: &Envelope) -> Vec<Envelope> {
            if self.sent {
                return Vec::new();
            }
            self.sent = true;
            let fake = PrivateMessage { a_i: vec![one(); N], b_i: vec![one(); N] };
            (0..N).map(|j| Envelope::new(msg.to, j, 0, Payload::PrivateRow(fake.clone()))).collect()
        }
    }

    for mode in [ProximityMode::Exact, ProximityMode::Fri] {
        let ctx = AvssSessionContext { session_id: b"spoof".to_vec(), dealer_index: 0, proximity: mode };
        let mut rng = rand::rngs::StdRng::seed_from_u64(1);
        let mut adv = RowSpoofer { sent: false };
        let mut sched = Reverse;
        let mut sim = Simulation::new(N, T, &mut sched, &mut adv).unwrap();
        sim.start_instance(rand_f(), &ctx, &mut rng).unwrap();
        sim.open();
        sim.run_to_end();
        assert_eq!(sim.check_instance(0), Ok(InstanceOutcome::Completed), "[{mode}]");
        for p in sim.honest_parties() {
            assert!(sim.participant(0, p).unwrap().hon_d(), "[{mode}] P{} kept the Dealer's row", p + 1);
        }
    }
}

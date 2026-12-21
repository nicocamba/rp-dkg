//! Entry point AV-ECHO: Echo messages from corrupt or impersonated parties.

use crate::common::AvssOrdersSetup::{N, all_orders};
use crate::common::EchoRobustnessSetup::{VICTIM, honest};
use crate::common::ExactModeSetup::{combine, exact_ctx, forge, party, polys, row_msg};
use crate::common::*;
use dkg_avss::F;
use dkg_avss::primitives::domain::interpolate_at_zero;
use dkg_avss::primitives::reed_solomon::rs_is_codeword;
use dkg_avss::protocol::avss::deal::{ProximityMode, run_deal};
use dkg_avss::protocol::avss::getshare::{EchoResult, ParticipantState};
use dkg_avss::runs::avss::AvssFaultPlan;
use dkg_avss::simulator::InstanceOutcome;

/// Covers: AV-ECHO.FORGE, AV-ECHO.REPLAY, AV-ECHO.MALF.
#[test]
fn honest_dealer() {
    let h = Honest::run(ctx(b"echo", ProximityMode::Fri));
    let victim = 9;
    let mut p = h.with_deal(victim);
    for s in (0..N).filter(|&s| s != victim) {
        p.receive_echo(s, &h.echo(s, victim));
    }
    assert_eq!(p.valid_pairs().len(), N, "P_10 accepts the n-1 Echo messages (|V| = n)");

    let fresh = h.with_deal(victim);
    let mut bad = h.echo(1, victim);
    bad.a_ij += one();
    assert!(!echo_accepted(&fresh, 1, &bad), "Echo with altered a is rejected");
    let mut wrong_pos = h.echo(1, victim);
    wrong_pos.path_phi = h.echo(1, 5).path_phi.clone();
    assert!(!echo_accepted(&fresh, 1, &wrong_pos), "Echo with the path of a from another position is rejected");
    let mut no_path = h.echo(1, victim);
    no_path.path_phi.siblings.clear();
    assert!(!echo_accepted(&fresh, 1, &no_path), "Echo without a path for a is rejected");
}

/// Covers: AV-ECHO.FORGE, AV-ECHO.DUP.
#[test]
fn seen_only_after_verification() {
    let h = honest();
    let mut p = h.with_deal(VICTIM);
    let mut broken = h.echo(1, VICTIM);
    broken.a_ij += one();
    assert_eq!(p.receive_echo(1, &broken), EchoResult::Rejected);
    assert_eq!(p.valid_pairs().len(), 1, "invalid Echo from P_2: rejected");
    p.receive_echo(1, &h.echo(1, VICTIM));
    assert_eq!(p.valid_pairs().len(), 2, "the valid Echo from P_2 arriving later IS accepted");
    assert_eq!(p.receive_echo(1, &h.echo(1, VICTIM)), EchoResult::Ignored);
    assert_eq!(p.valid_pairs().len(), 2, "a second valid Echo from P_2 does not count twice");
}

/// Covers: AV-ECHO.SPOOF.
#[test]
fn sender_from_channel() {
    let h = honest();
    let mut p = h.with_deal(VICTIM);
    assert_eq!(p.receive_echo(0, &h.echo(5, VICTIM)), EchoResult::Rejected, "P_1 cannot pass off the Echo of P_6");
    assert_eq!(p.valid_pairs().len(), 1);
    p.receive_echo(5, &h.echo(5, VICTIM));
    assert!(p.valid_pairs().len() == 2 && p.valid_pairs()[1].from_index == 5, "the real Echo of P_6 is accepted");
    assert_eq!(p.receive_echo(VICTIM, &h.echo(1, VICTIM)), EchoResult::Ignored, "Echo over its own channel");
    assert_eq!(p.receive_echo(N, &h.echo(1, VICTIM)), EchoResult::Ignored, "sender out of range");
    assert_eq!(p.valid_pairs().len(), 2);
}

/// Covers: AV-ECHO.ORDER.
#[test]
fn echo_before_deal() {
    let h = honest();
    let mut p = h.fresh(VICTIM);
    let mut any_ready = false;
    for s in (0..N).filter(|&s| s != VICTIM) {
        let r = p.receive_echo(s, &h.echo(s, VICTIM));
        assert_eq!(r, EchoResult::Buffered);
        any_ready |= r.send_ready();
    }
    assert!(!any_ready && p.valid_pairs().is_empty(), "before the Deal, Echo messages do not count");
    let r = p.receive_deal(&h.deal.broadcast, &h.deal.private[VICTIM]);
    assert_eq!(p.valid_pairs().len(), N, "when the Deal arrives, the n-1 buffered Echo messages are verified");
    assert!(r.send_ready && p.ready_sent(), "and receive_deal says Ready must be sent");
    assert_eq!(r.echoes.len(), N - 1, "and P_10 sends its own Echo messages");

    let mut q = h.fresh(VICTIM);
    let mut broken = h.echo(2, VICTIM);
    broken.b_ij += one();
    q.receive_echo(2, &broken);
    q.receive_echo(3, &h.echo(3, VICTIM));
    q.receive_deal(&h.deal.broadcast, &h.deal.private[VICTIM]);
    assert!(q.valid_pairs().len() == 2 && !q.seen_echo(2) && q.seen_echo(3), "from the buffer: invalid out, valid in");
    q.receive_echo(2, &h.echo(2, VICTIM));
    assert_eq!(q.valid_pairs().len(), 3, "P_3 can still send its valid Echo");
}

/// Covers: AV-ECHO.FORGE.
#[test]
fn wrong_value_does_not_enter_v() {
    let (phi, r, a_true, b) = polys();
    let victim = 9;
    let mut a = a_true.clone();
    a[(0, victim)] += nonzero();
    let (bc, _) = forge(&a, &b, |alpha| combine_polys(&phi, &r, alpha));
    let p = party(victim, &bc, &row_msg(&a, &b, victim));
    assert!(p.hon_d(), "exact psi: P_10 accepts the Deal");
    let e = exact_echo_from_rows(victim, a[(0, victim)], b[(0, victim)], a.row(0), b.row(0));
    assert!(!echo_accepted(&p, 0, &e), "the Echo of P_1 with the wrong value is rejected");
    let p1 = party(0, &bc, &row_msg(&a, &b, 0));
    assert!(p1.deal_verified() && !p1.hon_d(), "and P_1, if honest, would reject its row");
}

/// Covers: AV-ECHO.MALF.
#[test]
fn echo_format_per_mode() {
    let (phi, r, a, b) = polys();
    let (bc, alpha) = forge(&a, &b, |alpha| combine_polys(&phi, &r, alpha));
    let victim = 9;
    let p = party(victim, &bc, &row_msg(&a, &b, victim));
    let w = combine(&a, &b, alpha);
    let exact = exact_echo_from_rows(victim, a[(0, victim)], b[(0, victim)], a.row(0), b.row(0));
    let with_path = echo_from_rows(victim, a[(0, victim)], b[(0, victim)], a.row(0), b.row(0), w.row(0));
    assert!(echo_accepted(&p, 0, &exact), "control: the honest exact Echo is accepted");
    assert!(!echo_accepted(&p, 0, &with_path), "an Echo in the FRI format is rejected in exact mode");
}

/// Covers: AV-ECHO.OMIT, AV-READY.OMIT.
#[test]
fn t5_end_to_end() {
    let big_t = 5;
    let secret = rand_f();
    let deal = run_deal(secret, N, big_t, &exact_ctx(), &mut rng()).unwrap();
    let mut parts: Vec<ParticipantState> =
        (0..N).map(|i| ParticipantState::new(i, N, big_t, &exact_ctx()).unwrap()).collect();
    let responses: Vec<_> =
        parts.iter_mut().enumerate().map(|(i, p)| p.receive_deal(&deal.broadcast, &deal.private[i])).collect();
    let mut ready = [false; N];
    for s in big_t..N {
        // P_1..P_5 corrupt: silent
        for r in (0..N).filter(|&r| r != s) {
            if parts[r].receive_echo(s, responses[s].echo_for(r).unwrap()).send_ready() {
                ready[r] = true;
            }
        }
    }
    for s in (big_t..N).filter(|&s| ready[s]) {
        for p in parts.iter_mut() {
            p.receive_ready(s);
        }
    }
    let shares: Vec<F> = parts
        .iter()
        .map(|p| p.reconstruct().expect("everyone reconstructs").phi_share.evaluate(F::from(0u64)))
        .collect();
    let xs = points();
    assert!(rs_is_codeword(&xs, &shares, big_t).unwrap(), "shares of a single polynomial of degree 5");
    assert_eq!(interpolate_at_zero(&xs[..=big_t], &shares[..=big_t]), secret, "which gives the secret");
}

/// Covers: AV-ECHO.OMIT, AV-ECHO.FORGE, AV-ECHO.EQUIV.
#[test]
fn echo_faults() {
    let ids = vec![2, 3, 4];
    for plan in [
        AvssFaultPlan { echo_withholders: ids.clone(), ..Default::default() },
        AvssFaultPlan { forged_echo_senders: ids.clone(), ..Default::default() },
        AvssFaultPlan { equivocating_echo_senders: ids.clone(), ..Default::default() },
    ] {
        all_orders(&plan, InstanceOutcome::Completed);
    }
}

/// Covers: AV-ECHO.FLOOD.
#[test]
fn the_buffer_before_the_deal_holds_one_echo_per_sender() {
    let h = honest();
    let mut p = h.fresh(VICTIM);
    let real = h.echo(1, VICTIM);
    assert_eq!(p.receive_echo(1, &real), EchoResult::Buffered);
    // P2 then floods: 500 more Echo (some forged), and senders out of range.
    let mut fake = real.clone();
    fake.a_ij += one();
    for k in 0..500 {
        let e = if k % 2 == 0 { &fake } else { &real };
        assert_eq!(p.receive_echo(1, e), EchoResult::Ignored);
    }
    for from in [N, usize::MAX] {
        assert_eq!(p.receive_echo(from, &real), EchoResult::Ignored);
    }
    p.receive_deal(&h.deal.broadcast, &h.deal.private[VICTIM]);
    assert!(p.seen_echo(1), "the one kept is the first, and it is valid");
    assert_eq!(p.valid_pairs().len(), 2, "its own value and P2's");
}

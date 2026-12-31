//! Attacks on a DKG whose n is not a power of 2 (change 29): the thresholds
//! come from the real n, not from the size of the FFT.

use crate::common::AnyNSetup::{SIZES, check_dkg};
use crate::common::{ctx, rand_f};
use dkg_avss::primitives::domain::Domain;
use dkg_avss::primitives::merkle::{Leaf, LeafPosition, MerkleTree, hash_element, verify_path};
use dkg_avss::protocol::avss::deal::{ProximityMode, run_deal};
use dkg_avss::protocol::avss::getshare::{EchoMessage, EchoResult, ParticipantState};
use dkg_avss::runs::avss::AvssFaultPlan;
use dkg_avss::simulator::{ConsensusFaults, DealerFaults, PlanAdversary};
use rand::SeedableRng;
use rand::rngs::StdRng;

/// Exactly t corrupt parties, the last ones or the first ones.
fn corrupt(n: usize, t: usize, last: bool) -> Vec<usize> {
    if last { (n - t..n).collect() } else { (0..t).collect() }
}

/// t corrupt parties that say nothing useful: no Echo, no consensus.
/// Covers: AV-ECHO.OMIT, AG-VOTE.OMIT.
#[test]
fn t_silent_parties() {
    for (n, t) in SIZES {
        for last in [false, true] {
            let bad = corrupt(n, t, last);
            let plan = AvssFaultPlan { echo_withholders: bad.iter().map(|p| p + 1).collect(), ..Default::default() };
            let faults = ConsensusFaults { silent: bad.clone(), ..Default::default() };
            let mut adv = PlanAdversary::new(&plan, &DealerFaults::default(), &bad).with_consensus_faults(n, &faults);
            check_dkg(n, t, &mut adv, None, 11);
        }
    }
}

/// t corrupt parties that lie everywhere: invalid proofs, wrong Echo, early
/// Ready and two versions of Q. No Dealer with an invalid proof enters Q.
/// Covers: AV-DEAL.FORGE, AV-ECHO.FORGE, AG-VOTE.EQUIV.
#[test]
fn t_lying_parties() {
    for (n, t) in SIZES {
        for last in [false, true] {
            let bad = corrupt(n, t, last);
            let ids: Vec<usize> = bad.iter().map(|p| p + 1).collect();
            let plan = AvssFaultPlan {
                forged_echo_senders: ids.clone(),
                premature_ready_senders: ids.clone(),
                duplicate_ready_senders: ids,
                ..Default::default()
            };
            let dealers = DealerFaults { invalid_proof: bad.clone(), ..Default::default() };
            let faults = ConsensusFaults { equivocating: bad.clone(), ..Default::default() };
            let mut adv = PlanAdversary::new(&plan, &dealers, &bad).with_consensus_faults(n, &faults);
            let q = check_dkg(n, t, &mut adv, None, 12);
            assert!(q.iter().all(|d| !bad.contains(d)), "[n={n}, t={t}] a Dealer with an invalid proof is in Q");
        }
    }
}

/// t corrupt Dealers that deal twice, each version to one half.
/// Covers: BC-SEND.EQUIV.
#[test]
fn t_equivocating_dealers() {
    for (n, t) in SIZES {
        let bad = corrupt(n, t, true);
        let dealers = DealerFaults { equivocating: bad.clone(), ..Default::default() };
        check_dkg(n, t, &mut PlanAdversary::new(&AvssFaultPlan::default(), &dealers, &bad), None, 13);
    }
}

/// The positions n..N of a Merkle tree are padding: nobody can open them, not
/// even with a path that recomputes the root.
/// Covers: PR-MERKLE.MALF.
#[test]
fn padding_leaves_cannot_be_opened() {
    let n = 14;
    let values: Vec<_> = (0..n).map(|_| rand_f()).collect();
    let tree = MerkleTree::from_field(&values);
    for index in 0..n {
        let at = LeafPosition { index, n_leaves: n };
        assert!(verify_path(&tree.root(), &hash_element(&values[index]), at, &tree.path(index)));
    }
    for index in n..16 {
        let at = LeafPosition { index, n_leaves: n };
        assert!(!verify_path(&tree.root(), &Leaf([0; 32]), at, &tree.path(index)), "position {index} is padding");
    }
}

/// An Echo "from" one of the spare points of the FFT comes from nobody.
/// Covers: AV-ECHO.SPOOF.
#[test]
fn spare_points_are_not_parties() {
    let (n, t) = (14, 4);
    let context = ctx(b"spare", ProximityMode::Exact);
    let deal = run_deal(rand_f(), n, t, &context, &mut StdRng::seed_from_u64(1)).unwrap();
    let mut p = ParticipantState::new(0, n, t, &context).unwrap();
    p.receive_public_deal(&deal.broadcast);
    p.receive_private_row(&deal.private[0]);
    assert!(p.hon_d());
    let row = |v: &[_]| MerkleTree::from_field(v).path(0);
    let echo = |i: usize| EchoMessage {
        a_ij: deal.private[i].a_i[0],
        b_ij: deal.private[i].b_i[0],
        path_phi: row(&deal.private[i].a_i),
        path_r: row(&deal.private[i].b_i),
        path_psi: None,
    };
    for from in n..16 {
        assert_eq!(p.receive_echo(from, &echo(1)), EchoResult::Ignored);
        assert!(!p.receive_ready(from));
    }
    assert!(matches!(p.receive_echo(1, &echo(1)), EchoResult::Accepted { .. }), "the same Echo from its author");
    assert!(ParticipantState::new(14, n, t, &context).is_err(), "P_15 does not exist");
}

/// The FRI halves n and t+1 in every folding: other sizes are refused at
/// both ends, with an error and not with a proof that means less.
/// Covers: PR-FRI.MALF.
#[test]
fn fri_mode_refuses_other_sizes() {
    let context = ctx(b"fri sizes", ProximityMode::Fri);
    let rng = &mut StdRng::seed_from_u64(2);
    for (n, t) in [(14, 3), (17, 3), (20, 3), (32, 5), (32, 6)] {
        assert!(run_deal(rand_f(), n, t, &context, rng).is_err(), "Dealer with n={n}, t={t}");
        assert!(ParticipantState::new(0, n, t, &context).is_err(), "party with n={n}, t={t}");
    }
    assert!(run_deal(rand_f(), 32, 7, &context, rng).is_ok() && ParticipantState::new(0, 32, 7, &context).is_ok());
}

/// Exact mode still refuses more corrupt parties than n allows, counted with
/// the real n: 14 parties stand 4, although the FFT has 16 points.
/// Covers: AV-DEAL.MALF.
#[test]
fn thresholds_use_the_real_n() {
    let context = ctx(b"threshold", ProximityMode::Exact);
    for (n, max_t) in [(14, 4), (15, 4), (17, 5), (20, 6), (31, 10)] {
        assert!(ParticipantState::new(0, n, max_t, &context).is_ok());
        assert!(ParticipantState::new(0, n, max_t + 1, &context).is_err(), "n={n} does not stand t={}", max_t + 1);
    }
    assert!(Domain::new(0).is_err() && Domain::new(usize::MAX).is_err(), "no panic with absurd sizes");
}

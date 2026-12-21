//! Entry point AV-READY: premature, repeated or missing Ready messages.

use crate::common::AvssOrdersSetup::{CORRUPT, H1, N, SplitHonest, T, all_orders, seeds};
use dkg_avss::primitives::field::random_element;
use dkg_avss::protocol::avss::deal::{AvssSessionContext, ProximityMode};
use dkg_avss::runs::avss::AvssFaultPlan;
use dkg_avss::simulator::{InstanceOutcome, Random, Simulation};
use rand::SeedableRng;
use rand::rngs::StdRng;

/// Covers: AV-READY.ORDER, AV-READY.DUP.
#[test]
fn premature_and_duplicate_ready() {
    let ids = vec![2, 3, 4];
    let plan =
        AvssFaultPlan { premature_ready_senders: ids.clone(), duplicate_ready_senders: ids, ..Default::default() };
    all_orders(&plan, InstanceOutcome::Completed);
}

/// Covers: AV-READY.OMIT.
#[test]
fn ready_amplification_keeps_agreement() {
    for mode in [ProximityMode::Exact, ProximityMode::Fri] {
        // Exact mode: 2t+1 = 7 Echo values for Ready, so rows go to the 3
        // corrupt parties and H1. FRI mode: n - t = 13, so rows go to
        // P_1..P_13 and only H1 also gets the corrupt Echo.
        let with_row: Vec<usize> = match mode {
            ProximityMode::Exact => CORRUPT.iter().chain(&H1).copied().collect(),
            ProximityMode::Fri => (0..13).collect(),
        };
        for seed in 0..seeds(mode) {
            let ctx = AvssSessionContext { session_id: vec![9], dealer_index: 0, proximity: mode };
            let mut rng = StdRng::seed_from_u64(seed);
            let mut adv = SplitHonest { with_row: with_row.clone() };
            let mut sched = Random::new(seed);
            let mut sim = Simulation::new(N, T, &mut sched, &mut adv).unwrap();
            sim.start_instance(random_element(&mut rng), &ctx, &mut rng).unwrap();
            sim.run_to_end();
            let echo_ready = (0..N).filter(|&p| sim.participant(0, p).unwrap().hon_d()).count();
            assert!(echo_ready < N, "[{mode}] the split leaves honest parties without a row");
            assert_eq!(sim.check_instance(0), Ok(InstanceOutcome::Completed), "[{mode}] seed {seed}");
        }
    }
}

/// Covers: AV-READY.SPOOF.
#[test]
fn readies_from_out_of_range_senders_are_ignored() {
    use dkg_avss::protocol::avss::getshare::ParticipantState;
    let ctx = AvssSessionContext { session_id: b"ready".to_vec(), dealer_index: 0, proximity: ProximityMode::Exact };
    let mut p = ParticipantState::new(9, N, T, &ctx).unwrap();
    for from in [N, N + 1, 1 << 20, usize::MAX] {
        for _ in 0..10 {
            assert!(!p.receive_ready(from));
        }
    }
    assert_eq!(p.ready_count(), 0);
    for j in 0..T {
        assert!(!p.receive_ready(j));
    }
    assert!(p.receive_ready(T), "the (t+1)-th real Ready triggers its own");
}

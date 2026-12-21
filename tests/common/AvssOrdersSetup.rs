//! Setup shared by the tests that came from `tests/simulator/AvssOrders.rs`
//! (they are now split between several files).
#![allow(dead_code)]

use dkg_avss::primitives::field::random_element;
use dkg_avss::protocol::avss::deal::{AvssSessionContext, ProximityMode};
use dkg_avss::runs::avss::AvssFaultPlan;
use dkg_avss::simulator::{
    Adversary, Envelope, InstanceOutcome, Payload, PlanAdversary, Random, Reverse, Scheduler, Simulation, Slow,
};
use rand::SeedableRng;
use rand::rngs::StdRng;

pub const N: usize = 16;

pub const T: usize = 3;

/// Seeds per case: the FRI is slower to verify. `DKG_SIM_SEEDS=<k>` runs k
/// seeds in both modes (for long runs).
pub fn seeds(mode: ProximityMode) -> u64 {
    let default = match mode {
        ProximityMode::Exact => 30,
        ProximityMode::Fri => 4,
    };
    std::env::var("DKG_SIM_SEEDS").ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

pub fn run(plan: &AvssFaultPlan, mode: ProximityMode, scheduler: &mut dyn Scheduler, seed: u64) -> InstanceOutcome {
    let dealer = 0;
    let ctx = AvssSessionContext { session_id: seed.to_le_bytes().to_vec(), dealer_index: dealer, proximity: mode };
    let mut rng = StdRng::seed_from_u64(seed);
    let mut adv = PlanAdversary::for_avss(plan, dealer);
    let mut sim = Simulation::new(N, T, scheduler, &mut adv).unwrap();
    sim.start_instance(random_element(&mut rng), &ctx, &mut rng).unwrap();
    sim.open();
    sim.run_to_end();
    sim.check_instance(dealer).unwrap_or_else(|v| panic!("[{mode}, seed {seed}, {scheduler:?}] {v}"))
}

/// Every case with random orders, the reverse order and slow honest parties.
pub fn all_orders(plan: &AvssFaultPlan, expected: InstanceOutcome) {
    for mode in [ProximityMode::Exact, ProximityMode::Fri] {
        for seed in 0..seeds(mode) {
            assert_eq!(run(plan, mode, &mut Random::new(seed), seed), expected, "[{mode}] seed {seed}");
        }
        assert_eq!(run(plan, mode, &mut Reverse, 1), expected, "[{mode}] Reverse");
        let mut slow = Slow::new(vec![4, 5, 6], Random::new(99));
        assert_eq!(run(plan, mode, &mut slow, 2), expected, "[{mode}] Slow");
    }
}

/// A corrupt Dealer and two corrupt helpers split the honest parties: only
/// four honest parties (H1) get enough Echo to send Ready on their own, and
/// the corrupt Ready reaches H1 and one more party only. The other honest
/// parties finish only thanks to the t+1 rule (Ready amplification): with
/// t+1 = 4 Ready from H1 they send their own. Without that rule P_8 would
/// finish and P_9..P_16 would not, breaking agreement.
#[derive(Debug)]
pub struct SplitHonest {
    /// Parties (0-based) that get a private row; the rest never do.
    pub with_row: Vec<usize>,
}

pub const CORRUPT: [usize; 3] = [0, 1, 2];

pub const H1: [usize; 4] = [3, 4, 5, 6];

impl Adversary for SplitHonest {
    fn is_corrupt(&self, party: usize) -> bool {
        CORRUPT.contains(&party)
    }

    fn tamper(&mut self, msg: Envelope) -> Vec<Envelope> {
        let keep = match msg.payload {
            Payload::PrivateRow(_) => self.with_row.contains(&msg.to),
            Payload::Echo(_) => H1.contains(&msg.to) || CORRUPT.contains(&msg.to),
            Payload::Ready => H1.contains(&msg.to) || CORRUPT.contains(&msg.to) || msg.to == 7,
            _ => true,
        };
        if keep { vec![msg] } else { Vec::new() }
    }
}

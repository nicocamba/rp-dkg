//! Setup shared by the tests that came from `tests/simulator/Consensus.rs`
//! (they are now split between several files).
#![allow(dead_code)]

use dkg_avss::protocol::agreement::Timing;
use dkg_avss::protocol::avss::deal::ProximityMode;
use dkg_avss::runs::avss::AvssFaultPlan;
use dkg_avss::runs::dkg::{Agreement, DkgFaultPlan, ParallelDkgOutput, run_dkg_parallel};
use dkg_avss::simulator::{Fifo, MessageKind, PartialSync, Random, Scheduler};
use rand::SeedableRng;
use rand::rngs::StdRng;

pub const N: usize = 16;

pub const T: usize = 3;

pub const DELTA: u64 = 10;

pub const CONSENSUS: Agreement =
    Agreement::Consensus(Timing { delta: DELTA, validity_slack: 6 * DELTA, rho: 2 * DELTA });

pub fn seeds(base: u64) -> u64 {
    std::env::var("DKG_SIM_SEEDS").ok().and_then(|v| v.parse().ok()).map_or(base, |k: u64| base * k)
}

pub fn run(f: &DkgFaultPlan, s: &mut dyn Scheduler, seed: u64) -> ParallelDkgOutput {
    let what = format!("[seed {seed}, {s:?}]");
    run_dkg_parallel(f, ProximityMode::Exact, s, CONSENSUS, &mut StdRng::seed_from_u64(seed))
        .unwrap_or_else(|e| panic!("{what} {e}"))
}

/// The views in which the honest parties committed (decided through UAC).
pub fn views(out: &ParallelDkgOutput, honest: impl Fn(usize) -> bool) -> Vec<u64> {
    (0..N).filter(|&p| honest(p)).filter_map(|p| out.decision_views[p]).collect()
}

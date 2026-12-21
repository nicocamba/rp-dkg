//! Setup shared by the tests that came from `tests/simulator/ParallelDkg.rs`
//! (they are now split between several files).
#![allow(dead_code)]

use dkg_avss::protocol::avss::deal::ProximityMode;
use dkg_avss::runs::avss::AvssFaultPlan;
use dkg_avss::runs::dkg::{Agreement, AgreementPolicy, DkgFaultPlan, run_dkg_parallel};
use dkg_avss::simulator::{Fifo, Random, Reverse, Scheduler, Slow};
use rand::SeedableRng;
use rand::rngs::StdRng;

pub const N: usize = 16;

pub const T: usize = 3;

/// Exact-mode seeds per scenario and policy (FRI mode: one seed, it is
/// slower). `DKG_SIM_SEEDS=<k>` runs k seeds in both modes.
pub fn seeds() -> (u64, u64) {
    match std::env::var("DKG_SIM_SEEDS").ok().and_then(|v| v.parse().ok()) {
        Some(k) => (k, k),
        None => (6, 1),
    }
}

pub fn byz(f: AvssFaultPlan) -> DkgFaultPlan {
    DkgFaultPlan { byzantine_party_ids: vec![1, 2, 3], avss_participant_faults: f, ..Default::default() }
}

pub fn ids() -> Vec<usize> {
    vec![1, 2, 3]
}

pub fn check(f: &DkgFaultPlan, mode: ProximityMode, s: &mut dyn Scheduler, agreement: Agreement, seed: u64) {
    let what = format!("[{mode}, {agreement:?}, seed {seed}, {s:?}]");
    let out = run_dkg_parallel(f, mode, s, agreement, &mut StdRng::seed_from_u64(seed))
        .unwrap_or_else(|e| panic!("{what} {e}"));
    assert!(out.agreed_dealers.len() >= N - T, "{what} |Q| >= n - t");
    for d in &f.dealers_with_invalid_proof {
        assert!(!out.agreed_dealers.contains(d), "{what} a Dealer with an invalid proof is never in Q");
    }
    if agreement != Agreement::Oracle(AgreementPolicy::Latest) {
        assert_eq!(out.agreed_dealers.len(), N - T, "{what} Q has exactly n - t Dealers");
    }
}

pub const CONSENSUS: Agreement =
    Agreement::Consensus(dkg_avss::protocol::agreement::Timing { delta: 10, validity_slack: 60, rho: 20 });

/// A scenario with random orders (consensus, and the oracle with both
/// policies), everything in reverse, and three honest parties so slow that
/// the others decide before any of their AVSS has finished.
pub fn all_orders(f: DkgFaultPlan) {
    let (exact_seeds, fri_seeds) = seeds();
    for (mode, k) in [(ProximityMode::Exact, exact_seeds), (ProximityMode::Fri, fri_seeds)] {
        for seed in 0..k {
            check(&f, mode, &mut Random::new(seed), CONSENSUS, seed);
            if mode == ProximityMode::Exact && seed < 2 {
                check(&f, mode, &mut Random::new(seed), Agreement::Oracle(AgreementPolicy::Earliest), seed);
                check(&f, mode, &mut Random::new(seed), Agreement::Oracle(AgreementPolicy::Latest), seed);
            }
        }
        check(&f, mode, &mut Slow::new(vec![12, 13, 14], Random::new(5)), CONSENSUS, 2);
    }
    check(&f, ProximityMode::Exact, &mut Reverse, CONSENSUS, 1);
}

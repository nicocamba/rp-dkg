//! The parallel DKG with honest parties, with the oracle and with the consensus.

use crate::common::ParallelDkgSetup::{N, all_orders};
use dkg_avss::protocol::avss::deal::ProximityMode;
use dkg_avss::runs::dkg::{Agreement, AgreementPolicy, DkgFaultPlan, run_dkg_parallel};
use dkg_avss::simulator::Fifo;
use rand::SeedableRng;
use rand::rngs::StdRng;

/// Covers: AV-DEAL.ORDER, DKG-KEY.ORDER, NET-SCHED.ORDER.
#[test]
fn honest() {
    all_orders(DkgFaultPlan::default());
}

/// With calm delivery and an honest run, Q under the oracle's Latest is every Dealer.
/// Covers: AV-DEAL.ORDER.
#[test]
fn latest_takes_every_dealer_that_finished() {
    let out = run_dkg_parallel(
        &DkgFaultPlan::default(),
        ProximityMode::Exact,
        &mut Fifo,
        Agreement::Oracle(AgreementPolicy::Latest),
        &mut StdRng::seed_from_u64(0),
    )
    .unwrap();
    assert_eq!(out.agreed_dealers, (1..=N).collect::<Vec<_>>());
    assert!(out.global_shares.iter().all(Option::is_some));
}

//! Setup shared by the tests that came from `tests/dkg/ByzantineScenarios.rs`
//! (they are now split between several files).
#![allow(dead_code)]

use dkg_avss::protocol::avss::deal::ProximityMode;
use dkg_avss::runs::avss::AvssFaultPlan;
use dkg_avss::runs::dkg::{DkgFaultPlan, run_dkg};

pub fn run_scenario(name: &str, faults: DkgFaultPlan, accepted: &[usize], rejected: &[usize]) {
    for mode in [ProximityMode::Exact, ProximityMode::Fri] {
        println!("\n========== TEST ({mode} mode): {name} ==========");
        match run_dkg(&faults, mode, &mut rand::thread_rng()) {
            Ok(out) => {
                assert_eq!(out.accepted_dealers, accepted, "[{mode}] {name}: accepted Dealers");
                assert_eq!(out.rejected_dealers, rejected, "[{mode}] {name}: rejected Dealers");
            }
            Err(e) => panic!("[{mode}] {name}: the DKG failed: {e}"),
        }
    }
}

pub fn avss(f: AvssFaultPlan) -> DkgFaultPlan {
    DkgFaultPlan { byzantine_party_ids: vec![1, 2, 3], avss_participant_faults: f, ..Default::default() }
}

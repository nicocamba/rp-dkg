//! The sequential DKG with an asynchronous network and no corrupt parties.

use crate::common::ByzantineScenariosSetup::run_scenario;
use dkg_avss::runs::avss::AvssFaultPlan;
use dkg_avss::runs::dkg::DkgFaultPlan;

/// Covers: AV-DEAL.ORDER.
#[test]
fn three_parties_receive_deal_late() {
    // No Byzantine parties: only the network is asynchronous.
    let faults = DkgFaultPlan {
        avss_participant_faults: AvssFaultPlan { late_deal_receivers: vec![5, 6, 7], ..Default::default() },
        ..Default::default()
    };
    run_scenario("Three parties receive the Deal after the Echo phase", faults, &[1, 2, 3, 4], &[]);
}

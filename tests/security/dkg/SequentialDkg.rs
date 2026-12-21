//! The sequential DKG with corrupt Dealers and parties (the 7 scenarios of the C++ code).

use crate::common::ByzantineScenariosSetup::{avss, run_scenario};
use dkg_avss::runs::avss::AvssFaultPlan;
use dkg_avss::runs::dkg::DkgFaultPlan;

/// Covers: AV-DEAL.FORGE, DKG-KEY.FORGE.
#[test]
fn three_dealers_with_invalid_proof() {
    let faults = DkgFaultPlan {
        byzantine_party_ids: vec![1, 2, 3],
        dealers_with_invalid_proof: vec![1, 2, 3],
        ..Default::default()
    };
    run_scenario("Three Dealers send an invalid proximity proof", faults, &[4, 5, 6, 7], &[1, 2, 3]);
}

/// Covers: AV-ECHO.OMIT.
#[test]
fn three_parties_withhold_echo() {
    let f = AvssFaultPlan { echo_withholders: vec![1, 2, 3], ..Default::default() };
    run_scenario("Three participants withhold every Echo", avss(f), &[1, 2, 3, 4], &[]);
}

/// Covers: AV-ECHO.FORGE.
#[test]
fn three_parties_forge_echo() {
    let f = AvssFaultPlan { forged_echo_senders: vec![1, 2, 3], ..Default::default() };
    run_scenario("Three participants send forged Echo values", avss(f), &[1, 2, 3, 4], &[]);
}

/// Covers: AV-ECHO.EQUIV.
#[test]
fn three_parties_equivocate_echo() {
    let f = AvssFaultPlan { equivocating_echo_senders: vec![1, 2, 3], ..Default::default() };
    run_scenario("Three participants equivocate in their Echo messages", avss(f), &[1, 2, 3, 4], &[]);
}

/// Covers: AV-READY.ORDER, AV-READY.DUP.
#[test]
fn three_parties_send_premature_and_duplicate_ready() {
    let f = AvssFaultPlan {
        premature_ready_senders: vec![1, 2, 3],
        duplicate_ready_senders: vec![1, 2, 3],
        ..Default::default()
    };
    run_scenario("Three participants send premature and duplicate Ready messages", avss(f), &[1, 2, 3, 4], &[]);
}

/// Covers: AV-ROW.FORGE.
#[test]
fn three_dealers_send_bad_rows() {
    let mut faults = avss(AvssFaultPlan { bad_row_receivers: vec![5, 6, 7], ..Default::default() });
    faults.dealers_sending_bad_rows = vec![1, 2, 3];
    run_scenario("Three Dealers send wrong private rows to three honest parties", faults, &[1, 2, 3, 4], &[]);
}

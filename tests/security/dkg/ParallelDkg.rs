//! The parallel DKG with corrupt Dealers and parties in every AVSS, many delivery orders.

use crate::common::ParallelDkgSetup::{N, T, all_orders, byz, ids};
use dkg_avss::protocol::avss::deal::ProximityMode;
use dkg_avss::runs::avss::AvssFaultPlan;
use dkg_avss::runs::dkg::DkgFaultPlan;

/// Covers: AV-DEAL.FORGE, DKG-Q.FORGE.
#[test]
fn invalid_proofs() {
    all_orders(DkgFaultPlan { byzantine_party_ids: ids(), dealers_with_invalid_proof: ids(), ..Default::default() });
}

/// Covers: AV-ECHO.OMIT.
#[test]
fn withheld_echo() {
    all_orders(byz(AvssFaultPlan { echo_withholders: ids(), ..Default::default() }));
}

/// Covers: AV-ECHO.FORGE.
#[test]
fn forged_echo() {
    all_orders(byz(AvssFaultPlan { forged_echo_senders: ids(), ..Default::default() }));
}

/// Covers: AV-ECHO.EQUIV.
#[test]
fn equivocated_echo() {
    all_orders(byz(AvssFaultPlan { equivocating_echo_senders: ids(), ..Default::default() }));
}

/// Covers: AV-READY.ORDER, AV-READY.DUP.
#[test]
fn premature_and_duplicate_ready() {
    all_orders(byz(AvssFaultPlan {
        premature_ready_senders: ids(),
        duplicate_ready_senders: ids(),
        ..Default::default()
    }));
}

/// Covers: AV-ROW.FORGE.
#[test]
fn bad_rows() {
    let mut f = byz(AvssFaultPlan { bad_row_receivers: vec![5, 6, 7], ..Default::default() });
    f.dealers_sending_bad_rows = ids();
    all_orders(f);
}

/// Covers: AV-ROW.OMIT.
#[test]
fn missing_rows() {
    let mut f = byz(AvssFaultPlan { missing_row_receivers: vec![5, 6, 7], ..Default::default() });
    f.dealers_sending_bad_rows = ids();
    all_orders(f);
}

/// Change 16: P_1..P_3, as Dealers, send one public Deal to each half.
/// Bracha makes everyone deliver the same one; in exact mode those AVSS
/// finish and may be in Q, and the key still checks out.
/// Covers: BC-SEND.EQUIV, DKG-KEY.FORGE, DKG-KEY.EQUIV.
#[test]
fn equivocating_dealers() {
    all_orders(DkgFaultPlan { byzantine_party_ids: ids(), equivocating_dealers: ids(), ..Default::default() });
}

/// Change 16: P_1..P_3, as Dealers, do not send the public part to P_5..P_7.
/// Covers: BC-SEND.OMIT.
#[test]
fn missing_public_parts() {
    let mut f = byz(AvssFaultPlan { missing_public_receivers: vec![5, 6, 7], ..Default::default() });
    f.dealers_sending_bad_rows = ids();
    all_orders(f);
}

/// Three Dealers that send nothing at all (no public part, no rows): their
/// AVSS never finish, and the DKG decides a Q without them.
/// Covers: AV-DEAL.OMIT.
#[test]
fn silent_dealers_are_left_out() {
    use crate::common::ParallelDkgSetup::CONSENSUS;
    use dkg_avss::runs::dkg::run_dkg_parallel;
    use rand::SeedableRng;
    let everyone: Vec<usize> = (0..N).collect();
    let mut f = byz(AvssFaultPlan {
        missing_public_receivers: everyone.clone(),
        missing_row_receivers: everyone,
        ..Default::default()
    });
    f.dealers_sending_bad_rows = ids();
    for seed in 0..3 {
        let out = run_dkg_parallel(
            &f,
            ProximityMode::Exact,
            &mut dkg_avss::simulator::Random::new(seed),
            CONSENSUS,
            &mut rand::rngs::StdRng::seed_from_u64(seed),
        )
        .unwrap_or_else(|e| panic!("seed {seed}: {e}"));
        assert_eq!(out.agreed_dealers.len(), N - T);
        assert!(ids().iter().all(|d| !out.agreed_dealers.contains(d)), "seed {seed}: {:?}", out.agreed_dealers);
    }
}

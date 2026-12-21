//! An honest AVSS whatever the arrival order of its parts.

use crate::common::AvssOrdersSetup::{N, all_orders};
use crate::common::DealSplitSetup::{VICTIM, both_modes};
use crate::common::*;
use dkg_avss::runs::avss::AvssFaultPlan;
use dkg_avss::simulator::InstanceOutcome;

/// Covers: AV-ROW.ORDER.
#[test]
fn row_before_public_deal() {
    for c in both_modes() {
        let h = Honest::run(c);
        let mut p = h.fresh(VICTIM);
        let r = p.receive_private_row(&h.deal.private[VICTIM]);
        assert!(r.echoes.is_empty() && !p.deal_received() && p.private_row_received(), "the row is stored");
        let r = p.receive_public_deal(&h.deal.broadcast);
        assert!(p.hon_d() && r.echoes.len() == N - 1, "with the public Deal the stored row is checked: Echo sent");
    }
}

/// Covers: AV-ROW.ORDER.
#[test]
fn public_deal_before_row() {
    for c in both_modes() {
        let h = Honest::run(c);
        let mut p = h.fresh(VICTIM);
        let r = p.receive_public_deal(&h.deal.broadcast);
        assert!(p.deal_verified() && !p.hon_d() && !p.private_row_received() && r.echoes.is_empty());
        let r = p.receive_private_row(&h.deal.private[VICTIM]);
        assert!(p.hon_d() && r.echoes.len() == N - 1, "the row arrives later: Echo sent then");
    }
}

/// Covers: AV-ROW.ORDER.
#[test]
fn late_row_triggers_ready() {
    for c in both_modes() {
        let h = Honest::run(c);
        let mut p = h.fresh(VICTIM);
        p.receive_public_deal(&h.deal.broadcast);
        for s in (0..N).filter(|&s| s != VICTIM) {
            p.receive_echo(s, &h.echo(s, VICTIM));
        }
        assert!(!p.ready_sent(), "enough Echo but no row: no Ready yet");
        let r = p.receive_private_row(&h.deal.private[VICTIM]);
        assert!(r.send_ready && p.ready_sent(), "the row completes hon_d: Ready now");
    }
}

/// Covers: AV-ECHO.ORDER, AV-READY.ORDER, AV-DEAL.ORDER.
#[test]
fn honest() {
    all_orders(&AvssFaultPlan::default(), InstanceOutcome::Completed);
}

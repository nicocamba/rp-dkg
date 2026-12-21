//! PoC 2 message by message: an opening of another position.

use crate::common::*;
use dkg_avss::protocol::avss::deal::ProximityMode;
use dkg_avss::protocol::avss::getshare::{EchoResult, ParticipantState};

/// Covers: AV-ECHO.REPLAY, AV-ROW.REPLAY.
#[test]
fn echo_with_swapped_position() {
    let h = Honest::run(ctx(b"test", ProximityMode::Exact));
    assert_eq!(h.responses[0].echoes.len(), N - 1, "P_1 accepts the honest Deal");
    let victim = 9;
    let mut p = h.with_deal(victim);
    let before = p.valid_pairs().len();
    // P_1 sends P_10 its valid opening for P_5 (position 4).
    assert_eq!(p.receive_echo(0, &h.echo(0, 4)), EchoResult::Rejected);
    assert_eq!(p.valid_pairs().len(), before, "P_10 rejects the Echo with the position of P_5");
    p.receive_echo(1, &h.echo(1, victim));
    assert_eq!(p.valid_pairs().len(), before + 1, "P_10 accepts the honest Echo of P_2");

    // P_4 receives the row of P_3 as its row A: it does not match c_phi_Y[3].
    let mut stolen = h.deal.private[3].clone();
    stolen.a_i = h.deal.private[2].a_i.clone();
    let mut p4 = ParticipantState::new(3, N, T, &h.ctx).unwrap();
    assert!(p4.receive_deal(&h.deal.broadcast, &stolen).echoes.is_empty() && !p4.hon_d());
}

//! Entry point BC-ECHO: Echo messages of Bracha's broadcast.

use super::*;

/// Covers: BC-ECHO.DUP, BC-ECHO.FLOOD.
#[test]
fn an_echo_counts_once_per_sender() {
    let mut s = state();
    // 9 distinct Echo (one short of the threshold 10), then one party
    // repeats its Echo and sends Echo of 200 other digests.
    feed(&mut s, 1..=8, RbcMessage::Echo(d(1)));
    assert_eq!(readies(&s.receive(10, RbcMessage::Echo(d(1)))), 0);
    for _ in 0..20 {
        assert_eq!(readies(&s.receive(10, RbcMessage::Echo(d(1)))), 0, "a repeated Echo does not count");
    }
    for x in 2..=201u8 {
        assert_eq!(readies(&s.receive(10, RbcMessage::Echo(d(x)))), 0);
    }
    assert_eq!(readies(&s.receive(11, RbcMessage::Echo(d(1)))), 1, "the 10th distinct Echo does");
}

/// Covers: BC-ECHO.ORDER.
#[test]
fn echoes_before_the_send_are_counted() {
    let mut s = state();
    let outs = feed(&mut s, (1..=11).filter(|&j| j != ME), RbcMessage::Echo(d(1)));
    assert_eq!(outs.iter().map(readies).sum::<usize>(), 1, "Ready with 10 Echo, without the Send");
    assert_eq!(
        count(&s.receive(SENDER, send(1)), |m| matches!(m, RbcMessage::Echo(_))),
        1,
        "Echo when the Send arrives"
    );
}

/// Covers: BC-ECHO.FORGE, BC-ECHO.REPLAY.
#[test]
fn t_echoes_for_another_digest_change_nothing() {
    let mut s = state();
    s.receive(SENDER, send(1));
    // P2..P4 (corrupt) echo a digest nobody sent, for example that of
    // another instance; 10 honest parties echo the real one.
    let outs = feed(&mut s, 1..=3, RbcMessage::Echo(d(66)));
    assert_eq!(outs.iter().map(readies).sum::<usize>(), 0);
    let outs = feed(&mut s, (4..=14).filter(|&j| j != ME), RbcMessage::Echo(d(1)));
    let sent: Vec<_> = outs.iter().flat_map(|o| o.send.clone()).collect();
    assert_eq!(sent, vec![(Recipient::All, RbcMessage::Ready(d(1)))], "Ready only for the real digest");
}

/// Covers: BC-ECHO.EQUIV.
#[test]
fn ready_is_sent_for_one_digest_only() {
    let mut s = state();
    // The sender equivocated and corrupt parties echo both versions: even
    // if both reached 10 Echo here, only one Ready goes out.
    let a = feed(&mut s, (1..=11).filter(|&j| j != ME), RbcMessage::Echo(d(1)));
    let b = feed(&mut s, 12..16, RbcMessage::Echo(d(2)));
    let b2 = feed(&mut s, 0..1, RbcMessage::Echo(d(2)));
    let all: Vec<_> = a.iter().chain(&b).chain(&b2).flat_map(|o| o.send.clone()).collect();
    assert_eq!(all, vec![(Recipient::All, RbcMessage::Ready(d(1)))]);
}

/// Covers: BC-ECHO.SPOOF.
#[test]
fn echoes_from_out_of_range_senders_are_ignored() {
    let mut s = state();
    for from in [N, N + 1, 1000, usize::MAX] {
        for _ in 0..10 {
            assert!(s.receive(from, RbcMessage::Echo(d(1))).send.is_empty());
        }
    }
    let outs = feed(&mut s, (1..=10).filter(|&j| j != ME), RbcMessage::Echo(d(1)));
    assert_eq!(outs.iter().map(readies).sum::<usize>(), 0, "they did not count: 9 real Echo are not enough");
}

//! Entry point BC-READY: Ready messages of Bracha's broadcast.

use super::*;

/// Covers: BC-READY.DUP, BC-READY.FLOOD.
#[test]
fn a_ready_counts_once_per_sender() {
    let mut s = state();
    s.receive(SENDER, send(1));
    feed(&mut s, 1..=5, RbcMessage::Ready(d(1)));
    for _ in 0..50 {
        assert!(s.receive(5, RbcMessage::Ready(d(1))).delivered.is_none(), "repeated Ready do not count");
    }
    for x in 2..=200u8 {
        s.receive(6, RbcMessage::Ready(d(x)));
    }
    assert!(s.receive(6, RbcMessage::Ready(d(1))).delivered.is_none(), "P7 already used its Ready");
    assert!(s.receive(7, RbcMessage::Ready(d(1))).delivered.is_none(), "6 distinct Ready for d(1)");
    assert!(s.receive(8, RbcMessage::Ready(d(1))).delivered.is_some(), "the 7th distinct Ready delivers");
}

/// Covers: BC-READY.ORDER.
#[test]
fn readies_before_anything_else_are_counted() {
    let mut s = state();
    let outs = feed(&mut s, 1..=7, RbcMessage::Ready(d(1)));
    assert_eq!(outs.iter().map(readies).sum::<usize>(), 1, "amplification at t+1 = 4, before any Echo");
    assert!(delivered(&outs).is_empty());
    assert_eq!(s.receive(SENDER, send(1)).delivered.as_deref(), Some(&Msg(1)));
}

/// Covers: BC-READY.FORGE, BC-READY.REPLAY.
#[test]
fn t_readies_for_another_digest_change_nothing() {
    let mut s = state();
    s.receive(SENDER, send(1));
    let outs = feed(&mut s, 1..=3, RbcMessage::Ready(d(66)));
    assert!(outs.iter().all(|o| o.send.is_empty() && o.delivered.is_none()), "t Ready: no amplification, no delivery");
    assert_eq!(s.delivered_digest(), None);
}

/// Covers: BC-READY.EQUIV.
#[test]
fn corrupt_readies_for_two_digests_do_not_split_the_delivery() {
    let mut s = state();
    s.receive(SENDER, send(1));
    feed(&mut s, 1..=3, RbcMessage::Ready(d(2)));
    let outs = feed(&mut s, 4..=10, RbcMessage::Ready(d(1)));
    assert_eq!(delivered(&outs), vec![1]);
    let more = feed(&mut s, 11..16, RbcMessage::Ready(d(2)));
    assert!(delivered(&more).is_empty(), "never a second delivery");
    assert_eq!(s.delivered_digest(), Some(d(1)));
}

/// Covers: BC-READY.SPOOF.
#[test]
fn readies_from_out_of_range_senders_are_ignored() {
    let mut s = state();
    s.receive(SENDER, send(1));
    for from in [N, 999, usize::MAX] {
        assert!(s.receive(from, RbcMessage::Ready(d(1))).send.is_empty());
    }
    let outs = feed(&mut s, 1..=3, RbcMessage::Ready(d(1)));
    assert_eq!(outs.iter().map(readies).sum::<usize>(), 0, "3 real Ready: still below t+1");
}

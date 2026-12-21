//! Entry point BC-SEND: the sender's message in Bracha's broadcast.

use super::*;

/// Covers: BC-SEND.DUP.
#[test]
fn only_the_first_send_counts() {
    let mut s = state();
    let first = s.receive(SENDER, send(1));
    assert_eq!(count(&first, |m| matches!(m, RbcMessage::Echo(_))), 1);
    let second = s.receive(SENDER, send(2));
    assert!(second.send.is_empty(), "a second Send, even with other content, gives no Echo");
    let outs = feed(&mut s, others(), RbcMessage::Ready(d(1)));
    assert_eq!(delivered(&outs), vec![1], "the first content is the one delivered");
}

/// Covers: BC-SEND.ORDER.
#[test]
fn a_send_after_everything_else_is_still_delivered() {
    let mut s = state();
    feed(&mut s, (1..=10).filter(|&j| j != ME), RbcMessage::Echo(d(1)));
    let outs = feed(&mut s, 1..=7, RbcMessage::Ready(d(1)));
    assert!(delivered(&outs).is_empty(), "not without the message");
    let late = s.receive(SENDER, send(1));
    assert_eq!(late.delivered.as_deref(), Some(&Msg(1)), "the late Send completes the delivery");
}

/// Covers: BC-SEND.SPOOF, BC-SEND.REPLAY.
#[test]
fn a_send_from_anyone_but_the_sender_is_ignored() {
    let mut s = state();
    // A corrupt party passes on a message (for example the Send of another
    // instance) as if it were the sender's; and senders out of range.
    for from in [1, 5, ME, N, N + 7, usize::MAX] {
        assert!(s.receive(from, send(7)).send.is_empty(), "Send from {from}");
    }
    assert_eq!(
        count(&s.receive(SENDER, send(1)), |m| matches!(m, RbcMessage::Echo(_))),
        1,
        "the real one still counts"
    );
}

/// Covers: BC-SEND.FLOOD.
#[test]
fn many_sends_from_a_corrupt_sender_cost_nothing() {
    let mut s = state();
    let echoes: usize =
        (0..=255u8).map(|x| count(&s.receive(SENDER, send(x)), |m| matches!(m, RbcMessage::Echo(_)))).sum();
    assert_eq!(echoes, 1, "256 different Sends: one Echo, one message kept");
}

//! Entry point BC-REQ: "send me the message with this digest".

use super::*;

fn holding() -> RbcState<Msg> {
    let mut s = state();
    s.receive(SENDER, send(1));
    s
}

fn replies(out: &RbcOutput<Msg>) -> usize {
    count(out, |m| matches!(m, RbcMessage::Reply(_)))
}

/// Covers: BC-REQ.DUP, BC-REQ.FLOOD.
#[test]
fn each_party_is_answered_once() {
    let mut s = holding();
    // t corrupt parties ask 100 times each: at most t answers in total.
    let total: usize = (1..=3)
        .flat_map(|j| std::iter::repeat_n(j, 100))
        .map(|j| replies(&s.receive(j, RbcMessage::Request(d(1)))))
        .sum();
    assert_eq!(total, 3);
}

/// Covers: BC-REQ.ORDER.
#[test]
fn a_request_before_the_message_is_answered_when_asked_again() {
    let mut s = state();
    assert_eq!(replies(&s.receive(4, RbcMessage::Request(d(1)))), 0, "nothing to send yet");
    s.receive(SENDER, send(1));
    assert_eq!(replies(&s.receive(4, RbcMessage::Request(d(1)))), 1, "the early Request did not use up its answer");
}

/// Covers: BC-REQ.FORGE, BC-REQ.REPLAY.
#[test]
fn a_request_for_an_unknown_digest_gets_nothing() {
    let mut s = holding();
    for x in [0u8, 2, 66, 255] {
        assert_eq!(replies(&s.receive(4, RbcMessage::Request(d(x)))), 0);
    }
    assert_eq!(replies(&s.receive(4, RbcMessage::Request(d(1)))), 1, "a wrong Request does not use up the answer");
}

/// Covers: BC-REQ.SPOOF.
#[test]
fn requests_from_out_of_range_senders_are_ignored() {
    let mut s = holding();
    for from in [N, 77, usize::MAX] {
        assert!(s.receive(from, RbcMessage::Request(d(1))).send.is_empty());
    }
}

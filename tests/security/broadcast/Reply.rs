//! Entry point BC-REPLY: the answer to a Request.

use super::*;

/// Covers: BC-REPLY.OMIT.
#[test]
fn one_honest_answer_is_enough() {
    let mut s = state();
    let asked = missing_message(&mut s);
    // t of the t+1 asked parties never answer; the last one does.
    let out = s.receive(asked[3], reply(1));
    assert_eq!(out.delivered.as_deref(), Some(&Msg(1)));
}

/// Covers: BC-REPLY.DUP.
#[test]
fn a_second_reply_is_not_delivered_again() {
    let mut s = state();
    let asked = missing_message(&mut s);
    assert!(s.receive(asked[0], reply(1)).delivered.is_some());
    for &j in &asked {
        assert!(s.receive(j, reply(1)).delivered.is_none());
    }
}

/// Covers: BC-REPLY.ORDER, BC-REPLY.FLOOD.
#[test]
fn unsolicited_replies_are_ignored() {
    let mut s = state();
    // Before anyone was asked, even with the right content.
    for j in 1..16 {
        assert!(s.receive(j, reply(1)).delivered.is_none());
    }
    let asked = missing_message(&mut s);
    // From parties that were not asked.
    for j in (5..16).filter(|j| !asked.contains(j)) {
        for _ in 0..20 {
            assert!(s.receive(j, reply(1)).delivered.is_none(), "Reply from P{} not asked", j + 1);
        }
    }
    assert!(s.receive(asked[1], reply(1)).delivered.is_some(), "the asked ones still can answer");
}

/// Covers: BC-REPLY.FORGE, BC-REPLY.REPLAY.
#[test]
fn a_reply_with_other_content_is_ignored() {
    let mut s = state();
    let asked = missing_message(&mut s);
    // The asked parties answer with other content (another instance's).
    for (k, &j) in asked.iter().take(3).enumerate() {
        assert!(s.receive(j, reply(50 + k as u8)).delivered.is_none());
    }
    assert_eq!(s.receive(asked[3], reply(1)).delivered.as_deref(), Some(&Msg(1)));
}

/// Covers: BC-REPLY.SPOOF.
#[test]
fn replies_from_out_of_range_senders_are_ignored() {
    let mut s = state();
    missing_message(&mut s);
    for from in [N, 1234, usize::MAX] {
        assert!(s.receive(from, reply(1)).delivered.is_none());
    }
}

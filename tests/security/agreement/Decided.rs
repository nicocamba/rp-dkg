//! Entry point AG-DECIDED: "I decided x", the termination layer.

use super::*;

/// Covers: AG-DECIDED.DUP.
#[test]
fn a_decided_counts_once_per_sender() {
    let (mut c, _) = started();
    let out = feed(&mut c, std::iter::repeat_n(1, 50).chain([2, 3]), Message::Decided(7));
    assert!(out.decided.is_none(), "f distinct senders, however many times, do not decide");
    assert_eq!(feed(&mut c, [4], Message::Decided(7)).decided, Some(7), "f+1 distinct do");
    assert!(!c.is_halted());
    feed(&mut c, std::iter::repeat_n(4, 50), Message::Decided(7));
    assert!(!c.is_halted(), "repetitions do not reach n-f either");
}

/// Covers: AG-DECIDED.ORDER.
#[test]
fn decided_messages_before_the_start_are_counted() {
    let mut c = Consensus::new(ME, N, F, Timing::default()).unwrap();
    let out = feed(&mut c, 0..=F, Message::Decided(7));
    assert_eq!(out.decided, Some(7), "decides even before having an input");
    feed(&mut c, (F + 1..N).filter(|&j| j != ME), Message::Decided(7));
    assert!(c.is_halted());
    assert!(c.start(5, &valid).broadcast.is_empty(), "a halted party sends nothing");
}

/// Covers: AG-DECIDED.FLOOD.
#[test]
fn decided_for_many_values_keeps_one_per_sender() {
    let (mut c, _) = started();
    for x in 0..10_000 {
        feed(&mut c, [1, 2, 3], Message::Decided(x));
    }
    assert_eq!(c.stored_messages(), 3, "the first Decided of each party");
    assert_eq!(feed(&mut c, [4, 5, 6, 7], Message::Decided(42)).decided, Some(42), "honest ones still count");
}

/// Covers: AG-DECIDED.SPOOF.
#[test]
fn decided_from_out_of_range_senders_is_ignored() {
    let (mut c, _) = started();
    for from in [N, 31, usize::MAX] {
        assert!(feed(&mut c, std::iter::repeat_n(from, N), Message::Decided(7)).decided.is_none());
    }
}

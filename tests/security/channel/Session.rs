//! Entry point CH-MSG: a sealed message cannot be read, changed, replayed or redirected.

use crate::common::SessionSetup::channel_pair;
use dkg_avss::channel::ChannelError;
use dkg_avss::channel::session::OVERHEAD_BYTES;

/// Covers: CH-MSG.LEAK.
#[test]
fn content_is_hidden_and_overhead_is_small() {
    let (mut a, _) = channel_pair();
    let content = b"the private row a_i(Y), b_i(Y) of party B";
    let sealed = a.seal(b"session 7, AVSS of P_1", content);
    assert!(!sealed.ciphertext.windows(8).any(|w| content.windows(8).any(|c| c == w)));
    assert_eq!(sealed.wire_bytes(), content.len() + OVERHEAD_BYTES);
}

/// Covers: CH-MSG.FORGE.
#[test]
fn a_changed_bit_is_detected() {
    let (mut a, mut b) = channel_pair();
    let mut sealed = a.seal(b"h", b"Echo");
    sealed.ciphertext[0] ^= 1;
    assert_eq!(b.open(b"h", &sealed), Err(ChannelError::Tampered));
}

/// Covers: CH-MSG.FORGE.
#[test]
fn a_changed_header_is_detected() {
    // The same message cannot be passed off as one of another session or round.
    let (mut a, mut b) = channel_pair();
    let sealed = a.seal(b"session 1, round 2", b"Ready");
    assert_eq!(b.open(b"session 1, round 3", &sealed), Err(ChannelError::Tampered));
    assert_eq!(b.open(b"session 1, round 2", &sealed).unwrap(), b"Ready");
}

/// Covers: CH-MSG.SPOOF.
#[test]
fn the_wrong_direction_does_not_open() {
    // Each direction has its own key: A cannot open its own messages.
    let (mut a, _) = channel_pair();
    let sealed = a.seal(b"h", b"m");
    assert_eq!(a.open(b"h", &sealed), Err(ChannelError::Tampered));
}

/// Covers: CH-MSG.REPLAY, CH-MSG.DUP, CH-MSG.ORDER.
#[test]
fn replays_are_rejected_and_reordering_is_fine() {
    let (mut a, mut b) = channel_pair();
    let msgs: Vec<_> = (0..5).map(|k| a.seal(b"h", &[k])).collect();
    // Delivered out of order: all accepted once.
    for k in [3, 0, 4, 1, 2] {
        assert_eq!(b.open(b"h", &msgs[k]).unwrap(), vec![k as u8]);
    }
    for m in &msgs {
        assert_eq!(b.open(b"h", m), Err(ChannelError::Replayed));
    }
}

/// Covers: CH-MSG.FORGE, CH-MSG.OMIT.
#[test]
fn a_forged_message_does_not_burn_its_counter() {
    // A tampered message with counter c is rejected, and the real message c still opens.
    let (mut a, mut b) = channel_pair();
    let real = a.seal(b"h", b"m");
    let mut fake = real.clone();
    fake.ciphertext[1] ^= 0x80;
    assert_eq!(b.open(b"h", &fake), Err(ChannelError::Tampered));
    assert_eq!(b.open(b"h", &real).unwrap(), b"m");
}

/// Covers: CH-MSG.REPLAY.
#[test]
fn only_one_end_ratcheting_breaks_the_channel() {
    let (mut a, mut b) = channel_pair();
    a.ratchet();
    let sealed = a.seal(b"h", b"m");
    assert_eq!(b.open(b"h", &sealed), Err(ChannelError::Tampered));
}

/// Covers: CH-MSG.MALF.
#[test]
fn truncated_or_empty_messages_are_rejected() {
    use dkg_avss::channel::session::SealedMessage;
    let (mut a, mut b) = channel_pair();
    let sealed = a.seal(b"h", b"some content");
    for len in [0, 1, 15, 16, sealed.ciphertext.len() - 1] {
        let cut = SealedMessage { counter: sealed.counter, ciphertext: sealed.ciphertext[..len].to_vec() };
        assert!(matches!(b.open(b"h", &cut), Err(ChannelError::Tampered)), "{len} bytes");
    }
    let longer = SealedMessage { counter: sealed.counter, ciphertext: [sealed.ciphertext.clone(), vec![0]].concat() };
    assert!(matches!(b.open(b"h", &longer), Err(ChannelError::Tampered)));
    for counter in [u64::MAX, u64::MAX - 1, 1 << 63] {
        let odd = SealedMessage { counter, ciphertext: sealed.ciphertext.clone() };
        assert!(matches!(b.open(b"h", &odd), Err(ChannelError::Tampered)), "counter {counter}");
    }
    assert_eq!(b.open(b"h", &sealed).unwrap(), b"some content", "the real one still opens");
    // An empty content is fine: only the tag travels.
    let empty = a.seal(b"h", b"");
    assert_eq!(b.open(b"h", &empty).unwrap(), b"");
}

/// Covers: CH-MSG.FLOOD.
#[test]
fn forged_messages_leave_no_trace() {
    use dkg_avss::channel::session::SealedMessage;
    let (mut a, mut b) = channel_pair();
    // 5000 forged messages with every counter the real ones will use.
    for counter in 0..5000u64 {
        let fake = SealedMessage { counter: counter % 50, ciphertext: vec![counter as u8; 40] };
        assert!(b.open(b"h", &fake).is_err());
    }
    // None of them used a counter up: the 50 real messages all open.
    for k in 0..50u8 {
        let sealed = a.seal(b"h", &[k]);
        assert_eq!(b.open(b"h", &sealed).unwrap(), vec![k]);
    }
}

/// Covers: CH-MSG.FLOOD, CH-MSG.REPLAY.
#[test]
fn a_corrupt_peer_that_skips_counters_does_not_grow_the_replay_filter() {
    let (mut a, mut b) = channel_pair();
    // The corrupt end uses one counter in two: every message leaves a gap.
    let msgs: Vec<_> = (0..6000).map(|_| a.seal(b"h", b"m")).collect();
    for m in msgs.iter().step_by(2) {
        assert!(b.open(b"h", m).is_ok());
        assert!(b.remembered_runs() <= 1024);
    }
    // No copy is ever accepted. Of the gaps, the oldest are closed and the
    // recent ones still wait for their message.
    assert!(msgs.iter().step_by(2).all(|m| b.open(b"h", m) == Err(ChannelError::Replayed)));
    assert_eq!(b.open(b"h", &msgs[1]), Err(ChannelError::Replayed));
    assert!(b.open(b"h", &msgs[5997]).is_ok());
}

/// Covers: CH-MSG.OMIT.
#[test]
fn a_long_gap_costs_one_entry_and_can_still_be_filled() {
    let (mut a, mut b) = channel_pair();
    let msgs: Vec<_> = (0..3000).map(|_| a.seal(b"h", b"m")).collect();
    // The link is cut between messages 1000 and 2000, which come at the end.
    for m in msgs[..1000].iter().chain(&msgs[2000..]) {
        assert!(b.open(b"h", m).is_ok());
    }
    assert_eq!(b.remembered_runs(), 2);
    // They come in reverse order, and close the gap.
    assert!(msgs[1000..2000].iter().rev().all(|m| b.open(b"h", m).is_ok()));
    assert_eq!(b.remembered_runs(), 1);
    assert!(msgs.iter().all(|m| b.open(b"h", m) == Err(ChannelError::Replayed)));
}

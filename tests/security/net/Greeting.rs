//! Entry point NET-PEER: what one party does with the packets of a peer
//! (greetings, sealed messages, the bounds), without sockets.
//!
//! Every test runs the whole DKG of 16 parties on the in-memory wire with
//! the attack in the middle, and ends by checking the key: same Q
//! everywhere and shares on one polynomial of degree t.

use std::collections::HashSet;

use crate::common::NetSetup::{ANSWER, FINISH, HELLO, InFlight, N, SEALED, Wire, party, public_keys, stranger};
use dkg_avss::channel::Initiator;
use dkg_avss::net::{Limits, Packet};
use rand::thread_rng;

/// Moves packets and time until `done` holds.
fn pump_until(w: &mut Wire, done: impl Fn(&Wire) -> bool) {
    for _ in 0..1_000_000 {
        if done(w) {
            return;
        }
        match w.queue.pop_front() {
            Some(p) => {
                w.deliver(p);
            }
            None => assert!(w.tick(), "stuck"),
        }
    }
    panic!("never happened");
}

/// A Hello for P_2 (index 1) claiming to come from P_1 (index 0), made
/// with a key that is not P_1's.
fn forged_hello() -> (Initiator, Vec<u8>) {
    let keys = public_keys(N);
    let (init, hello) = Initiator::start(&stranger(), 0, 1, &keys[1], &mut thread_rng());
    (init, Packet::Hello(Box::new(hello)).to_bytes())
}

/// Covers: NET-PEER.OMIT, CH-HS.OMIT.
#[test]
fn an_unanswered_greeting_is_retried() {
    let mut w = Wire::start();
    let retry = Limits::default().handshake_retry;
    let mut dropped = 0;
    w.run_with(|w, p| {
        if p.from == 1 && p.to == 0 && p.tag() == ANSWER && w.now < retry {
            dropped += 1;
            vec![]
        } else {
            vec![p]
        }
    });
    assert_eq!(dropped, 1);
    w.check_key();
    // Without that channel the others still finished; P_1 greets P_2 again
    // when the retry time comes, and nothing piles up meanwhile.
    pump_until(&mut w, |w| w.parties[0].has_channel(1));
    assert!(w.parties[1].half_open(0) <= Limits::default().pending_responders);
}

/// Covers: NET-PEER.OMIT.
#[test]
fn a_silent_peer_costs_one_key_generation_not_one_per_retry() {
    let mut p1 = party(0, &public_keys(N));
    let hello =
        |out: Vec<dkg_avss::net::Outgoing>| out.into_iter().find(|o| o.to == 1 && o.bytes[0] == HELLO).map(|o| o.bytes);
    let first = hello(p1.start(0).unwrap()).unwrap();
    let retry = Limits::default().handshake_retry;
    for k in 1..=5 {
        assert_eq!(hello(p1.poll(k * retry)).as_ref(), Some(&first), "the same Hello again");
    }
}

/// Covers: NET-PEER.OMIT, NET-PEER.ORDER.
#[test]
fn a_network_slower_than_the_retry_time_still_completes_the_greeting() {
    // P_1 and P_2 alone, 7.5 retry times apart each way: P_1 sends many
    // copies of its Hello before the first Answer arrives.
    let keys = public_keys(N);
    let mut ends = [party(0, &keys), party(1, &keys)];
    let retry = Limits::default().handshake_retry;
    let delay = 15 * retry / 2;
    let mut flying: std::collections::VecDeque<(u64, usize, Vec<u8>)> = Default::default();
    let send =
        |from: usize, now: u64, out: Vec<dkg_avss::net::Outgoing>, flying: &mut std::collections::VecDeque<_>| {
            flying.extend(out.into_iter().filter(|o| o.to == 1 - from).map(|o| (now + delay, o.to, o.bytes)));
        };
    for i in 0..2 {
        let out = ends[i].start(0).unwrap();
        send(i, 0, out, &mut flying);
    }
    let mut now = 0;
    while !(ends[0].is_confirmed(1) && ends[1].is_confirmed(0)) {
        now += retry / 10;
        assert!(now < 6 * delay, "two round trips and a half are enough");
        while flying.front().is_some_and(|f| f.0 <= now) {
            let (_, to, bytes) = flying.pop_front().unwrap();
            let out = ends[to].on_packet(1 - to, &bytes, now).out;
            send(to, now, out, &mut flying);
        }
        for i in 0..2 {
            let out = ends[i].poll(now);
            send(i, now, out, &mut flying);
        }
    }
    assert_eq!(ends[1].refused().bad_confirmation, 0, "the Finish completed the greeting it answered");
}

/// Covers: NET-PEER.FLOOD, NET-PEER.OMIT.
#[test]
fn a_long_cut_does_not_fill_the_memory_and_the_dkg_ends_after_it() {
    let mut w = Wire::start();
    // P_16 is off from the start. Once everybody else has begun to vote, the
    // network splits in two halves for 50 000 units: nobody can decide, and
    // everybody sends its votes again every ρ, 200 times.
    let mut cut_at = None;
    let cut = 50_000;
    let half = |p: usize| p < 8;
    loop {
        if cut_at.is_none() && (0..15).all(|i| w.parties[i].node().consensus().is_some_and(|c| c.is_started())) {
            cut_at = Some(w.now);
        }
        if cut_at.is_some_and(|at| w.now > at + cut) {
            break;
        }
        match w.queue.pop_front() {
            Some(p) if p.from == 15 || p.to == 15 => {}
            Some(p) if cut_at.is_some() && half(p.from) != half(p.to) => {}
            Some(p) => {
                w.deliver(p);
            }
            None => assert!(w.tick()),
        }
    }
    // At most a few messages per Dealer and those of two views.
    let bound = 8 * N;
    for i in 0..15 {
        assert_eq!(w.parties[i].agreed(), None, "nobody could decide");
        assert!(w.parties[i].waiting_for(15) <= bound, "{} for P_16", w.parties[i].waiting_for(15));
        for j in (0..15).filter(|&j| j != i) {
            let kept = w.parties[i].resend(j).len();
            assert!(kept <= bound, "P_{} keeps {kept} for P_{}", i + 1, j + 1);
        }
    }
    // The links come back: on each new connection everything kept goes again.
    w.queue.clear();
    for i in 0..15 {
        for j in (0..15).filter(|&j| half(i) != half(j)) {
            for bytes in w.parties[i].resend(j) {
                w.queue.push_back(InFlight { from: i, to: j, bytes });
            }
        }
    }
    w.run();
    w.check_key();
}

/// Covers: NET-PEER.DUP.
#[test]
fn the_network_copies_every_packet_and_nothing_changes() {
    let mut w = Wire::start();
    w.run_with(|_, p| vec![p.clone(), p]);
    w.check_key();
    for i in 0..N {
        let r = w.refused(i);
        assert_eq!(w.parties[i].channels_ready(), N - 1, "one channel per pair");
        assert!(r.replayed > 0, "the copies of sealed messages are refused: {r:?}");
        assert_eq!((r.tampered, r.malformed_packet, r.malformed_body), (0, 0, 0), "{r:?}");
    }
    // The copy of a Hello comes too soon; the copies of Answer and Finish
    // complete nothing.
    let r = w.refused(1);
    assert!(r.hello_rate >= 1 && r.bad_confirmation >= 1, "{r:?}");
}

/// Covers: NET-PEER.ORDER, CH-HS.ORDER.
#[test]
fn nothing_sealed_is_sent_before_the_other_end_has_the_channel() {
    let mut w = Wire::start();
    let mut held = HashSet::new();
    w.run_with(|w, p| {
        // Every Finish goes once to the back of the queue: whatever the
        // initiator sent after it arrives first. That is only its Ping: the
        // sealed messages wait until the responder shows it has the channel.
        if p.tag() == SEALED {
            assert!(w.parties[p.to].has_channel(p.from), "a sealed message came before the channel");
        }
        if p.tag() == FINISH && held.insert((p.from, p.to)) {
            w.queue.push_back(p);
            vec![]
        } else {
            vec![p]
        }
    });
    w.check_key();
    for i in 0..N {
        let r = w.refused(i);
        assert_eq!(r.tampered, 0, "P_{}: {r:?}", i + 1);
        assert_eq!(r.no_channel, i, "P_{}: only the Pings that overtook the Finish: {r:?}", i + 1);
    }
}

/// Covers: NET-PEER.FORGE.
#[test]
fn a_forged_answer_or_finish_does_not_break_the_greeting() {
    let mut w = Wire::start();
    let (mut answer_done, mut finish_done) = (false, false);
    w.run_with(|w, p| {
        let first_answer = p.tag() == ANSWER && p.from == 1 && p.to == 0 && !answer_done;
        let first_finish = p.tag() == FINISH && p.from == 0 && p.to == 1 && !finish_done;
        if first_answer || first_finish {
            answer_done |= first_answer;
            finish_done |= first_finish;
            // A copy with the last byte (inside the confirmation) changed goes first.
            let mut forged = p.bytes.clone();
            *forged.last_mut().unwrap() ^= 1;
            w.deliver(InFlight { bytes: forged, ..p.clone() });
        }
        vec![p]
    });
    w.check_key();
    assert_eq!(w.refused(0).bad_confirmation, 1, "the forged Answer is refused, the true one still works");
    assert_eq!(w.refused(1).bad_confirmation, 1, "the forged Finish is refused, the true one still works");
}

/// Covers: NET-PEER.SPOOF, CH-HS.SPOOF.
#[test]
fn nobody_can_greet_as_another_party() {
    let mut w = Wire::start();
    // A stranger greets P_2 as P_1: P_2 answers (it cannot know yet)...
    let (init, hello) = forged_hello();
    let d = w.parties[1].on_packet(0, &hello, 0);
    let Packet::Answer(answer) = Packet::from_bytes(&d.out[0].bytes, N).unwrap() else { panic!("an Answer") };
    assert!(!d.authentic);
    // ...but the answer is for P_1's key: the stranger cannot finish it.
    assert!(init.finish(&stranger(), &answer).is_err());
    let d = w.parties[1].on_packet(0, &Packet::Finish(dkg_avss::channel::Finish { confirm: [7; 16] }).to_bytes(), 0);
    assert!(!d.authentic && !w.parties[1].has_channel(0));
    // Greetings from the wrong side: P_6 greeting P_2 (only lower indices
    // greet), and P_2 "greeting itself".
    w.parties[1].on_packet(5, &hello, 0);
    w.parties[1].on_packet(1, &hello, 0);
    assert_eq!(w.refused(1).wrong_role, 2);
    // The true greeting still happens (after the retry: the forged Hello
    // used up the Answer of P_1's turn) and the DKG ends.
    w.run();
    w.check_key();
    pump_until(&mut w, |w| w.parties[1].has_channel(0));
    // Once the channel exists, a new forged Hello does not replace it.
    w.now += 10_000;
    let (_, hello) = forged_hello();
    w.parties[1].on_packet(0, &hello, w.now);
    let ping = w.parties[0].ping(1).unwrap();
    assert!(w.parties[1].on_packet(0, &ping, w.now).authentic, "the channel of P_1 and P_2 still works");
}

/// Covers: NET-PEER.REPLAY, CH-HS.REPLAY.
#[test]
fn a_recorded_greeting_does_not_open_a_channel_again() {
    let mut w = Wire::start();
    let mut recorded: Vec<InFlight> = Vec::new();
    w.run_with(|_, p| {
        if p.from == 0 && p.to == 1 && (p.tag() == HELLO || p.tag() == FINISH) {
            recorded.push(p.clone());
        }
        vec![p]
    });
    w.check_key();
    // Later, the recorded Hello and Finish are played again.
    w.now += 10_000;
    let before = w.refused(1).bad_confirmation;
    for p in recorded {
        w.deliver(p);
    }
    // P_2 answers the old Hello with new randomness: the old Finish does not
    // confirm it, and the channel stays the same.
    assert_eq!(w.refused(1).bad_confirmation, before + 1);
    let ping = w.parties[0].ping(1).unwrap();
    assert!(w.parties[1].on_packet(0, &ping, w.now).authentic);
}

/// Covers: NET-PEER.MALF.
#[test]
fn bytes_that_are_no_packet_and_sealed_garbage_are_refused() {
    let mut w = Wire::start();
    let mut done = false;
    w.run_with(|w, p| {
        // As soon as the corrupt P_16 has a channel with P_1, it sends junk.
        if !done && w.parties[15].has_channel(0) {
            done = true;
            let now = w.now;
            for junk in [vec![], vec![9u8; 10], vec![HELLO; 3], vec![SEALED, 0, 99, 1, 2]] {
                w.parties[0].on_packet(15, &junk, now);
            }
            // Sealed with its true channel, so they open, but are no message:
            // garbage, a "Deal" without instance, a "consensus" message under one.
            for (instance, plain) in [(Some(3), vec![0xffu8; 40]), (None, vec![1u8; 300]), (Some(0), vec![0x20u8; 50])]
            {
                let bytes = w.parties[15].seal_raw(0, instance, &plain).unwrap();
                assert!(w.parties[0].on_packet(15, &bytes, now).authentic, "it does come from P_16");
            }
        }
        vec![p]
    });
    w.check_key();
    let r = w.refused(0);
    assert_eq!((r.malformed_packet, r.malformed_body), (4, 3), "{r:?}");
}

/// Covers: NET-PEER.FLOOD, CH-HS.FLOOD.
#[test]
fn hellos_are_rate_limited_and_half_open_state_is_bounded() {
    let mut w = Wire::start();
    let limits = Limits::default();
    // 100 forged Hellos at the same moment: one Answer (one HQC
    // decapsulation and two encapsulations), the rest refused at once.
    let answers = (0..100).filter(|_| !w.parties[1].on_packet(0, &forged_hello().1, 0).out.is_empty()).count();
    assert_eq!(answers, 1);
    assert_eq!(w.refused(1).hello_rate, 99);
    // One every interval for a while: never more than two half-open greetings.
    for k in 1..=10 {
        w.now = k * limits.hello_interval;
        let now = w.now;
        w.parties[1].on_packet(0, &forged_hello().1, now);
        assert!(w.parties[1].half_open(0) <= limits.pending_responders);
    }
    // Sealed junk "from P_1" while a greeting is half open: refused, nothing
    // is kept (no honest message can come before the channel).
    let mut junk = vec![SEALED, 0, 0];
    junk.extend([0u8; 8 + 16 + 30]);
    let now = w.now;
    for _ in 0..2000 {
        w.parties[1].on_packet(0, &junk, now);
    }
    assert_eq!(w.refused(1).no_channel, 2000);
    // The true P_1 still greets P_2, and the DKG ends.
    w.run();
    w.check_key();
}

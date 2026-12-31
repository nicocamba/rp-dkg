//! Entry point NET-PEER: what one party does with the packets of a peer
//! (greetings, sealed messages, the bounds), without sockets.
//!
//! Every test runs the whole DKG of 16 parties on the in-memory wire with
//! the attack in the middle, and ends by checking the key: same Q
//! everywhere and shares on one polynomial of degree t.

use std::collections::HashSet;

use crate::common::NetSetup::{
    ANSWER, FINISH, HELLO, InFlight, N, SEALED, Wire, greeting_step, hello_as, pair_keys, party, public_keys, stranger,
};
use dkg_avss::channel::Initiator;
use dkg_avss::net::{ANSWERED_KEPT, Limits, MAX_GREETING_BYTES, Packet};
use rand::thread_rng;
use sha2::{Digest, Sha256};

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
/// by a stranger: neither P_1's key nor the pair key of P_1 and P_2.
fn forged_hello() -> (Initiator, Vec<u8>) {
    hello_as(0, 1, None)
}

/// The same, from someone who stole the pair key of P_1 and P_2 (or from a
/// corrupt P_1 that greets with a key that is not its own).
fn tagged_hello() -> (Initiator, Vec<u8>) {
    hello_as(0, 1, Some(&pair_keys(0)))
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
    // The copy of a Hello gets the same Answer (no HQC work, no turn used);
    // the copies of Answer and Finish complete nothing.
    let r = w.refused(1);
    assert!(r.hello_rate == 0 && r.bad_confirmation >= 1, "{r:?}");
    assert_eq!(w.refused(0).bad_tag, 0, "{:?}", w.refused(0));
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
            // A copy with one byte of the confirmation changed goes first
            // (for the Answer it is right before the 16 bytes of the tag).
            let mut forged = p.bytes.clone();
            let at = if first_answer { forged.len() - 17 } else { forged.len() - 1 };
            forged[at] ^= 1;
            w.deliver(InFlight { bytes: forged, ..p.clone() });
        }
        vec![p]
    });
    w.check_key();
    let (r1, r2) = (w.refused(0), w.refused(1));
    assert_eq!((r1.bad_tag, r1.bad_confirmation), (1, 0), "the forged Answer is refused by its tag: {r1:?}");
    assert_eq!(r2.bad_confirmation, 1, "the forged Finish is refused, the true one still works");
}

/// Covers: NET-PEER.FORGE, CH-HS.FLOOD.
#[test]
fn a_forged_answer_costs_the_initiator_no_hqc_work() {
    // Finding N16 (change 27): an Answer is checked by its tag before the two
    // decapsulations. 1000 forged Answers "from P_2" while P_1 waits for the
    // true one: all refused by the tag, and the greeting still completes.
    let mut w = Wire::start();
    let mut forged = 0;
    w.run_with(|w, p| {
        if p.tag() == ANSWER && p.from == 1 && p.to == 0 && forged == 0 {
            let now = w.now;
            for k in 0..1000u32 {
                let mut bytes = p.bytes.clone();
                let at = 1 + (k as usize * 7) % (bytes.len() - 1);
                bytes[at] ^= 1 + (k % 255) as u8;
                forged += 1;
                assert!(!w.parties[0].on_packet(1, &bytes, now).vouched);
            }
        }
        vec![p]
    });
    w.check_key();
    assert_eq!(w.refused(0).bad_tag, 1000);
    assert_eq!(w.refused(0).bad_confirmation, 0, "no forged Answer reached HQC");
}

/// Covers: NET-PEER.SPOOF, CH-HS.SPOOF.
#[test]
fn nobody_can_greet_as_another_party() {
    let mut w = Wire::start();
    // A stranger greets P_2 as P_1: no Answer, no state, nothing used up
    // (change 27: the tag is checked first).
    let (_, hello) = forged_hello();
    let d = w.parties[1].on_packet(0, &hello, 0);
    assert!(d.out.is_empty() && !d.authentic && !d.vouched);
    assert_eq!((w.refused(1).bad_tag, w.parties[1].half_open(0)), (1, 0));
    // With the pair key stolen, the stranger gets an Answer... but it is for
    // P_1's own key: the stranger cannot finish it (the second layer).
    let (init, hello) = tagged_hello();
    let d = w.parties[1].on_packet(0, &hello, 0);
    assert!(d.vouched && !d.authentic);
    let Packet::Answer { answer, .. } = Packet::from_bytes(&d.out[0].bytes, N).unwrap() else { panic!("an Answer") };
    assert!(init.finish(&stranger(), &answer).is_err());
    let d = w.parties[1].on_packet(0, &Packet::Finish(dkg_avss::channel::Finish { confirm: [7; 16] }).to_bytes(), 0);
    assert!(!d.authentic && !w.parties[1].has_channel(0));
    // Greetings from the wrong side: P_6 greeting P_2 (only lower indices
    // greet), and P_2 "greeting itself".
    w.parties[1].on_packet(5, &hello, 0);
    w.parties[1].on_packet(1, &hello, 0);
    assert_eq!(w.refused(1).wrong_role, 2);
    // The true greeting still happens (after the retry: the stolen key used
    // up the turn of P_1) and the DKG ends.
    w.run();
    w.check_key();
    pump_until(&mut w, |w| w.parties[1].has_channel(0));
    // Once the channel exists, a new forged Hello does not replace it.
    w.now += 10_000;
    let (_, hello) = tagged_hello();
    w.parties[1].on_packet(0, &hello, w.now);
    let ping = w.parties[0].ping(1).unwrap();
    assert!(w.parties[1].on_packet(0, &ping, w.now).authentic, "the channel of P_1 and P_2 still works");
}

/// Covers: NET-PEER.SPOOF, CH-HS.SPOOF.
#[test]
fn a_greeting_step_tagged_for_another_context_does_not_verify() {
    // The tag binds the session, the DKG, the pair, the direction and (for
    // an Answer) the Hello: each change below is refused by the tag.
    let mut w = Wire::start();
    let keys = pair_keys(0);
    let (_, base) = hello_as(0, 1, None);
    let tagged = |step: dkg_avss::net::GreetingStep| {
        let mut b = base.clone();
        step.sign(&keys, &mut b);
        b
    };
    let good = greeting_step(0, 1, &[]);
    let mut other_session = good;
    other_session.session[0] ^= 1;
    let mut other_dkg = good;
    other_dkg.number += 1;
    let as_answer = greeting_step(0, 1, &[0u8; 32]);
    let other_pair = greeting_step(0, 2, &[]);
    for b in [tagged(other_session), tagged(other_dkg), tagged(as_answer), tagged(other_pair)] {
        assert!(w.parties[1].on_packet(0, &b, 0).out.is_empty());
    }
    assert_eq!(w.refused(1).bad_tag, 4);
    // P_3 has its own key with P_1: P_1's key with P_2 does not open P_3.
    assert!(w.parties[2].on_packet(0, &tagged(good), 0).out.is_empty());
    assert_eq!(w.refused(2).bad_tag, 1);
    // And the right context does verify.
    assert!(!w.parties[1].on_packet(0, &tagged(good), 0).out.is_empty());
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
    let before = w.refused(1);
    for p in recorded {
        w.deliver(p);
    }
    // P_2 remembers it answered that Hello (change 27): no new Answer, no
    // HQC work, no turn of P_1 used. The old Finish confirms nothing.
    let after = w.refused(1);
    assert_eq!(after.replayed_hello, before.replayed_hello + 1);
    assert_eq!(after.bad_confirmation, before.bad_confirmation + 1);
    assert_eq!(w.parties[1].half_open(0), 0);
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
    // 100 forged Hellos at the same moment: refused by the tag, no Answer.
    let answers = (0..100).filter(|_| !w.parties[1].on_packet(0, &forged_hello().1, 0).out.is_empty()).count();
    assert_eq!((answers, w.refused(1).bad_tag, w.refused(1).hello_rate), (0, 100, 0));
    // 100 different Hellos with the pair key (a corrupt P_1, or a stolen
    // key): one Answer (one HQC decapsulation and two encapsulations), the
    // rest refused at once by the rate limit.
    let answers = (0..100).filter(|_| !w.parties[1].on_packet(0, &tagged_hello().1, 0).out.is_empty()).count();
    assert_eq!((answers, w.refused(1).hello_rate), (1, 99));
    // One every interval for a while: never more than two half-open greetings.
    for k in 1..=10 {
        w.now = k * limits.hello_interval;
        let now = w.now;
        w.parties[1].on_packet(0, &tagged_hello().1, now);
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

/// Covers: NET-PEER.MALF, CH-HS.MALF.
#[test]
fn greeting_packets_of_the_right_size_and_any_content_never_crash_a_party() {
    use rand::RngCore;
    let mut w = Wire::start();
    let mut rng = thread_rng();
    // Bytes of the exact size of a Hello and of an Answer: random, all zero,
    // all ones. Half of them with a valid tag (a corrupt peer sends them):
    // those reach the HQC library (keys and ciphertexts of nobody).
    let hello_len = forged_hello().1.len();
    let answer_len = MAX_GREETING_BYTES;
    let p1_hello = w.parties[0].pending_hello(1).expect("P_1 greets P_2 at the start");
    let hello_id: [u8; 32] = Sha256::digest(&p1_hello).into();
    let mut reached_hqc = 0;
    for k in 0..120 {
        for (tag, len, from, to) in [(HELLO, hello_len, 0, 1), (ANSWER, answer_len, 1, 0)] {
            let mut bytes = vec![[0u8, 0xff][k % 2]; len];
            if k >= 2 {
                rng.fill_bytes(&mut bytes);
            }
            bytes[0] = tag;
            if k % 4 >= 2 {
                let answers: &[u8] = if tag == ANSWER { &hello_id } else { &[] };
                greeting_step(from, to, answers).sign(&pair_keys(from), &mut bytes);
            }
            w.now += 1_000;
            let now = w.now;
            let seen = |r: dkg_avss::net::Refusals| (r.bad_tag, r.malformed_packet);
            let before = seen(w.refused(to));
            let d = w.parties[to].on_packet(from, &bytes, now);
            assert!(!d.authentic);
            reached_hqc += usize::from(seen(w.refused(to)) == before);
        }
    }
    assert!(reached_hqc > 50, "tagged junk reaches the HQC library: {reached_hqc}");
    w.run();
    w.check_key();
}

/// Finding N14 (doc 05), fixed in change 27: the Answer turn of P_1 went
/// to whoever greeted first in each interval.
/// Covers: NET-PEER.FLOOD, CH-HS.FLOOD.
#[test]
fn a_stranger_that_greets_as_p1_all_the_time_does_not_keep_p1_out() {
    // P_1 and P_2 have no channel (first greeting, or P_2 restarted). Someone
    // who can send as P_1 (on the path, or behind P_1's address) sends a
    // forged Hello every interval, right before the true one would come.
    let mut w = Wire::start();
    let interval = Limits::default().hello_interval;
    let mut next = 0;
    while !(w.parties[0].is_confirmed(1) && w.parties[1].is_confirmed(0)) {
        assert!(w.now < 30_000, "after {} units P_1 and P_2 still have no channel", w.now);
        if w.now >= next {
            let now = w.now;
            w.parties[1].on_packet(0, &forged_hello().1, now);
            next = now + interval;
        }
        match w.queue.pop_front() {
            Some(p) => {
                w.deliver(p);
            }
            None => assert!(w.tick()),
        }
    }
    assert!(w.refused(1).bad_tag > 0 && w.refused(1).hello_rate == 0, "{:?}", w.refused(1));
}

/// Covers: NET-PEER.REPLAY, CH-HS.REPLAY.
#[test]
fn recorded_hellos_played_in_turn_use_up_no_turn_of_the_true_party() {
    // Someone recorded every Hello P_1 sent to P_2 in this DKG (P_1 had to
    // greet again a few times) and plays them back in turn, one every
    // interval, while P_1 greets for real. Each recording gets at most one
    // Answer, ever; after that they are dropped and P_1 gets its turn.
    let mut w = Wire::start();
    let interval = Limits::default().hello_interval;
    // Four greetings of P_1 that never completed: P_2 answered each.
    let recorded: Vec<Vec<u8>> = (0..4)
        .map(|k| {
            let (_, h) = tagged_hello();
            w.now = k * interval;
            assert!(!w.parties[1].on_packet(0, &h, w.now).out.is_empty());
            h
        })
        .collect();
    w.now += interval;
    let start = w.now;
    let mut next = w.now;
    let mut k = 0;
    while !(w.parties[0].is_confirmed(1) && w.parties[1].is_confirmed(0)) {
        assert!(w.now < start + 30_000, "P_1 kept out by recordings");
        if w.now >= next {
            let now = w.now;
            w.parties[1].on_packet(0, &recorded[k % recorded.len()], now);
            k += 1;
            next = now + interval;
        }
        match w.queue.pop_front() {
            Some(p) => {
                w.deliver(p);
            }
            None => assert!(w.tick()),
        }
    }
    // The recording played right before the true Hello was dropped, so the
    // true one was not refused for a turn used up (before change 27 it was).
    let r = w.refused(1);
    assert!(r.replayed_hello >= 1 && r.hello_rate == 0, "{r:?}");
    assert!(recorded.len() <= ANSWERED_KEPT);
}

/// Finding N18 (doc 05), fixed in change 27: every new connection got the
/// whole DKG again (9.5 KB, 72 packets with n = 16).
/// Covers: NET-PEER.FLOOD.
#[test]
fn a_peer_that_reconnects_in_a_loop_gets_everything_once_per_interval() {
    let mut w = Wire::start();
    w.run();
    w.check_key();
    let interval = Limits::default().resend_interval;
    let all = w.parties[1].resend(0);
    assert!(!all.is_empty());
    let t0 = w.now + 10_000;
    assert_eq!(w.parties[1].resend_on_new_connection(0, t0), all, "the first new connection gets everything");
    // 100 new connections within the interval: nothing more...
    for k in 1..=100 {
        assert!(w.parties[1].resend_on_new_connection(0, t0 + k).is_empty());
    }
    assert!(w.parties[1].next_deadline().is_some_and(|d| d <= t0 + interval), "a deadline for the deferred resend");
    // ...but nothing is dropped: when the interval ends it all goes, once.
    assert!(w.parties[1].poll(t0 + interval - 1).iter().all(|o| o.to != 0 || !all.contains(&o.bytes)));
    let out: Vec<Vec<u8>> =
        w.parties[1].poll(t0 + interval).into_iter().filter(|o| o.to == 0).map(|o| o.bytes).collect();
    assert!(all.iter().all(|b| out.contains(b)), "the deferred resend");
    assert!(w.parties[1].poll(t0 + 3 * interval).iter().all(|o| o.to != 0 || !all.contains(&o.bytes)), "once");
    // A new connection a whole interval later gets everything at once again
    // (and what the timers sealed meanwhile).
    let again = w.parties[1].resend_on_new_connection(0, t0 + 3 * interval);
    assert!(all.iter().all(|b| again.contains(b)));
}

/// Covers: NET-PEER.FORGE, CH-HS.REPLAY.
#[test]
fn an_answer_to_another_hello_is_refused_by_its_tag() {
    // The tag of an Answer covers the hash of the Hello it answers: an
    // Answer recorded for an older Hello of P_1 is refused before any HQC
    // work, even with the same pair key and the same DKG.
    use crate::common::NetSetup::{config, identity_seed};
    use dkg_avss::channel::Identity;
    use dkg_avss::protocol::avss::deal::ProximityMode;
    let keys = public_keys(N);
    let p1_with = |seed: u8| {
        dkg_avss::net::Party::new(
            config(0, ProximityMode::Exact),
            Identity::from_seed(&identity_seed(0)),
            keys.clone(),
            pair_keys(0),
            [seed; 32],
        )
        .unwrap()
    };
    let (mut old, mut new) = (p1_with(1), p1_with(2));
    let hello = |p: &mut dkg_avss::net::Party| {
        p.start(0).unwrap().into_iter().find(|o| o.to == 1 && o.bytes[0] == HELLO).unwrap().bytes
    };
    let (h_old, _) = (hello(&mut old), hello(&mut new));
    let mut p2 = party(1, &keys);
    let answer = p2.on_packet(0, &h_old, 0).out.into_iter().find(|o| o.bytes[0] == ANSWER).unwrap().bytes;
    assert!(new.on_packet(1, &answer, 0).out.is_empty());
    assert_eq!((new.refused().bad_tag, new.refused().bad_confirmation), (1, 0));
    // The P_1 that sent that Hello does finish with it.
    assert!(old.on_packet(1, &answer, 0).authentic);
}

/// Covers: NET-PEER.SPOOF.
#[test]
fn a_party_without_a_pair_key_for_every_peer_does_not_start() {
    use crate::common::NetSetup::{config, identity_seed};
    use dkg_avss::channel::{Identity, PairKeys};
    use dkg_avss::protocol::avss::deal::ProximityMode;
    let keys = public_keys(N);
    let new = |pk: PairKeys| {
        dkg_avss::net::Party::new(
            config(1, ProximityMode::Exact),
            Identity::from_seed(&identity_seed(1)),
            keys.clone(),
            pk,
            [1; 32],
        )
    };
    let mut missing = PairKeys::new(1, N);
    for j in (0..N).filter(|&j| j != 1 && j != 7) {
        missing.insert(j, &[j as u8; 32]);
    }
    assert!(new(missing).is_err(), "no key for P_8");
    assert!(new(pair_keys(2)).is_err(), "the keys of another party");
    assert!(new(pair_keys(1)).is_ok());
}

/// Covers: CH-HS.FLOOD, NET-PEER.FORGE.
#[test]
fn a_corrupt_peer_cannot_make_the_initiator_decapsulate_at_will() {
    // P_2 is corrupt: it has the pair key, so it can tag Answers to P_1's
    // Hello with junk inside. The first one reaches HQC and fails; then P_1
    // drops that greeting, and the rest find no greeting to answer. Only
    // the next try, a second later and with a new Hello, can cost it again.
    let keys = public_keys(N);
    let mut p1 = party(0, &keys);
    let out = p1.start(0).unwrap();
    let hello = out.into_iter().find(|o| o.to == 1 && o.bytes[0] == HELLO).unwrap().bytes;
    let hello_id: [u8; 32] = Sha256::digest(&hello).into();
    let mut p2 = party(1, &keys);
    let real = p2.on_packet(0, &hello, 0).out.into_iter().find(|o| o.bytes[0] == ANSWER).unwrap().bytes;
    for k in 0..100u8 {
        let mut junk = real.clone();
        junk[10] ^= 1 + k; // inside c2: a ciphertext of nobody
        greeting_step(1, 0, &hello_id).sign(&pair_keys(1), &mut junk);
        assert!(!p1.on_packet(1, &junk, 1).authentic);
        assert!(p1.pending_hello(1).is_none(), "the greeting was dropped after the first");
    }
    assert_eq!((p1.refused().bad_tag, p1.refused().bad_confirmation), (0, 100));
    // The next try greets with a new Hello, which the true Answer of the old
    // one does not complete either.
    let retry = Limits::default().handshake_retry;
    let again = p1.poll(1 + retry).into_iter().find(|o| o.to == 1 && o.bytes[0] == HELLO).unwrap().bytes;
    assert_ne!(again, hello);
    assert!(!p1.on_packet(1, &real, 2 + retry).authentic);
    assert_eq!(p1.refused().bad_tag, 1, "the old Answer is not for the new Hello");
}

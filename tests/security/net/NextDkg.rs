//! From one DKG to the next on a real network (change 25): the keys of a
//! DKG die with it, and a channel is used only after the peer shows, in
//! this DKG, that it still has the keys.

use crate::common::NetSetup::{
    ANSWER, FINISH, HELLO, InFlight, N, PING, SEALED, Wire, no_channels, party_in_dkg, public_keys,
};
use dkg_avss::net::Limits;

/// Runs DKG 1 with all the parties and gives the wire at its end.
fn first_dkg() -> Wire {
    let keys = public_keys(N);
    let mut w = Wire::start_parties((0..N).map(|i| party_in_dkg(i, &keys, 1, no_channels())).collect());
    w.run();
    w.check_key();
    until_confirmed(&mut w, |_| {});
    w
}

/// Goes on until every pair has a confirmed channel (the DKG may end before).
fn until_confirmed(w: &mut Wire, mut see: impl FnMut(&InFlight)) {
    while !(0..N).all(|i| (0..N).all(|j| i == j || w.parties[i].is_confirmed(j))) {
        match w.queue.pop_front() {
            Some(p) => {
                see(&p);
                w.deliver(p);
            }
            None => assert!(w.tick()),
        }
    }
}

/// DKG `number` with the channels kept from before.
fn next_dkg(number: u64, channels: Vec<Vec<Option<dkg_avss::channel::SecureChannel>>>) -> Wire {
    let keys = public_keys(N);
    Wire::start_parties(channels.into_iter().enumerate().map(|(i, c)| party_in_dkg(i, &keys, number, c)).collect())
}

/// Covers: NET-PEER.LEAK.
#[test]
fn the_keys_of_the_next_dkg_do_not_open_what_was_recorded_in_this_one() {
    let mut w = first_dkg();
    // The spy records two messages of P_1 for P_2 in DKG 1. With the keys of
    // DKG 1 they open (the first one shows it).
    let recorded: Vec<Vec<u8>> = (0..2).map(|_| w.parties[0].seal_raw(1, Some(0), &[7; 40]).unwrap()).collect();
    assert!(w.parties[1].on_packet(0, &recorded[0], w.now).authentic);
    // After the DKG the spy captures P_2 and all its channels, and reads the
    // recording as DKG 1 (same session): the keys are gone.
    let stolen = w.into_channels().remove(1);
    assert_eq!(stolen[0].as_ref().unwrap().epoch(), 2, "already ratcheted when the DKG ends");
    let mut cfg = party_in_dkg(1, &public_keys(N), 1, no_channels()).config().clone();
    cfg.number = 2;
    let id = dkg_avss::channel::Identity::from_seed(&crate::common::NetSetup::identity_seed(1));
    let mut spy = dkg_avss::net::Party::new(cfg, id, public_keys(N), crate::common::NetSetup::pair_keys(1), [9; 32])
        .unwrap()
        .with_channels(stolen);
    assert!(!spy.on_packet(0, &recorded[1], 0).authentic);
    assert_eq!(spy.refused().tampered, 1, "it does not open (it is not refused as a copy)");
}

/// Covers: NET-PEER.REPLAY.
#[test]
fn a_ping_of_an_earlier_dkg_confirms_nothing() {
    let mut w = first_dkg();
    let old = w.parties[0].ping(1).unwrap();
    let mut w = next_dkg(2, w.into_channels());
    assert!(!w.parties[1].on_packet(0, &old, 0).authentic);
    assert!(!w.parties[1].is_confirmed(0));
    w.run();
    w.check_key();
}

/// Covers: NET-PEER.ORDER.
#[test]
fn a_party_that_missed_two_dkgs_catches_up_without_greeting() {
    let mut channels = first_dkg().into_channels();
    // DKGs 2 and 3 happen without P_9: the others ratchet at the end of each.
    let keys = public_keys(N);
    for number in [2, 3] {
        for (i, c) in channels.iter_mut().enumerate().filter(|(i, _)| *i != 8) {
            *c = party_in_dkg(i, &keys, number, std::mem::take(c)).into_channels();
        }
    }
    let epoch = |c: &Vec<Option<dkg_avss::channel::SecureChannel>>| c.iter().flatten().next().unwrap().epoch();
    assert_eq!((epoch(&channels[8]), epoch(&channels[0])), (2, 4));
    // The keys only go forward: a channel already at DKG 4 is no use in DKG 3
    // (whoever asks for that greets again).
    let back = party_in_dkg(0, &keys, 3, std::mem::take(&mut channels[0]));
    assert_eq!(back.channels_ready(), 0);
    channels[0] = no_channels();
    let mut w = next_dkg(4, channels);
    let mut greetings = 0;
    w.run_with(|_, p| {
        // P_1 has just lost its channels; the other 15 greet nobody.
        greetings += usize::from(p.from != 0 && p.to != 0 && [HELLO, ANSWER, FINISH].contains(&p.tag()));
        vec![p]
    });
    w.check_key();
    assert_eq!(greetings, 0, "the channels of P_9 are good again");
}

/// Covers: NET-PEER.OMIT.
#[test]
fn a_restarted_party_is_greeted_again_and_gets_its_share() {
    let mut channels = first_dkg().into_channels();
    // P_9 restarts between the two DKGs: it only has its long-term key. The
    // others do not know, and still have their channels with it.
    channels[8] = no_channels();
    let mut w = next_dkg(2, channels);
    let mut sealed_too_soon = 0;
    let mut greeted = std::collections::BTreeSet::new();
    w.run_with(|w, p| {
        if p.to == 8 && p.tag() == SEALED && !w.parties[8].has_channel(p.from) {
            sealed_too_soon += 1;
        }
        if p.tag() == FINISH {
            greeted.insert((p.from, p.to));
        }
        vec![p]
    });
    // All 16 have a share of the same key, P_9 too.
    w.check_key();
    // The parties below P_9 notice by themselves that it does not answer.
    until_confirmed(&mut w, |p| {
        if p.tag() == FINISH {
            greeted.insert((p.from, p.to));
        }
    });
    assert_eq!(sealed_too_soon, 0, "nothing was sealed for P_9 with a key it does not have");
    let pairs_of_p9: std::collections::BTreeSet<_> = (0..8).map(|i| (i, 8)).chain((9..N).map(|j| (8, j))).collect();
    assert_eq!(greeted, pairs_of_p9, "the pairs of P_9 greet again, and only them");
}

/// Covers: NET-PEER.OMIT.
#[test]
fn a_late_answer_on_the_old_channel_stops_the_new_greeting() {
    let mut w = next_dkg(2, first_dkg().into_channels());
    let retry = Limits::default().handshake_retry;
    // The first Ping of P_1 to P_2 is lost: P_1 greets, but the Ping it sends
    // with the Hello gets through and P_2 answers it. The channel was good.
    let (mut lost, mut finishes) = (0, 0);
    w.run_with(|w, p| {
        finishes += usize::from(p.tag() == FINISH);
        if (p.from, p.to, p.tag()) == (0, 1, PING) && w.now < retry {
            lost += 1;
            return vec![];
        }
        vec![p]
    });
    w.check_key();
    while !w.parties[0].is_confirmed(1) {
        match w.queue.pop_front() {
            Some(p) => {
                finishes += usize::from(p.tag() == FINISH);
                w.deliver(p);
            }
            None => assert!(w.tick()),
        }
    }
    assert_eq!((lost, finishes), (1, 0), "no channel was replaced");
    assert!(w.parties[0].pending_hello(1).is_none(), "the greeting was dropped");
}

/// Covers: NET-PEER.OMIT.
#[test]
fn what_was_sealed_with_a_replaced_channel_is_sent_again() {
    let mut w = next_dkg(2, first_dkg().into_channels());
    let retry = Limits::default().handshake_retry;
    // P_2 hears P_1, so it seals its messages for it, but everything P_2
    // sends to P_1 is lost for a while. P_1 greets again and both change of
    // channel: what was lost must arrive under the new one.
    let (mut lost, mut arrived) = (Vec::new(), 0);
    let step = |w: &mut Wire, lost: &mut Vec<usize>, arrived: &mut usize| match w.queue.pop_front() {
        Some(p) if (p.from, p.to) == (1, 0) && w.now < retry => {
            if p.tag() == SEALED {
                lost.push(p.bytes.len());
            }
        }
        Some(p) => {
            if (p.from, p.to, p.tag()) == (1, 0, SEALED) {
                *arrived += 1;
            }
            w.deliver(p);
        }
        None => assert!(w.tick()),
    };
    while !(w.parties.iter().all(|p| p.is_done()) && w.parties[1].is_confirmed(0) && w.parties[0].is_confirmed(1)) {
        step(&mut w, &mut lost, &mut arrived);
    }
    while !w.queue.is_empty() {
        step(&mut w, &mut lost, &mut arrived);
    }
    w.check_key();
    assert!(!lost.is_empty());
    assert!(arrived >= lost.len(), "{arrived} arrived, {} had been lost", lost.len());
    // The private row of P_2 for P_1, which nobody else can send, went twice.
    let log = w.parties[1].sent_log().iter();
    let rows: usize = log.filter(|(r, _)| r.to == 0 && r.kind == "private row").map(|(_, count)| count).sum();
    assert_eq!(rows, 2);
    assert_eq!(w.parties[1].waiting_for(0), 0);
}

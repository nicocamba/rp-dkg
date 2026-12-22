//! Entry point CH-HS: impostors, replays and tampering in the greeting.

use crate::common::HandshakeSetup::greet;
use dkg_avss::channel::kem::Ciphertext;
use dkg_avss::channel::{ChannelError, Identity, Initiator, Responder};
use rand::thread_rng;

/// Covers: CH-HS.LEAK.
#[test]
fn every_greeting_gives_new_keys() {
    let rng = &mut thread_rng();
    let (a, b) = (Identity::generate(rng), Identity::generate(rng));
    let (mut first, _) = greet(&a, &b);
    let (_, mut second) = greet(&a, &b);
    // A message sealed under the first greeting cannot be opened under the second.
    let sealed = first.seal(b"h", b"m");
    assert_eq!(second.open(b"h", &sealed), Err(ChannelError::Tampered));
}

/// Covers: CH-HS.SPOOF.
#[test]
fn an_impostor_cannot_answer_for_b() {
    // A thinks it talks to B; the impostor M answers with its own key pair:
    // it cannot open c1 (sealed for B), so its confirmation is wrong.
    let rng = &mut thread_rng();
    let (a, b, m) = (Identity::generate(rng), Identity::generate(rng), Identity::generate(rng));
    let (init, hello) = Initiator::start(&a, 0, 1, &b.public_key(), rng);
    let (_, answer) = Responder::answer(&m, 1, 0, &a.public_key(), &hello, rng);
    assert_eq!(init.finish(&a, &answer).unwrap_err(), ChannelError::BadConfirmation);
}

/// Covers: CH-HS.SPOOF, CH-HS.REPLAY.
#[test]
fn an_impostor_cannot_greet_as_a() {
    // M sends a Hello claiming to be A: B seals c2 for A's key, M cannot
    // open it, so it cannot produce A's confirmation.
    let rng = &mut thread_rng();
    let (a, b, m) = (Identity::generate(rng), Identity::generate(rng), Identity::generate(rng));
    let (init, hello) = Initiator::start(&m, 0, 1, &b.public_key(), rng);
    let (resp, answer) = Responder::answer(&b, 1, 0, &a.public_key(), &hello, rng);
    // M's own computation goes wrong too: c2 was not sealed for it.
    assert_eq!(init.finish(&m, &answer).unwrap_err(), ChannelError::BadConfirmation);
    // Nor does M get anywhere by forwarding a genuine confirmation of A from
    // another run (it is tied to that run's transcript), or a made-up one.
    let (real_init, real_hello) = Initiator::start(&a, 0, 1, &b.public_key(), rng);
    let (_, real_answer) = Responder::answer(&b, 1, 0, &a.public_key(), &real_hello, rng);
    let (_, real_finish) = real_init.finish(&a, &real_answer).expect("a genuine run works");
    assert_eq!(resp.finish(&real_finish).unwrap_err(), ChannelError::BadConfirmation);
    let made_up = dkg_avss::channel::Finish { confirm: [0u8; 16] };
    let (resp, _) = Responder::answer(&b, 1, 0, &a.public_key(), &hello, rng);
    assert_eq!(resp.finish(&made_up).unwrap_err(), ChannelError::BadConfirmation);
}

/// Covers: CH-HS.REPLAY, CH-HS.DUP.
#[test]
fn a_replayed_hello_does_not_open_a_channel() {
    // The attacker records A's Hello and replays it later: B answers, but
    // without A's private key nobody can finish the greeting.
    let rng = &mut thread_rng();
    let (a, b) = (Identity::generate(rng), Identity::generate(rng));
    let (_, hello) = Initiator::start(&a, 0, 1, &b.public_key(), rng);
    let (resp, _) = Responder::answer(&b, 1, 0, &a.public_key(), &hello, rng);
    let guess = dkg_avss::channel::Finish { confirm: [7u8; 16] };
    assert_eq!(resp.finish(&guess).unwrap_err(), ChannelError::BadConfirmation);
}

/// Covers: CH-HS.FORGE.
#[test]
fn tampered_greeting_is_detected() {
    let rng = &mut thread_rng();
    let (a, b) = (Identity::generate(rng), Identity::generate(rng));
    let (init, hello) = Initiator::start(&a, 0, 1, &b.public_key(), rng);
    let (_, mut answer) = Responder::answer(&b, 1, 0, &a.public_key(), &hello, rng);
    // Flip one bit of c3 on the way.
    let mut bytes = answer.c3.to_bytes();
    bytes[100] ^= 1;
    answer.c3 = Ciphertext::from_bytes(&bytes).unwrap();
    assert_eq!(init.finish(&a, &answer).unwrap_err(), ChannelError::BadConfirmation);
}

/// Covers: CH-HS.SPOOF.
#[test]
fn wrong_indices_do_not_match() {
    // The indices are part of the transcript: B answering as if the
    // greeting came from party 5 does not agree with A (party 0).
    let rng = &mut thread_rng();
    let (a, b) = (Identity::generate(rng), Identity::generate(rng));
    let (init, hello) = Initiator::start(&a, 0, 1, &b.public_key(), rng);
    let (_, answer) = Responder::answer(&b, 1, 5, &a.public_key(), &hello, rng);
    assert_eq!(init.finish(&a, &answer).unwrap_err(), ChannelError::BadConfirmation);
}

/// Covers: CH-HS.MALF.
#[test]
fn malformed_bytes_are_rejected() {
    assert_eq!(Ciphertext::from_bytes(&[0u8; 10]).unwrap_err(), ChannelError::Malformed);
    assert_eq!(dkg_avss::channel::PublicKey::from_bytes(&[0u8; 10]).unwrap_err(), ChannelError::Malformed);
}

/// Covers: CH-HS.OMIT.
#[test]
fn an_unanswered_greeting_opens_nothing_and_blocks_nothing() {
    let rng = &mut thread_rng();
    let (a, b) = (Identity::generate(rng), Identity::generate(rng));
    // A greets and never hears back; B answers and never gets the Finish.
    let (lost_init, _hello) = Initiator::start(&a, 0, 1, &b.public_key(), rng);
    drop(lost_init);
    let (init, hello) = Initiator::start(&a, 0, 1, &b.public_key(), rng);
    let (half_open, _answer) = Responder::answer(&b, 1, 0, &a.public_key(), &hello, rng);
    // The only way to a channel is a correct Finish: a half-open responder
    // gives nothing usable without it.
    assert!(matches!(
        half_open.finish(&dkg_avss::channel::Finish { confirm: [0; 16] }),
        Err(ChannelError::BadConfirmation)
    ));
    drop(init);
    // A fresh greeting works as if nothing had happened.
    let (mut x, mut y) = greet(&a, &b);
    let sealed = x.seal(b"h", b"hello");
    assert_eq!(y.open(b"h", &sealed).unwrap(), b"hello");
}

/// Covers: CH-HS.ORDER.
#[test]
fn messages_of_another_greeting_do_not_fit() {
    let rng = &mut thread_rng();
    let (a, b) = (Identity::generate(rng), Identity::generate(rng));
    let (init1, hello1) = Initiator::start(&a, 0, 1, &b.public_key(), rng);
    let (init2, hello2) = Initiator::start(&a, 0, 1, &b.public_key(), rng);
    let (resp1, _answer1) = Responder::answer(&b, 1, 0, &a.public_key(), &hello1, rng);
    let (resp2, answer2) = Responder::answer(&b, 1, 0, &a.public_key(), &hello2, rng);
    // Answers swapped between two simultaneous greetings: rejected.
    assert!(matches!(init1.finish(&a, &answer2), Err(ChannelError::BadConfirmation)));
    let (_, finish2) = init2.finish(&a, &answer2).unwrap();
    // A Finish of greeting 2 given to the responder of greeting 1: rejected.
    assert!(matches!(resp1.finish(&finish2), Err(ChannelError::BadConfirmation)));
    assert!(resp2.finish(&finish2).is_ok());
    // Since change 24 `finish` does not consume the initiator (a forged
    // Answer must not abort the greeting). An Answer delivered twice cannot
    // open a second channel all the same: the party drops the initiator as
    // soon as one Answer succeeds (`net::party`).
}

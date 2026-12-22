//! Setup shared by the tests that came from `tests/channel/Handshake.rs`
//! (they are now split between several files).
#![allow(dead_code)]

use dkg_avss::channel::handshake::HANDSHAKE_BYTES;
use dkg_avss::channel::kem::{CIPHERTEXT_BYTES, Ciphertext, PUBLIC_KEY_BYTES};
use dkg_avss::channel::{ChannelError, Identity, Initiator, Responder, SecureChannel};
use rand::thread_rng;

/// A complete greeting between A (index 0) and B (index 1).
pub fn greet(a: &Identity, b: &Identity) -> (SecureChannel, SecureChannel) {
    let rng = &mut thread_rng();
    let (init, hello) = Initiator::start(a, 0, 1, &b.public_key(), rng);
    let (resp, answer) = Responder::answer(b, 1, 0, &a.public_key(), &hello, rng);
    let (chan_a, finish) = init.finish(a, &answer).expect("B proves it is B");
    let chan_b = resp.finish(&finish).expect("A proves it is A");
    (chan_a, chan_b)
}

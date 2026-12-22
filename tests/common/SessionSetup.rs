//! Setup shared by the tests that came from `tests/channel/Session.rs`
//! (they are now split between several files).
#![allow(dead_code)]

use dkg_avss::channel::session::OVERHEAD_BYTES;
use dkg_avss::channel::{ChannelError, Identity, Initiator, Responder, SecureChannel};
use rand::thread_rng;

pub fn channel_pair() -> (SecureChannel, SecureChannel) {
    let rng = &mut thread_rng();
    let (a, b) = (Identity::generate(rng), Identity::generate(rng));
    let (init, hello) = Initiator::start(&a, 0, 1, &b.public_key(), rng);
    let (resp, answer) = Responder::answer(&b, 1, 0, &a.public_key(), &hello, rng);
    let (chan_a, finish) = init.finish(&a, &answer).unwrap();
    (chan_a, resp.finish(&finish).unwrap())
}

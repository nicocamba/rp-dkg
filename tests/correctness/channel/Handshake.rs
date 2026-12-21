//! An honest greeting gives both ends the same keys.

use crate::common::HandshakeSetup::greet;
use dkg_avss::channel::Identity;
use dkg_avss::channel::handshake::HANDSHAKE_BYTES;
use dkg_avss::channel::kem::{CIPHERTEXT_BYTES, PUBLIC_KEY_BYTES};
use rand::thread_rng;

#[test]
fn kem_round_trip_and_sizes() {
    let rng = &mut thread_rng();
    let b = Identity::generate(rng);
    let (ct, secret) = b.public_key().encapsulate(rng);
    assert_eq!(b.decapsulate(&ct), secret);
    assert_eq!(b.public_key().to_bytes().len(), PUBLIC_KEY_BYTES);
    assert_eq!(ct.to_bytes().len(), CIPHERTEXT_BYTES);
    // FIPS 207 sizes of HQC-128, and the cost of one greeting.
    assert_eq!((PUBLIC_KEY_BYTES, CIPHERTEXT_BYTES), (2241, 4433));
    assert_eq!(HANDSHAKE_BYTES, 2241 + 3 * 4433 + 2 * 16);
}

#[test]
fn both_ends_get_the_same_keys() {
    let rng = &mut thread_rng();
    let (a, b) = (Identity::generate(rng), Identity::generate(rng));
    let (mut chan_a, mut chan_b) = greet(&a, &b);
    let sealed = chan_a.seal(b"header", b"private row of B");
    assert_eq!(chan_b.open(b"header", &sealed).unwrap(), b"private row of B");
    let back = chan_b.seal(b"header", b"Echo to A");
    assert_eq!(chan_a.open(b"header", &back).unwrap(), b"Echo to A");
}

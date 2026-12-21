//! Key renewal (ratchet) keeps an honest channel working.

use crate::common::SessionSetup::channel_pair;

#[test]
fn ratchet_changes_keys_on_both_ends() {
    let (mut a, mut b) = channel_pair();
    let before = a.seal(b"h", b"DKG 1");
    assert_eq!(b.open(b"h", &before).unwrap(), b"DKG 1");
    a.ratchet();
    b.ratchet();
    assert_eq!((a.epoch(), b.epoch()), (1, 1));
    let after = a.seal(b"h", b"DKG 2");
    assert_eq!(after.counter, 0, "the counters start again");
    assert_eq!(b.open(b"h", &after).unwrap(), b"DKG 2");
    // A message of the old epoch no longer opens.
    assert!(b.open(b"h", &before).is_err());
}

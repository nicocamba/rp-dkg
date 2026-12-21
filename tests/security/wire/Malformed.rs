//! Bytes from an attacker (change 20): whatever arrives, the reader either
//! returns the one message those bytes encode or an error, never panics and
//! never allocates more than the bytes justify.

use dkg_avss::primitives::field::modulus_bytes_le;
use dkg_avss::protocol::agreement::{MAX_VIEW, Message as ConsensusMessage};
use dkg_avss::protocol::avss::deal::ProximityMode;
use dkg_avss::wire::{Body, MAX_PARTIES, WireError, WireParams, decode, encode};
use rand::{Rng, thread_rng};

use crate::common::N;
use crate::common::WireSetup::{MODES, all_messages, params};

/// Cut positions: all of them for short messages, a sample for long ones.
fn cuts(len: usize) -> Vec<usize> {
    if len <= 2048 { (0..len).collect() } else { (0..len).step_by(97).chain(len - 64..len).collect() }
}

/// Covers: WIRE.MALF, BC-SEND.MALF, BC-ECHO.MALF, BC-READY.MALF, BC-REQ.MALF, BC-REPLY.MALF.
#[test]
fn truncated_messages_are_rejected() {
    for mode in MODES {
        let p = params(mode);
        for (name, m) in all_messages(mode) {
            let bytes = encode(&m, &p).unwrap();
            for k in cuts(bytes.len()) {
                assert!(decode(&bytes[..k], &p).is_err(), "{mode} {name} cut at {k}");
            }
        }
    }
}

/// Covers: WIRE.MALF, BC-SEND.MALF, BC-ECHO.MALF, BC-READY.MALF, BC-REQ.MALF, BC-REPLY.MALF, AV-READY.MALF.
#[test]
fn trailing_bytes_are_rejected() {
    for mode in MODES {
        let p = params(mode);
        for (name, m) in all_messages(mode) {
            let mut bytes = encode(&m, &p).unwrap();
            bytes.push(0);
            assert_eq!(decode(&bytes, &p), Err(WireError::TrailingBytes), "{mode} {name}");
        }
    }
}

/// Covers: WIRE.MALF.
#[test]
fn unknown_message_types_are_rejected() {
    let p = params(ProximityMode::Exact);
    for tag in [0u8].into_iter().chain(10..=255) {
        assert_eq!(decode(&[tag, 0, 0, 0, 0, 0, 0], &p), Err(WireError::UnknownTag(tag)));
    }
    // Consensus: variants 0..=8 exist.
    for variant in 9..=255u8 {
        assert_eq!(decode(&[9, variant, 0, 0, 0, 0, 0, 0], &p), Err(WireError::UnknownTag(variant)));
    }
}

/// One encoding per message: if some bytes decode, they are exactly the
/// bytes the message encodes to. Otherwise an attacker could send the
/// "same" message twice with different bytes (and different digests).
fn check_canonical(bytes: &[u8], p: &WireParams) {
    if let Ok(m) = decode(bytes, p) {
        assert_eq!(encode(&m, p).as_deref(), Ok(bytes), "two encodings of {m:?}");
    }
}

/// Covers: WIRE.MALF.
#[test]
fn random_bytes_never_panic_and_what_decodes_is_canonical() {
    let rng = &mut thread_rng();
    for mode in MODES {
        let p = params(mode);
        for _ in 0..20_000 {
            let len = rng.gen_range(0..700);
            let mut bytes: Vec<u8> = (0..len).map(|_| rng.r#gen()).collect();
            if let Some(b) = bytes.first_mut() {
                *b = rng.gen_range(0..=10); // mostly existing types
            }
            check_canonical(&bytes, &p);
        }
    }
}

/// Covers: WIRE.MALF.
#[test]
fn honest_messages_with_flipped_bytes_have_one_encoding() {
    let rng = &mut thread_rng();
    for mode in MODES {
        let p = params(mode);
        for (_, m) in all_messages(mode) {
            let bytes = encode(&m, &p).unwrap();
            for _ in 0..300 {
                let mut b = bytes.clone();
                for _ in 0..rng.gen_range(1..=3) {
                    let i = rng.gen_range(0..b.len());
                    b[i] ^= 1 << rng.gen_range(0..8);
                }
                check_canonical(&b, &p);
            }
        }
    }
}

/// p itself is 0 written another way: rejected. p - 1 is fine.
/// Covers: WIRE.MALF.
#[test]
fn field_elements_at_or_above_p_are_rejected() {
    let p = params(ProximityMode::Exact);
    let (_, echo) = all_messages(ProximityMode::Exact).into_iter().find(|(n, _)| *n == "Echo").unwrap();
    let mut bytes = encode(&echo, &p).unwrap();
    let modulus = modulus_bytes_le();
    bytes[1..17].copy_from_slice(&modulus);
    assert_eq!(decode(&bytes, &p), Err(WireError::NonCanonicalField));
    let mut below = modulus.clone();
    below[0] -= 1; // p is odd, so its lowest byte is not 0
    bytes[1..17].copy_from_slice(&below);
    assert!(decode(&bytes, &p).is_ok());
}

/// A Dealer set is n bits; the unused bits of the last byte must be zero,
/// and a set with a repeated or out-of-range Dealer cannot be written.
/// Covers: WIRE.MALF.
#[test]
fn dealer_sets_have_one_encoding() {
    let p = WireParams { n: 13, ..params(ProximityMode::Exact) };
    let decided = |last| decode(&[9, 8, 0, last], &p);
    assert!(decided(0b0001_1111).is_ok());
    for extra_bit in 5..8 {
        assert_eq!(decided(1 << extra_bit), Err(WireError::NonZeroPadding));
    }
    for bad in [vec![3, 3], vec![13]] {
        let m = Body::Consensus(ConsensusMessage::Decided(bad));
        assert_eq!(encode(&m, &p), Err(WireError::OutOfRange));
    }
}

/// Views are 32 bits on the wire; the consensus ignores views above
/// MAX_VIEW = 2^32 - 1, so nothing is lost.
/// Covers: WIRE.MALF.
#[test]
fn views_above_the_cap_cannot_be_written() {
    let p = params(ProximityMode::Exact);
    let ok = Body::Consensus(ConsensusMessage::Active { view: MAX_VIEW });
    assert!(encode(&ok, &p).is_ok());
    let too_big = Body::Consensus(ConsensusMessage::Active { view: MAX_VIEW + 1 });
    assert_eq!(encode(&too_big, &p), Err(WireError::OutOfRange));
}

/// Each mode reads only its own proof.
/// Covers: WIRE.MALF.
#[test]
fn the_proof_of_the_other_mode_is_rejected() {
    for (mode, other) in [(ProximityMode::Exact, ProximityMode::Fri), (ProximityMode::Fri, ProximityMode::Exact)] {
        for (name, m) in all_messages(mode).into_iter().filter(|(n, _)| ["PublicDeal", "Echo"].contains(n)) {
            assert_eq!(encode(&m, &params(other)), Err(WireError::WrongMode), "{mode} {name}");
            let bytes = encode(&m, &params(mode)).unwrap();
            assert!(decode(&bytes, &params(other)).is_err(), "{mode} {name} read as {other}");
        }
    }
}

/// Where the FRI openings of layer 0 start in an encoded public Deal
/// (n = 16, t = 3: 2 rounds, so one layer root): tag, three lists of n
/// roots, the layer root and the final value.
const FRI_LAYER0_COUNT: usize = 1 + 3 * N * 32 + 32 + 16;
/// Size of one layer-0 opening: key, 4 values, 4 paths of 4 siblings.
const FRI_LAYER0_OPENING: usize = 4 + 4 * 16 + 4 * 4 * 32;

fn fri_deal_bytes() -> (Vec<u8>, WireParams) {
    let p = params(ProximityMode::Fri);
    let (_, deal) = all_messages(ProximityMode::Fri).into_iter().find(|(n, _)| *n == "PublicDeal").unwrap();
    (encode(&deal, &p).unwrap(), p)
}

/// A count of openings larger than the number of queries is rejected at
/// once, before reading (or allocating) any opening.
/// Covers: WIRE.FLOOD.
#[test]
fn fri_opening_counts_above_the_queries_are_rejected() {
    let (mut bytes, p) = fri_deal_bytes();
    bytes[FRI_LAYER0_COUNT..FRI_LAYER0_COUNT + 2].copy_from_slice(&u16::MAX.to_le_bytes());
    assert_eq!(decode(&bytes, &p), Err(WireError::OutOfRange));
}

/// Openings come in strictly increasing order: no repeated fiber, no
/// second order of the same openings.
/// Covers: WIRE.MALF.
#[test]
fn fri_openings_must_come_in_increasing_order() {
    let (bytes, p) = fri_deal_bytes();
    let count = u16::from_le_bytes([bytes[FRI_LAYER0_COUNT], bytes[FRI_LAYER0_COUNT + 1]]);
    assert!(count >= 2, "the test needs two openings");
    let first = FRI_LAYER0_COUNT + 2;
    let second = first + FRI_LAYER0_OPENING;
    let mut repeated = bytes.clone();
    repeated.copy_within(first..first + 4, second);
    assert_eq!(decode(&repeated, &p), Err(WireError::NotIncreasing));
    let mut out_of_range = bytes;
    out_of_range[first..first + 4].copy_from_slice(&64u32.to_le_bytes()); // h² = 8² = 64
    assert_eq!(decode(&out_of_range, &p), Err(WireError::OutOfRange));
}

/// Lengths come from the parameters, never from the bytes, and the reader
/// checks that the bytes are there before it builds a list: a short
/// message costs nothing even with the largest lists the format allows.
/// Parameters beyond that are refused outright.
/// Covers: WIRE.FLOOD.
#[test]
fn short_messages_cost_nothing_whatever_the_parameters() {
    for mode in MODES {
        let p = WireParams { n: MAX_PARTIES, ..params(mode) };
        for tag in 1..=9u8 {
            assert!(decode(&[tag; 100], &p).is_err(), "{mode} tag {tag}");
        }
    }
    for n in [0, 1, MAX_PARTIES + 1, usize::MAX] {
        let p = WireParams { n, ..params(ProximityMode::Exact) };
        assert_eq!(decode(&[4], &p), Err(WireError::OutOfRange));
    }
}

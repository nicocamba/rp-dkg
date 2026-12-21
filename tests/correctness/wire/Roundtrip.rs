//! Every honest message survives the trip to bytes and back (change 20).

use dkg_avss::protocol::agreement::{Message as ConsensusMessage, UacMessage};
use dkg_avss::protocol::avss::deal::ProximityMode;
use dkg_avss::wire::{Body, decode, encode};
use rand::{Rng, thread_rng};

use crate::common::N;
use crate::common::WireSetup::{MODES, all_messages, params};

#[test]
fn every_message_type_round_trips_in_both_modes() {
    for mode in MODES {
        let p = params(mode);
        for (name, m) in all_messages(mode) {
            let bytes = encode(&m, &p).unwrap_or_else(|e| panic!("{mode} {name}: {e}"));
            assert_eq!(decode(&bytes, &p).as_ref(), Ok(&m), "{mode} {name}");
        }
    }
}

/// Apart from the FRI proof (its openings depend on the queries), the size
/// of a message follows from (n, t, mode): the same type always has the
/// same length. Exact sizes for n = 16, t = 3.
#[test]
fn sizes_follow_from_the_parameters() {
    let expected = [
        ("PublicDeal", 1 + 2 * 16 * 32 + 4 * 4 * 16),
        ("PrivateRow", 1 + 2 * 16 * 16),
        ("Echo", 1 + 2 * 16 + 2 * 4 * 32),
        ("Ready", 1),
        ("BcEcho", 33),
        ("Propose", 1 + 1 + 4 + 2),
        ("Cand(none)", 1 + 1 + 4),
        ("Active", 1 + 1 + 4),
        ("Decided", 1 + 1 + 2),
    ];
    let p = params(ProximityMode::Exact);
    let messages = all_messages(ProximityMode::Exact);
    for (name, size) in expected {
        let m = &messages.iter().find(|(n, _)| *n == name).unwrap().1;
        assert_eq!(encode(m, &p).unwrap().len(), size, "{name}");
    }
}

/// Random consensus messages: any set of Dealers and any view up to 2^32 - 1.
#[test]
fn random_consensus_messages_round_trip() {
    let rng = &mut thread_rng();
    let p = params(ProximityMode::Exact);
    for _ in 0..2000 {
        let q: Vec<usize> = (0..N).filter(|_| rng.gen_bool(0.5)).collect();
        let view = rng.gen_range(0..=u32::MAX as u64);
        let msg = match rng.gen_range(0..6) {
            0 => UacMessage::Vote(q.clone()),
            1 => UacMessage::Cand(Some(q.clone())),
            2 => UacMessage::Cand(None),
            3 => UacMessage::Adopt(Some(q.clone())),
            4 => UacMessage::Adopt(None),
            _ => UacMessage::Commit(q.clone()),
        };
        for m in [
            ConsensusMessage::Uac { view, msg },
            ConsensusMessage::Propose { view, value: q.clone() },
            ConsensusMessage::Active { view },
            ConsensusMessage::Decided(q.clone()),
        ] {
            let body = Body::Consensus(m);
            assert_eq!(decode(&encode(&body, &p).unwrap(), &p), Ok(body));
        }
    }
}

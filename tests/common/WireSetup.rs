//! Honest messages of every type, to encode and decode (change 20).
#![allow(dead_code)]

use std::rc::Rc;

use dkg_avss::protocol::agreement::{Message as ConsensusMessage, UacMessage};
use dkg_avss::protocol::avss::deal::ProximityMode;
use dkg_avss::protocol::dkg::DealerSet;
use dkg_avss::wire::{Body, WireParams};

use super::{Honest, N, T, ctx};

pub fn params(mode: ProximityMode) -> WireParams {
    WireParams { n: N, t: T, mode }
}

/// One honest message of each type and variant, with its name.
pub fn all_messages(mode: ProximityMode) -> Vec<(&'static str, Body)> {
    let h = Honest::run(ctx(b"wire", mode));
    let q: DealerSet = vec![0, 2, 5, 7, 11, 13, 14, 15];
    let digest = [0xab; 32];
    let uac = |msg| Body::Consensus(ConsensusMessage::Uac { view: 3, msg });
    vec![
        ("PublicDeal", Body::PublicDeal(Rc::new(h.deal.broadcast.clone()))),
        ("BcReply", Body::BcReply(Rc::new(h.deal.broadcast.clone()))),
        ("PrivateRow", Body::PrivateRow(h.deal.private[4].clone())),
        ("Echo", Body::Echo(h.echo(1, 2))),
        ("Ready", Body::Ready),
        ("BcEcho", Body::BcEcho(digest)),
        ("BcReady", Body::BcReady(digest)),
        ("BcRequest", Body::BcRequest(digest)),
        ("Propose", Body::Consensus(ConsensusMessage::Propose { view: 7, value: q.clone() })),
        ("Vote", uac(UacMessage::Vote(q.clone()))),
        ("Cand", uac(UacMessage::Cand(Some(q.clone())))),
        ("Cand(none)", uac(UacMessage::Cand(None))),
        ("Adopt", uac(UacMessage::Adopt(Some(q.clone())))),
        ("Adopt(none)", uac(UacMessage::Adopt(None))),
        ("Commit", uac(UacMessage::Commit(q.clone()))),
        ("Active", Body::Consensus(ConsensusMessage::Active { view: u32::MAX as u64 })),
        ("Decided", Body::Consensus(ConsensusMessage::Decided(q))),
    ]
}

pub const MODES: [ProximityMode; 2] = [ProximityMode::Exact, ProximityMode::Fri];

mod Echo;
mod Ready;
mod ReliableBroadcast;
mod Reply;
mod Request;
mod Send;

use dkg_avss::primitives::merkle::Digest;
use dkg_avss::protocol::broadcast::{Digestible, RbcMessage, RbcOutput, RbcState, Recipient};
use std::rc::Rc;

pub const N: usize = 16;
pub const T: usize = 3;
/// The party under attack (P10) and the sender of the broadcast (P1).
pub const ME: usize = 9;
pub const SENDER: usize = 0;

/// A broadcast message: its digest is its byte repeated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Msg(pub u8);

impl Digestible for Msg {
    fn digest(&self) -> Digest {
        [self.0; 32]
    }
}

pub fn d(x: u8) -> Digest {
    [x; 32]
}

pub fn state() -> RbcState<Msg> {
    RbcState::new(ME, N, T, SENDER).unwrap()
}

pub fn send(x: u8) -> RbcMessage<Msg> {
    RbcMessage::Send(Rc::new(Msg(x)))
}

pub fn reply(x: u8) -> RbcMessage<Msg> {
    RbcMessage::Reply(Rc::new(Msg(x)))
}

pub fn count(out: &RbcOutput<Msg>, f: impl Fn(&RbcMessage<Msg>) -> bool) -> usize {
    out.send.iter().filter(|(_, m)| f(m)).count()
}

pub fn readies(out: &RbcOutput<Msg>) -> usize {
    count(out, |m| matches!(m, RbcMessage::Ready(_)))
}

pub fn requests(out: &RbcOutput<Msg>) -> Vec<usize> {
    out.send
        .iter()
        .filter_map(|(to, m)| match (to, m) {
            (Recipient::One(j), RbcMessage::Request(_)) => Some(*j),
            _ => None,
        })
        .collect()
}

/// Feeds `msg` from each of `from` and gathers all outputs.
pub fn feed(s: &mut RbcState<Msg>, from: impl IntoIterator<Item = usize>, msg: RbcMessage<Msg>) -> Vec<RbcOutput<Msg>> {
    from.into_iter().map(|j| s.receive(j, msg.clone())).collect()
}

pub fn delivered(outs: &[RbcOutput<Msg>]) -> Vec<u8> {
    outs.iter().filter_map(|o| o.delivered.as_ref().map(|m| m.0)).collect()
}

/// Senders that are not ME: the 15 others.
pub fn others() -> Vec<usize> {
    (0..N).filter(|&j| j != ME).collect()
}

/// A party that reached 2t+1 Ready for d(1) without the message: Echo of
/// d(1) from P2..P5 (the ones it will ask) and Ready from 7 parties. Returns
/// the parties it asked.
pub fn missing_message(s: &mut RbcState<Msg>) -> Vec<usize> {
    feed(s, 1..=4, RbcMessage::Echo(d(1)));
    let outs = feed(s, 1..=7, RbcMessage::Ready(d(1)));
    let asked: Vec<usize> = outs.iter().flat_map(requests).collect();
    assert_eq!(asked, vec![1, 2, 3, 4], "asks t+1 parties that sent Echo of the digest");
    asked
}

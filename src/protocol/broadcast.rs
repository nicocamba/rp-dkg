//! Reliable broadcast of Bracha [Bra87] with digests (change 16).
//!
//! A sender broadcasts a message M. Even if the sender is corrupt, either no
//! honest party delivers anything, or every honest party delivers the same M:
//!
//! - Send: the sender sends M to everyone.
//! - Echo: on the sender's M, each party sends Echo(H(M)) to everyone, once.
//! - Ready: with ceil((n+t+1)/2) Echo of one digest, or t+1 Ready of it
//!   (amplification), each party sends Ready(digest), once.
//! - Deliver: with 2t+1 Ready of a digest, a party delivers the message with
//!   that digest.
//!
//! Echo and Ready carry the 32-byte digest, not M: n^2 copies of a digest
//! instead of n^2 copies of M. The price: a party may reach 2t+1 Ready for
//! a digest whose message it never got (a corrupt sender sent it another
//! one, or nothing). It then asks for it (Request) to t+1 parties that sent
//! Echo of that digest: at least one of them is honest, and an honest party
//! only sends Echo of a message it holds. A Reply only counts if its digest
//! is the right one.
//!
//! Why two digests cannot both be delivered: Ready without amplification
//! needs ceil((n+t+1)/2) Echo, and two such sets share at least t+1
//! parties, so an honest party would have sent two Echo. The first honest
//! Ready always comes from Echo, so all Ready of honest parties are for one
//! digest.

use std::fmt;
use std::rc::Rc;

use crate::error::{Error, Result};
use crate::primitives::merkle::Digest;

/// A message that can be broadcast: it has a canonical digest.
pub trait Digestible {
    fn digest(&self) -> Digest;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RbcMessage<M> {
    /// From the sender: the message itself.
    Send(Rc<M>),
    Echo(Digest),
    Ready(Digest),
    /// "Send me the message with this digest."
    Request(Digest),
    Reply(Rc<M>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recipient {
    All,
    One(usize),
}

/// What a party does after receiving a message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RbcOutput<M> {
    pub send: Vec<(Recipient, RbcMessage<M>)>,
    /// The message, the first (and only) time it is delivered.
    pub delivered: Option<Rc<M>>,
}

impl<M> Default for RbcOutput<M> {
    fn default() -> Self {
        RbcOutput { send: Vec::new(), delivered: None }
    }
}

/// Echo needed to send Ready: ceil((n+t+1)/2). With n = 3t+1 it is 2t+1;
/// with n = 16, t = 3 it is 10.
pub fn echo_threshold(n: usize, t: usize) -> usize {
    (n + t + 2) / 2
}

/// State of one party in one broadcast.
#[derive(Clone)]
pub struct RbcState<M> {
    me: usize,
    n: usize,
    t: usize,
    sender: usize,
    /// The message from the sender (first Send only) and its digest.
    own: Option<(Digest, Rc<M>)>,
    /// The message obtained with Request/Reply.
    fetched: Option<(Digest, Rc<M>)>,
    /// First Echo and first Ready of each party.
    echoes: Vec<Option<Digest>>,
    readies: Vec<Option<Digest>>,
    echo_sent: bool,
    ready_sent: bool,
    /// Digest with 2t+1 Ready: the one to deliver.
    target: Option<Digest>,
    delivered: bool,
    requested: Vec<bool>,
    requests_sent: usize,
    answered: Vec<bool>,
}

impl<M> fmt::Debug for RbcState<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RbcState")
            .field("me", &self.me)
            .field("sender", &self.sender)
            .field("echo_sent", &self.echo_sent)
            .field("ready_sent", &self.ready_sent)
            .field("delivered", &self.delivered)
            .finish_non_exhaustive()
    }
}

impl<M: Digestible> RbcState<M> {
    /// Party `me` (0-based) in a broadcast from `sender`. Needs n >= 3t+1.
    pub fn new(me: usize, n: usize, t: usize, sender: usize) -> Result<Self> {
        if me >= n || sender >= n {
            return Err(Error::InvalidArgument("Broadcast error: party index out of range."));
        }
        if n < 3 * t + 1 {
            return Err(Error::InvalidArgument("Broadcast error: Bracha needs n >= 3t+1."));
        }
        Ok(RbcState {
            me,
            n,
            t,
            sender,
            own: None,
            fetched: None,
            echoes: vec![None; n],
            readies: vec![None; n],
            echo_sent: false,
            ready_sent: false,
            target: None,
            delivered: false,
            requested: vec![false; n],
            requests_sent: 0,
            answered: vec![false; n],
        })
    }

    /// The digest delivered, if any.
    pub fn delivered_digest(&self) -> Option<Digest> {
        if self.delivered { self.target } else { None }
    }

    pub fn ready_sent(&self) -> bool {
        self.ready_sent
    }

    /// Requests sent (only if the message was missing).
    pub fn requests_sent(&self) -> usize {
        self.requests_sent
    }

    /// Message from `from` (given by the authenticated channel).
    pub fn receive(&mut self, from: usize, msg: RbcMessage<M>) -> RbcOutput<M> {
        let mut out = RbcOutput::default();
        if from >= self.n {
            return out;
        }
        match msg {
            RbcMessage::Send(m) => {
                if from == self.sender && self.own.is_none() {
                    let h = m.digest();
                    self.own = Some((h, m));
                    if !self.echo_sent {
                        // Echo only of a message it holds: so it can answer a Request.
                        self.echo_sent = true;
                        out.send.push((Recipient::All, RbcMessage::Echo(h)));
                    }
                }
            }
            RbcMessage::Echo(h) => {
                if self.echoes[from].is_none() {
                    self.echoes[from] = Some(h);
                    if count(&self.echoes, &h) >= echo_threshold(self.n, self.t) {
                        self.send_ready(h, &mut out);
                    }
                }
            }
            RbcMessage::Ready(h) => {
                if self.readies[from].is_none() {
                    self.readies[from] = Some(h);
                    let c = count(&self.readies, &h);
                    if c > self.t {
                        self.send_ready(h, &mut out);
                    }
                    if c > 2 * self.t && self.target.is_none() {
                        self.target = Some(h);
                    }
                }
            }
            RbcMessage::Request(h) => {
                if !self.answered[from]
                    && let Some(m) = self.message_with(&h)
                {
                    self.answered[from] = true;
                    out.send.push((Recipient::One(from), RbcMessage::Reply(m)));
                }
            }
            RbcMessage::Reply(m) => {
                if self.requested[from]
                    && self.fetched.is_none()
                    && let Some(h) = self.target
                    && m.digest() == h
                {
                    self.fetched = Some((h, m));
                }
            }
        }
        self.request_if_missing(&mut out);
        self.try_deliver(&mut out);
        out
    }

    fn send_ready(&mut self, h: Digest, out: &mut RbcOutput<M>) {
        if !self.ready_sent {
            self.ready_sent = true;
            out.send.push((Recipient::All, RbcMessage::Ready(h)));
        }
    }

    fn message_with(&self, h: &Digest) -> Option<Rc<M>> {
        [&self.own, &self.fetched].into_iter().flatten().find(|(d, _)| d == h).map(|(_, m)| Rc::clone(m))
    }

    /// 2t+1 Ready for a digest whose message it lacks: asks t+1 parties
    /// that sent Echo of it (they arrive one by one, so this runs again on
    /// each message until t+1 requests are out).
    fn request_if_missing(&mut self, out: &mut RbcOutput<M>) {
        let Some(h) = self.target else { return };
        if self.message_with(&h).is_some() {
            return;
        }
        for j in 0..self.n {
            if self.requests_sent > self.t {
                break;
            }
            if j != self.me && !self.requested[j] && self.echoes[j] == Some(h) {
                self.requested[j] = true;
                self.requests_sent += 1;
                out.send.push((Recipient::One(j), RbcMessage::Request(h)));
            }
        }
    }

    fn try_deliver(&mut self, out: &mut RbcOutput<M>) {
        if self.delivered {
            return;
        }
        if let Some(h) = self.target
            && let Some(m) = self.message_with(&h)
        {
            self.delivered = true;
            out.delivered = Some(m);
        }
    }
}

fn count(votes: &[Option<Digest>], h: &Digest) -> usize {
    votes.iter().filter(|v| v.as_ref() == Some(h)).count()
}

#[cfg(test)]
mod tests {
    use super::*;

    const N: usize = 16;
    const T: usize = 3;

    #[derive(Debug, PartialEq, Eq)]
    struct Msg(u8);

    impl Digestible for Msg {
        fn digest(&self) -> Digest {
            [self.0; 32]
        }
    }

    fn state() -> RbcState<Msg> {
        RbcState::new(9, N, T, 0).unwrap()
    }

    fn readies(out: &RbcOutput<Msg>) -> usize {
        out.send.iter().filter(|(_, m)| matches!(m, RbcMessage::Ready(_))).count()
    }

    #[test]
    fn echo_only_on_the_senders_message() {
        let mut s = state();
        assert!(s.receive(3, RbcMessage::Send(Rc::new(Msg(1)))).send.is_empty(), "Send from a non-sender");
        let out = s.receive(0, RbcMessage::Send(Rc::new(Msg(1))));
        assert_eq!(out.send, vec![(Recipient::All, RbcMessage::Echo([1; 32]))]);
        assert!(s.receive(0, RbcMessage::Send(Rc::new(Msg(2)))).send.is_empty(), "only the first Send");
    }

    #[test]
    fn thresholds() {
        let mut s = state();
        let e = echo_threshold(N, T);
        assert_eq!(e, 10);
        for j in 0..e - 1 {
            assert_eq!(readies(&s.receive(j, RbcMessage::Echo([1; 32]))), 0);
        }
        assert_eq!(readies(&s.receive(0, RbcMessage::Echo([1; 32]))), 0, "a repeated Echo does not count");
        assert_eq!(readies(&s.receive(e - 1, RbcMessage::Echo([1; 32]))), 1, "Ready at the threshold");

        let mut s = state();
        for j in 0..T {
            assert_eq!(readies(&s.receive(j, RbcMessage::Ready([1; 32]))), 0);
        }
        assert_eq!(readies(&s.receive(T, RbcMessage::Ready([1; 32]))), 1, "amplification at t+1");
    }

    #[test]
    fn fetches_a_missing_message() {
        let mut s = state();
        for j in 1..=2 * T + 1 {
            s.receive(j, RbcMessage::Echo([7; 32]));
        }
        let mut requests = Vec::new();
        for j in 1..=2 * T + 1 {
            let out = s.receive(j, RbcMessage::Ready([7; 32]));
            requests.extend(out.send.into_iter().filter(|(_, m)| matches!(m, RbcMessage::Request(_))));
        }
        assert_eq!(requests.len(), T + 1, "t+1 requests, to Echo senders");
        assert!(s.delivered_digest().is_none());
        let out = s.receive(12, RbcMessage::Reply(Rc::new(Msg(7))));
        assert!(out.delivered.is_none(), "an unsolicited Reply is ignored");
        let out = s.receive(1, RbcMessage::Reply(Rc::new(Msg(8))));
        assert!(out.delivered.is_none(), "a Reply with another digest is ignored");
        let out = s.receive(2, RbcMessage::Reply(Rc::new(Msg(7))));
        assert_eq!(out.delivered, Some(Rc::new(Msg(7))));
        assert_eq!(s.delivered_digest(), Some([7; 32]));
    }

    #[test]
    fn answers_requests_once_and_only_with_the_right_digest() {
        let mut s = state();
        s.receive(0, RbcMessage::Send(Rc::new(Msg(1))));
        assert!(s.receive(4, RbcMessage::Request([2; 32])).send.is_empty());
        assert_eq!(s.receive(4, RbcMessage::Request([1; 32])).send.len(), 1);
        assert!(s.receive(4, RbcMessage::Request([1; 32])).send.is_empty(), "once per party");
    }
}

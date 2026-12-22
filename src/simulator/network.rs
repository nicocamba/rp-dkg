//! The network: a bag of pending messages and timers, and a virtual clock.
//!
//! In each step the scheduler picks one message, the receiver reacts and what
//! it sends goes back into the bag. A run ends when the bag is empty: the
//! scheduler may delay a message as long as it wants, but in the end every
//! message is delivered, which is what the asynchronous model guarantees
//! between honest parties.
//!
//! Change 17 adds time. Every message records when it was sent, and the
//! consensus asks for timers ("wake me up in τ"). A timer is an event in the
//! same bag. Untimed schedulers (`Fifo`, `Random`...) fire a timer only when
//! no message is pending (timeouts are long), unless they take control of
//! the timers; the timed scheduler (`PartialSync`) gives every event its
//! arrival time and always delivers the earliest one.

use std::collections::BTreeMap;
use std::fmt;
use std::rc::Rc;

use super::links::Frame;
use super::scheduler::Scheduler;
use crate::primitives::merkle::{Digest, MerklePath};
use crate::protocol::agreement::{Message as ConsensusMessage, Timer, UacMessage};
use crate::protocol::avss::deal::{BroadcastMessage, PrivateMessage, ProximityProof};
use crate::protocol::avss::getshare::EchoMessage;
use crate::protocol::dkg::{DealerSet, dealer_set_bytes};
use crate::wire::Body;

/// Sender of the agreement messages (the ideal agreement is not a party).
pub const ORACLE: usize = usize::MAX;

/// Bytes of a field element (p has 128 bits) and of a SHA-256 digest.
const FIELD_BYTES: usize = 16;
const DIGEST_BYTES: usize = 32;

/// Content of a message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Payload {
    /// Public part of the Deal, from the Dealer. With ideal broadcast it is
    /// delivered as it is; with Bracha (change 16) it is the Send of the
    /// broadcast. The `Rc` is shared, not copied.
    PublicDeal(Rc<BroadcastMessage>),
    /// Private row of the receiver, on the Dealer's private channel.
    PrivateRow(PrivateMessage),
    Echo(EchoMessage),
    Ready,
    /// Output of the (for now ideal) agreement: the list Q of Dealers, 0-based.
    Agreement(Rc<Vec<usize>>),
    /// Bracha broadcast of the public Deal (change 16): Echo and Ready carry
    /// its digest; a party that lacks the message asks for it.
    BcEcho(Digest),
    BcReady(Digest),
    BcRequest(Digest),
    BcReply(Rc<BroadcastMessage>),
    /// Consensus on Q (change 17).
    Consensus(ConsensusMessage<DealerSet>),
    /// A timer of the receiver's consensus (sender = receiver). Not a message:
    /// it is not counted in the traffic.
    Timer(TimerEvent),
}

/// A timer in the bag: when it fires and which one it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimerEvent {
    pub fire_at: u64,
    pub timer: Timer,
}

/// Type of a message, for the counters and the schedulers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MessageKind {
    PublicDeal,
    PrivateRow,
    Echo,
    Ready,
    Agreement,
    BcEcho,
    BcReady,
    BcRequest,
    BcReply,
    Propose,
    Vote,
    Cand,
    Adopt,
    Commit,
    Active,
    Decided,
    Timer,
}

impl MessageKind {
    pub const ALL: [MessageKind; 17] = [
        MessageKind::PublicDeal,
        MessageKind::PrivateRow,
        MessageKind::Echo,
        MessageKind::Ready,
        MessageKind::Agreement,
        MessageKind::BcEcho,
        MessageKind::BcReady,
        MessageKind::BcRequest,
        MessageKind::BcReply,
        MessageKind::Propose,
        MessageKind::Vote,
        MessageKind::Cand,
        MessageKind::Adopt,
        MessageKind::Commit,
        MessageKind::Active,
        MessageKind::Decided,
        MessageKind::Timer,
    ];

    /// The consensus messages.
    pub const CONSENSUS: [MessageKind; 7] = [
        MessageKind::Propose,
        MessageKind::Vote,
        MessageKind::Cand,
        MessageKind::Adopt,
        MessageKind::Commit,
        MessageKind::Active,
        MessageKind::Decided,
    ];

    pub fn name(self) -> &'static str {
        match self {
            MessageKind::PublicDeal => "public Deal",
            MessageKind::PrivateRow => "private row",
            MessageKind::Echo => "Echo",
            MessageKind::Ready => "Ready",
            MessageKind::Agreement => "agreement",
            MessageKind::BcEcho => "broadcast Echo",
            MessageKind::BcReady => "broadcast Ready",
            MessageKind::BcRequest => "broadcast request",
            MessageKind::BcReply => "broadcast reply",
            MessageKind::Propose => "consensus Propose",
            MessageKind::Vote => "consensus Vote",
            MessageKind::Cand => "consensus Cand",
            MessageKind::Adopt => "consensus Adopt",
            MessageKind::Commit => "consensus Commit",
            MessageKind::Active => "consensus Active",
            MessageKind::Decided => "consensus Decided",
            MessageKind::Timer => "timer",
        }
    }
}

impl Payload {
    pub fn kind(&self) -> MessageKind {
        match self {
            Payload::PublicDeal(_) => MessageKind::PublicDeal,
            Payload::PrivateRow(_) => MessageKind::PrivateRow,
            Payload::Echo(_) => MessageKind::Echo,
            Payload::Ready => MessageKind::Ready,
            Payload::Agreement(_) => MessageKind::Agreement,
            Payload::BcEcho(_) => MessageKind::BcEcho,
            Payload::BcReady(_) => MessageKind::BcReady,
            Payload::BcRequest(_) => MessageKind::BcRequest,
            Payload::BcReply(_) => MessageKind::BcReply,
            Payload::Consensus(m) => match m {
                ConsensusMessage::Propose { .. } => MessageKind::Propose,
                ConsensusMessage::Uac { msg: UacMessage::Vote(_), .. } => MessageKind::Vote,
                ConsensusMessage::Uac { msg: UacMessage::Cand(_), .. } => MessageKind::Cand,
                ConsensusMessage::Uac { msg: UacMessage::Adopt(_), .. } => MessageKind::Adopt,
                ConsensusMessage::Uac { msg: UacMessage::Commit(_), .. } => MessageKind::Commit,
                ConsensusMessage::Active { .. } => MessageKind::Active,
                ConsensusMessage::Decided(_) => MessageKind::Decided,
            },
            Payload::Timer(_) => MessageKind::Timer,
        }
    }

    pub fn is_timer(&self) -> bool {
        matches!(self, Payload::Timer(_))
    }

    /// What a party puts on the wire (change 20). `None` for the oracle's
    /// output and the timers, which never travel between parties.
    pub fn to_body(&self) -> Option<Body> {
        Some(match self {
            Payload::PublicDeal(b) => Body::PublicDeal(Rc::clone(b)),
            Payload::PrivateRow(r) => Body::PrivateRow(r.clone()),
            Payload::Echo(e) => Body::Echo(e.clone()),
            Payload::Ready => Body::Ready,
            Payload::BcEcho(h) => Body::BcEcho(*h),
            Payload::BcReady(h) => Body::BcReady(*h),
            Payload::BcRequest(h) => Body::BcRequest(*h),
            Payload::BcReply(b) => Body::BcReply(Rc::clone(b)),
            Payload::Consensus(m) => Body::Consensus(m.clone()),
            Payload::Agreement(_) | Payload::Timer(_) => return None,
        })
    }

    /// The same as [`Payload::to_body`], without copying (change 23).
    pub fn into_body(self) -> Option<Body> {
        Some(match self {
            Payload::PublicDeal(b) => Body::PublicDeal(b),
            Payload::PrivateRow(r) => Body::PrivateRow(r),
            Payload::Echo(e) => Body::Echo(e),
            Payload::Ready => Body::Ready,
            Payload::BcEcho(h) => Body::BcEcho(h),
            Payload::BcReady(h) => Body::BcReady(h),
            Payload::BcRequest(h) => Body::BcRequest(h),
            Payload::BcReply(b) => Body::BcReply(b),
            Payload::Consensus(m) => Body::Consensus(m),
            Payload::Agreement(_) | Payload::Timer(_) => return None,
        })
    }

    pub fn from_body(body: Body) -> Self {
        match body {
            Body::PublicDeal(b) => Payload::PublicDeal(b),
            Body::PrivateRow(r) => Payload::PrivateRow(r),
            Body::Echo(e) => Payload::Echo(e),
            Body::Ready => Payload::Ready,
            Body::BcEcho(h) => Payload::BcEcho(h),
            Body::BcReady(h) => Payload::BcReady(h),
            Body::BcRequest(h) => Payload::BcRequest(h),
            Body::BcReply(b) => Payload::BcReply(b),
            Body::Consensus(m) => Payload::Consensus(m),
        }
    }

    /// Size of the content: 16 bytes per field element, 32 per digest, and
    /// one 16-bit index per Dealer of Q (oracle). A consensus message: 4
    /// bytes of view, 1 of type, and Q as one bit per party (`n`). Headers
    /// (sender, session...) are not counted.
    pub fn wire_bytes(&self, n: usize) -> usize {
        match self {
            Payload::PublicDeal(b) => broadcast_bytes(b),
            Payload::PrivateRow(row) => (row.a_i.len() + row.b_i.len()) * FIELD_BYTES,
            Payload::Echo(e) => {
                2 * FIELD_BYTES
                    + path_bytes(&e.path_phi)
                    + path_bytes(&e.path_r)
                    + e.path_psi.as_ref().map_or(0, path_bytes)
            }
            Payload::Ready => 0,
            Payload::Agreement(q) => 2 * q.len(),
            Payload::BcEcho(_) | Payload::BcReady(_) | Payload::BcRequest(_) => DIGEST_BYTES,
            Payload::BcReply(b) => broadcast_bytes(b),
            Payload::Consensus(m) => {
                let q = dealer_set_bytes(n);
                match m {
                    ConsensusMessage::Decided(_) => 1 + q,
                    ConsensusMessage::Active { .. } => 5,
                    ConsensusMessage::Uac { msg: UacMessage::Cand(None) | UacMessage::Adopt(None), .. } => 5,
                    _ => 5 + q,
                }
            }
            Payload::Timer(_) => 0,
        }
    }
}

fn path_bytes(p: &MerklePath) -> usize {
    p.siblings.len() * DIGEST_BYTES
}

fn broadcast_bytes(b: &BroadcastMessage) -> usize {
    let commitments = (b.c_phi_y.len() + b.c_r_y.len()) * DIGEST_BYTES;
    let proof = match &b.proof {
        ProximityProof::Exact { psi } => psi.coeffs_x().iter().map(Vec::len).sum::<usize>() * FIELD_BYTES,
        ProximityProof::Fri { c_psi_y, pi } => {
            let layer0: usize =
                pi.layer0.values().map(|o| 4 * FIELD_BYTES + o.paths.iter().map(path_bytes).sum::<usize>()).sum();
            let layers: usize =
                pi.layers.iter().flat_map(|l| l.values()).map(|o| 4 * FIELD_BYTES + path_bytes(&o.path)).sum();
            (c_psi_y.len() + pi.layer_roots.len()) * DIGEST_BYTES + FIELD_BYTES + layer0 + layers
        }
    };
    commitments + proof
}

/// A message in the network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    /// Sending order (unique, increasing). The network sets it when the
    /// message is sent; the value given to [`Envelope::new`] does not matter.
    pub seq: u64,
    /// Virtual time when it was sent (set by the network).
    pub sent_at: u64,
    /// Sender (0-based), or [`ORACLE`]. The receiver trusts it: the channels
    /// are authenticated.
    pub from: usize,
    pub to: usize,
    /// AVSS instance = index of its Dealer (0-based).
    pub instance: usize,
    /// What the message says. With sealed links (change 20) the receiver
    /// does not use it: it acts on what it opens from `frame`. The scheduler
    /// still sees its type (a network observer sees the sizes).
    pub payload: Payload,
    /// The bytes on the network (change 20), `None` without links.
    pub frame: Option<Rc<Frame>>,
}

impl Envelope {
    pub fn new(from: usize, to: usize, instance: usize, payload: Payload) -> Self {
        Envelope { seq: 0, sent_at: 0, from, to, instance, payload, frame: None }
    }
}

/// Messages and bytes of one type.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KindTraffic {
    pub messages: usize,
    pub bytes: usize,
}

/// Delivered messages and bytes, by type.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Traffic {
    per_kind: BTreeMap<MessageKind, KindTraffic>,
}

impl Traffic {
    pub fn get(&self, kind: MessageKind) -> KindTraffic {
        self.per_kind.get(&kind).copied().unwrap_or_default()
    }

    pub fn total(&self) -> KindTraffic {
        self.per_kind.values().fold(KindTraffic::default(), |a, k| KindTraffic {
            messages: a.messages + k.messages,
            bytes: a.bytes + k.bytes,
        })
    }

    fn record(&mut self, e: &Envelope, n: usize) {
        let k = self.per_kind.entry(e.payload.kind()).or_default();
        k.messages += 1;
        k.bytes += e.frame.as_ref().map_or_else(|| e.payload.wire_bytes(n), |f| f.wire_bytes());
    }

    /// Messages and bytes of the consensus.
    pub fn consensus(&self) -> KindTraffic {
        MessageKind::CONSENSUS.iter().fold(KindTraffic::default(), |a, &k| {
            let t = self.get(k);
            KindTraffic { messages: a.messages + t.messages, bytes: a.bytes + t.bytes }
        })
    }
}

impl fmt::Display for Traffic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let parts: Vec<String> = MessageKind::ALL
            .iter()
            .filter_map(|&k| {
                let t = self.get(k);
                (t.messages != 0).then(|| format!("{} {} ({} B)", t.messages, k.name(), t.bytes))
            })
            .collect();
        write!(f, "{}", parts.join(", "))
    }
}

/// What a scheduler sees: the pending messages, in no particular order
/// (the sending order is in `seq`).
#[derive(Clone, Copy, Debug)]
pub struct Pending<'n> {
    slots: &'n [Option<Envelope>],
    live: &'n [u64],
}

impl<'n> Pending<'n> {
    pub fn len(&self) -> usize {
        self.live.len()
    }

    pub fn is_empty(&self) -> bool {
        self.live.is_empty()
    }

    /// Sending order of the k-th pending message.
    pub fn seq(&self, k: usize) -> u64 {
        self.live[k]
    }

    pub fn get(&self, k: usize) -> &'n Envelope {
        self.slots[self.live[k] as usize].as_ref().expect("a pending message is stored")
    }

    pub fn iter(&self) -> impl Iterator<Item = &'n Envelope> + '_ {
        (0..self.len()).map(|k| self.get(k))
    }

    /// The same view restricted to the messages with these `seq` (for
    /// schedulers that delegate on a subset, such as `Slow`).
    pub fn restricted<'a>(&self, seqs: &'a [u64]) -> Pending<'a>
    where
        'n: 'a,
    {
        Pending { slots: self.slots, live: seqs }
    }
}

/// The bag of pending messages and timers. Each one is stored at the
/// position of its `seq`; `live` lists the messages not yet delivered and
/// `timers` the timers not yet fired.
#[derive(Debug, Default)]
pub struct Network {
    /// Parties (for the size of Q on the wire).
    n: usize,
    slots: Vec<Option<Envelope>>,
    live: Vec<u64>,
    timers: Vec<u64>,
    delivered: usize,
    fired: usize,
    now: u64,
    traffic: Traffic,
}

impl Network {
    pub fn new(n: usize) -> Self {
        Network { n, ..Network::default() }
    }

    pub fn send(&mut self, mut e: Envelope) {
        let seq = self.slots.len() as u64;
        e.seq = seq;
        e.sent_at = self.now;
        let timer = e.payload.is_timer();
        self.slots.push(Some(e));
        if timer { self.timers.push(seq) } else { self.live.push(seq) }
    }

    /// Party `party` asks to be woken up in `duration`.
    pub fn set_timer(&mut self, party: usize, timer: Timer, duration: u64) {
        let fire_at = self.now + duration;
        self.send(Envelope::new(party, party, 0, Payload::Timer(TimerEvent { fire_at, timer })));
    }

    /// Virtual time: the arrival time of the last delivered event.
    pub fn now(&self) -> u64 {
        self.now
    }

    /// Timers fired so far.
    pub fn timers_fired(&self) -> usize {
        self.fired
    }

    /// Messages (not timers) still pending.
    pub fn messages_pending(&self) -> usize {
        self.live.len()
    }

    pub fn pending(&self) -> Pending<'_> {
        Pending { slots: &self.slots, live: &self.live }
    }

    /// No message and no timer left.
    pub fn is_empty(&self) -> bool {
        self.live.is_empty() && self.timers.is_empty()
    }

    /// Messages delivered so far (timers not included).
    pub fn delivered(&self) -> usize {
        self.delivered
    }

    pub fn traffic(&self) -> &Traffic {
        &self.traffic
    }

    /// Takes out the event the scheduler chooses (`None` if the bag is empty)
    /// and moves the clock to its arrival time.
    pub fn deliver_next(&mut self, scheduler: &mut dyn Scheduler) -> Option<Envelope> {
        let seq = if scheduler.controls_timers() {
            let all: Vec<u64> = self.live.iter().chain(&self.timers).copied().collect();
            if all.is_empty() {
                return None;
            }
            let k = scheduler.pick(&Pending { slots: &self.slots, live: &all });
            assert!(k < all.len(), "the scheduler picked an event that does not exist");
            if k < self.live.len() { self.live.swap_remove(k) } else { self.timers.swap_remove(k - self.live.len()) }
        } else if !self.live.is_empty() {
            let k = scheduler.pick(&self.pending());
            assert!(k < self.live.len(), "the scheduler picked a message that does not exist");
            // The position in `live` carries no meaning: the order is in `seq`.
            self.live.swap_remove(k)
        } else {
            // Only timers left: the earliest fires.
            let (k, _) =
                self.timers.iter().enumerate().min_by_key(|&(_, &s)| (fire_time(&self.slots[s as usize]), s))?;
            self.timers.swap_remove(k)
        };
        let e = self.slots[seq as usize].take().expect("a pending event is stored");
        let at = match &e.payload {
            Payload::Timer(t) => t.fire_at,
            _ => scheduler.arrival_time(&e),
        };
        self.now = self.now.max(at);
        if e.payload.is_timer() {
            self.fired += 1;
        } else {
            self.delivered += 1;
            self.traffic.record(&e, self.n);
        }
        Some(e)
    }
}

fn fire_time(e: &Option<Envelope>) -> u64 {
    match e {
        Some(Envelope { payload: Payload::Timer(t), .. }) => t.fire_at,
        _ => u64::MAX,
    }
}

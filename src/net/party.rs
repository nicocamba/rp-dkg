//! A party on a real network (change 24): the [`Node`] plus its own end of
//! every channel, the greetings and the sealing. Bytes in, bytes out.
//!
//! Like the node, a `Party` does no input/output: the transport hands it
//! the packets that arrive (with the party the connection claims to come
//! from) and the time, and sends what it returns. Everything that decides
//! who is who is here, where it can be tested without sockets; the
//! transport ([`super::tcp`]) only moves bytes.
//!
//! - **Greetings.** The party with the lower index greets (it is the one
//!   that dials). A greeting that gets no answer is retried. A `Hello`
//!   never touches an established channel: the new channel replaces the
//!   old one only when the greeting completes (so a forged `Hello` cannot
//!   cut a pair off). At most [`Limits::pending_responders`] half-open
//!   greetings per peer, and at most one `Answer` per peer every
//!   [`Limits::hello_interval`].
//! - **Tagged greetings** (change 27). `Hello` and `Answer` carry a tag
//!   made with the pair key ([`PairKeys`]), over the packet, the session,
//!   the DKG number and both indices ([`GreetingStep`]); the tag is checked
//!   before anything else. A copy of a `Hello` under way gets the same
//!   `Answer`; a recording of one whose greeting is over is dropped. A forged
//!   one costs one MAC and changes nothing: it cannot use up the turn of
//!   the party it claims to be (finding N14), nor make the initiator open
//!   HQC ciphertexts (N16). Only the two parties of a pair can tag.
//! - **Checking the channel** (change 25). A channel kept from an earlier
//!   DKG may be dead: the peer restarted and lost its keys. So in every DKG
//!   a channel is used only once it is *confirmed*: a `Ping` or a message
//!   sealed for this DKG has opened. The lower index sends the first `Ping`
//!   and the other answers with its own. Without an answer within
//!   [`Limits::handshake_retry`], the lower index greets again; the old
//!   channel stays until the new greeting completes, and if it answers
//!   after all, the greeting is dropped.
//! - **Forward secrecy between DKGs** (change 25). A channel is at the epoch
//!   of its DKG ([`PartyConfig::number`]) and ratchets when the DKG ends
//!   ([`Party::into_channels`]): the keys of a DKG are erased with it. A
//!   party that missed some DKGs ratchets as many times as it takes.
//! - **Sealing.** Every protocol message to another party is encoded,
//!   sealed with the channel and kept while the peer may still need it (the
//!   consensus repeats its messages: one copy of each, of the last two
//!   views), to send it again on a new connection ([`Party::resend`]). The
//!   receiver drops the copies it already has (replay filter). Messages
//!   produced before the channel is confirmed wait for it unsealed: sealed
//!   with a dead key they would be lost.
//! - **Authenticity of a connection.** [`Delivery::authentic`] says whether
//!   the packet just read proves who sent it (a sealed message or a `Ping`
//!   that opens, or a greeting step that completes). The transport only
//!   trusts a connection after that. [`Delivery::vouched`] is weaker: the
//!   packet comes from someone holding the keys of the pair (it may be a
//!   copy); the transport closes a new connection whose first packet is not
//!   vouched (change 27).
//! - **Sending again** (change 27). A new authenticated connection gets
//!   everything sealed for that peer in this DKG, but at most once every
//!   [`Limits::resend_interval`]: a corrupt peer that reconnects in a loop
//!   gets one `Ping` per connection, and the rest when the interval ends
//!   (finding N18). Nothing is dropped, only delayed.

use std::collections::{BTreeMap, VecDeque};

use rand::SeedableRng;
use rand::rngs::StdRng;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::packet::{Packet, body_kind};
use crate::channel::pairkey::MAC_BYTES;
use crate::channel::{ChannelError, Initiator};
use crate::channel::{Identity, PairKeys, PublicKey, Responder, SecureChannel};
use crate::primitives::field::{F, random_element};
use crate::protocol::agreement::{Message, Timer, Timing};
use crate::protocol::avss::deal::{AvssSessionContext, ProximityMode, run_deal};
use crate::protocol::dkg::global_share;
use crate::protocol::node::{Action, BroadcastMode, Node, Reaction};
use crate::wire::header::SESSION_BYTES;
use crate::wire::{Body, Header, WireParams, decode, encode};

/// Bounds on what a stranger can make the party do (time in the units of
/// `now`, milliseconds on the TCP transport).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Least time between two `Answer`s to the same peer (each costs one
    /// decapsulation and two encapsulations of HQC).
    pub hello_interval: u64,
    /// Half-open greetings kept per peer (the oldest goes first).
    pub pending_responders: usize,
    /// A greeting or a `Ping` without answer: greet again after this time.
    /// It must be longer than the round trip of the network.
    pub handshake_retry: u64,
    /// Least time between two complete sendings again to the same peer on
    /// a new connection (change 27). An honest peer does not reconnect
    /// faster than it redials, so it never waits for it.
    pub resend_interval: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { hello_interval: 500, pending_responders: 2, handshake_retry: 1000, resend_interval: 1000 }
    }
}

/// What a party needs to know before the DKG.
#[derive(Clone, Debug)]
pub struct PartyConfig {
    pub me: usize,
    pub n: usize,
    pub t: usize,
    pub mode: ProximityMode,
    pub broadcast: BroadcastMode,
    pub timing: Timing,
    /// The same for every party of this DKG, agreed beforehand (for
    /// example, the mission and the number of the DKG).
    pub session_id: Vec<u8>,
    /// Which DKG of the mission this is (1, 2, 3...), the same for every
    /// party: the channels are ratcheted up to it.
    pub number: u64,
    pub limits: Limits,
}

/// How the transport must send a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    /// On the connection the packet being handled came from (greeting replies).
    Reply,
    /// On the connection this party dialed to the receiver (a `Hello`).
    Dialed,
    /// On the receiver's authenticated connection; if there is none, it can
    /// be dropped: [`Party::resend`] gives it again later.
    Active,
}

/// A packet to send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outgoing {
    pub to: usize,
    pub bytes: Vec<u8>,
    pub route: Route,
}

/// What the party answers to one packet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Delivery {
    /// The packet proved who sent it.
    pub authentic: bool,
    /// The packet comes from someone with the keys of the pair: it is
    /// authentic, or a `Hello` or `Answer` with a valid tag (change 27).
    /// A copy of a tagged step is vouched too, so this does not make a
    /// connection trusted; it only lets a new connection stay.
    pub vouched: bool,
    pub out: Vec<Outgoing>,
}

/// Counters of everything the party refused (security study, change 24).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Refusals {
    /// Bytes that are not a packet.
    pub malformed_packet: usize,
    /// A greeting step from the wrong side (a `Hello` from a higher index...).
    pub wrong_role: usize,
    /// A `Hello` too soon after the last `Answer` to that peer.
    pub hello_rate: usize,
    /// A `Hello` or `Answer` whose tag is not the one of the pair key
    /// (change 27): dropped before any HQC work.
    pub bad_tag: usize,
    /// A tagged `Hello` already answered and no longer under way: a
    /// recording played back (change 27).
    pub replayed_hello: usize,
    /// An `Answer` or `Finish` that does not complete any greeting.
    pub bad_confirmation: usize,
    /// A sealed message that does not open (changed, or another key).
    pub tampered: usize,
    /// A sealed message already received.
    pub replayed: usize,
    /// It opened but is not a valid message.
    pub malformed_body: usize,
    /// A sealed message or a `Ping` from a peer with no channel.
    pub no_channel: usize,
}

/// A class of messages sent, as an observer of the network sees them (and
/// their type, which the observer does not see but may guess from the size).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SentRecord {
    pub to: usize,
    pub kind: &'static str,
    pub bytes: usize,
}

/// What tells a retransmission of the consensus from a new message: its view
/// (`None` for `Decided`) and the hash of its content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Repeatable {
    view: Option<u64>,
    id: [u8; 32],
}

impl Repeatable {
    fn of(body: &Body, plain: &[u8]) -> Option<Self> {
        let Body::Consensus(m) = body else { return None };
        let view = match m {
            Message::Propose { view, .. } | Message::Uac { view, .. } | Message::Active { view } => Some(*view),
            Message::Decided(_) => None,
        };
        Some(Repeatable { view, id: Sha256::digest(plain).into() })
    }
}

/// Keeps `item` in the list of what a peer may still need. The consensus
/// sends its messages again every ρ for as long as it takes: only one copy
/// is kept, and only of the last two views (the ones that have a live UAC,
/// §6 of the paper), so the list is bounded (change 25).
fn keep<T>(list: &mut Vec<T>, item: T, repeatable: impl Fn(&T) -> Option<Repeatable>) {
    if let Some(new) = repeatable(&item) {
        if list.iter().any(|x| repeatable(x) == Some(new)) {
            return;
        }
        if let Some(v) = new.view {
            list.retain(|x| repeatable(x).and_then(|r| r.view).is_none_or(|w| w + 1 >= v));
        }
    }
    list.push(item);
}

/// An encoded message, not sealed yet.
struct Unsealed {
    instance: Option<usize>,
    kind: &'static str,
    repeatable: Option<Repeatable>,
    plain: Zeroizing<Vec<u8>>,
}

/// A greeting this party answered and the peer has not finished.
struct HalfOpen {
    responder: Responder,
    /// SHA-256 of the `Hello` and the `Answer` it got: a repeated `Hello`
    /// gets the same `Answer`, with no HQC work.
    hello: [u8; 32],
    answer: Vec<u8>,
}

struct SealedPacket {
    kind: &'static str,
    repeatable: Option<Repeatable>,
    bytes: Vec<u8>,
}

#[derive(Default)]
struct Peer {
    channel: Option<SecureChannel>,
    /// The peer has shown in this DKG that it has the keys of `channel`.
    confirmed: bool,
    initiator: Option<Initiator>,
    hello: Vec<u8>,
    /// When this party last tried to reach the peer (`Hello` or `Ping`).
    tried_at: u64,
    responders: VecDeque<HalfOpen>,
    last_answer: Option<u64>,
    /// SHA-256 of the last [`ANSWERED_KEPT`] `Hello`s answered in this DKG.
    answered: VecDeque<[u8; 32]>,
    /// Messages produced before the channel was confirmed.
    waiting: Vec<Unsealed>,
    /// The packets sealed with `channel` in this DKG that the peer may still
    /// need (of the retransmissions, one copy).
    sent: Vec<SealedPacket>,
    /// When `sent` last went out again on a new connection, and when it is
    /// due again (a new connection came sooner than the interval).
    resent_at: Option<u64>,
    resend_due: Option<u64>,
}

/// How many answered `Hello`s a party remembers per peer and DKG, to drop
/// recordings of them (32 bytes each). The true peer makes a new `Hello`
/// only when a greeting fails, a few times per DKG at most; a recording of
/// an older one still gets one answer, once.
pub const ANSWERED_KEPT: usize = 8;

/// The context a greeting step is tagged in (change 27): the session, the
/// number of the DKG, the sender and the receiver, and for an `Answer` the
/// SHA-256 of the `Hello` it answers. A tag made for another session, DKG,
/// pair, direction or `Hello` does not verify. Public so that tests can
/// play a peer whose pair key was stolen.
#[derive(Clone, Copy, Debug)]
pub struct GreetingStep<'a> {
    pub session: [u8; SESSION_BYTES],
    pub number: u64,
    pub from: usize,
    pub to: usize,
    pub answers: &'a [u8],
}

impl GreetingStep<'_> {
    fn context(&self) -> [u8; 24] {
        let mut c = [0u8; 24];
        c[..8].copy_from_slice(&self.number.to_le_bytes());
        c[8..16].copy_from_slice(&(self.from as u64).to_le_bytes());
        c[16..].copy_from_slice(&(self.to as u64).to_le_bytes());
        c
    }

    /// The other end, for the keys of `keys`.
    fn peer(&self, keys: &PairKeys) -> usize {
        if keys.me() == self.from { self.to } else { self.from }
    }

    /// Writes the tag of an encoded `Hello` or `Answer` in its last bytes.
    pub fn sign(&self, keys: &PairKeys, packet: &mut [u8]) {
        let context = self.context();
        let parts = [&self.session[..], &context[..], Packet::tagged_part(packet), self.answers];
        let tag = keys.tag(self.peer(keys), &parts).expect("a pair key with every peer (checked in Party::new)");
        let end = packet.len() - MAC_BYTES;
        packet[end..].copy_from_slice(&tag);
    }

    /// Whether the last bytes of `packet` are its tag. Constant time.
    pub fn verify(&self, keys: &PairKeys, packet: &[u8]) -> bool {
        let context = self.context();
        let parts = [&self.session[..], &context[..], Packet::tagged_part(packet), self.answers];
        let tag = &packet[packet.len().saturating_sub(MAC_BYTES)..];
        keys.verify(self.peer(keys), &parts, tag)
    }
}

/// A party of the DKG on a real network.
pub struct Party {
    cfg: PartyConfig,
    node: Node,
    identity: Identity,
    keys: Vec<PublicKey>,
    pair_keys: PairKeys,
    session: [u8; SESSION_BYTES],
    peers: Vec<Peer>,
    timers: Vec<(u64, Timer)>,
    rng: StdRng,
    now: u64,
    refused: Refusals,
    sent_log: BTreeMap<SentRecord, usize>,
}

impl std::fmt::Debug for Party {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the keys, the rng or the shares.
        f.debug_struct("Party")
            .field("me", &self.cfg.me)
            .field("channels", &self.channels_ready())
            .field("refused", &self.refused)
            .finish_non_exhaustive()
    }
}

/// The ping is sealed with this after the header: it can never be read as
/// a protocol message, nor a protocol message as a ping.
const PING_DOMAIN: &[u8] = b"ping";

impl Party {
    /// `keys[j]`: the long-term public key of party j (installed before
    /// launch); `identity`: this party's own pair; `pair_keys`: its key with
    /// every other party (installed too, change 27); `seed`: its randomness.
    pub fn new(
        cfg: PartyConfig,
        identity: Identity,
        keys: Vec<PublicKey>,
        pair_keys: PairKeys,
        seed: [u8; 32],
    ) -> crate::Result<Self> {
        if keys.len() != cfg.n || cfg.me >= cfg.n {
            return Err(crate::Error::InvalidArgument("one public key per party, and me < n"));
        }
        if keys[cfg.me] != identity.public_key() {
            return Err(crate::Error::InvalidArgument("the identity is not the one of party me"));
        }
        if pair_keys.me() != cfg.me || pair_keys.n() != cfg.n || !pair_keys.is_complete() {
            return Err(crate::Error::InvalidArgument("a pair key with every other party, for party me"));
        }
        let node = Node::new(cfg.me, cfg.n, cfg.t).with_broadcast(cfg.broadcast).with_consensus(cfg.timing)?;
        let session = crate::wire::header::session_of(&cfg.session_id);
        let peers = (0..cfg.n).map(|_| Peer::default()).collect();
        Ok(Party {
            node,
            identity,
            keys,
            pair_keys,
            session,
            peers,
            timers: Vec::new(),
            rng: StdRng::from_seed(seed),
            now: 0,
            refused: Refusals::default(),
            sent_log: BTreeMap::new(),
            cfg,
        })
    }

    /// Keeps the channels of an earlier DKG (decision of change 24: greet
    /// at start-up and every K DKGs), ratcheted up to this one. Call before
    /// [`Party::start`]; peers with a channel get a `Ping` instead of a
    /// greeting. A channel of a later DKG than this one is of no use: the
    /// pair greets.
    pub fn with_channels(mut self, channels: Vec<Option<SecureChannel>>) -> Self {
        let number = self.cfg.number;
        for (peer, channel) in self.peers.iter_mut().zip(channels) {
            peer.channel = channel.filter(|c| c.epoch() <= number).map(|mut c| {
                c.ratchet_to(number);
                c
            });
        }
        self
    }

    /// Ends the DKG and gives the channels for the next one (`None` for the
    /// party itself and for peers never greeted), already ratcheted: the
    /// keys that sealed this DKG no longer exist.
    pub fn into_channels(self) -> Vec<Option<SecureChannel>> {
        let next = self.cfg.number + 1;
        let mut channels: Vec<_> = self.peers.into_iter().map(|p| p.channel).collect();
        channels.iter_mut().flatten().for_each(|c| c.ratchet_to(next));
        channels
    }

    /// Starts the DKG: joins the AVSS of every Dealer, deals its own secret
    /// and calls every party with a higher index: with a `Ping` if there is
    /// a channel, with a greeting if not.
    pub fn start(&mut self, now: u64) -> crate::Result<Vec<Outgoing>> {
        self.now = now;
        let (me, n, t) = (self.cfg.me, self.cfg.n, self.cfg.t);
        for dealer in 0..n {
            let ctx = self.context(dealer);
            self.node.open_instance(&ctx)?;
        }
        let mut out = Vec::new();
        for j in me + 1..n {
            if self.peers[j].channel.is_some() {
                self.peers[j].tried_at = now;
                self.push_ping(j, Route::Dialed, &mut out);
            } else {
                self.greet(j, &mut out);
            }
        }
        let ctx = self.context(me);
        let deal = run_deal(random_element(&mut self.rng), n, t, &ctx, &mut self.rng)?;
        let reaction = self.node.send_deal(deal);
        self.carry_out(reaction, &mut out);
        Ok(out)
    }

    fn context(&self, dealer: usize) -> AvssSessionContext {
        AvssSessionContext { session_id: self.cfg.session_id.clone(), dealer_index: dealer, proximity: self.cfg.mode }
    }

    /// Sends a `Hello` to `j`. A greeting without answer sends the same one
    /// again: making another costs HQC work, and a party with many silent
    /// peers would spend its time on that (change 25). It also lets a late
    /// `Answer` to an earlier copy complete the greeting.
    fn greet(&mut self, j: usize, out: &mut Vec<Outgoing>) {
        if self.peers[j].initiator.is_none() {
            let (init, hello) = Initiator::start(&self.identity, self.cfg.me, j, &self.keys[j], &mut self.rng);
            let mut bytes = Packet::Hello { hello: Box::new(hello), mac: [0; MAC_BYTES] }.to_bytes();
            self.step(self.cfg.me, j, &[]).sign(&self.pair_keys, &mut bytes);
            self.peers[j].initiator = Some(init);
            self.peers[j].hello = bytes;
        }
        let peer = &mut self.peers[j];
        peer.tried_at = self.now;
        out.push(Outgoing { to: j, bytes: peer.hello.clone(), route: Route::Dialed });
    }

    /// The context of a greeting step of this DKG from `from` to `to`.
    fn step<'a>(&self, from: usize, to: usize, answers: &'a [u8]) -> GreetingStep<'a> {
        GreetingStep { session: self.session, number: self.cfg.number, from, to, answers }
    }

    fn push_ping(&mut self, j: usize, route: Route, out: &mut Vec<Outgoing>) {
        if let Some(bytes) = self.ping(j) {
            out.push(Outgoing { to: j, bytes, route });
        }
    }

    /// The `Hello` of the greeting under way with `j`, to send on a new
    /// connection (`None` if there is none).
    pub fn pending_hello(&self, j: usize) -> Option<Vec<u8>> {
        let peer = self.peers.get(j)?;
        (peer.initiator.is_some()).then(|| peer.hello.clone())
    }

    /// Timers and greetings that are due at `now`.
    pub fn poll(&mut self, now: u64) -> Vec<Outgoing> {
        self.now = self.now.max(now);
        let mut out = Vec::new();
        let me = self.cfg.me;
        for j in me + 1..self.cfg.n {
            let peer = &self.peers[j];
            if !peer.confirmed && self.now >= peer.tried_at + self.cfg.limits.handshake_retry {
                // The peer may have come up late (the Ping will do) or have
                // lost its keys (then only a greeting helps). The Ping goes
                // first: if the old channel is still good, the peer confirms
                // it before it answers the Hello, and no greeting is redone.
                // (On a new connection the transport writes the Hello first:
                // the first packet must vouch for this party.)
                self.push_ping(j, Route::Dialed, &mut out);
                self.greet(j, &mut out);
            }
        }
        for j in 0..self.cfg.n {
            if self.peers[j].resend_due.is_some_and(|at| at <= self.now) {
                self.peers[j].resend_due = None;
                self.peers[j].resent_at = Some(self.now);
                out.extend(self.resend(j).into_iter().map(|bytes| Outgoing { to: j, bytes, route: Route::Active }));
            }
        }
        while let Some(k) =
            (0..self.timers.len()).filter(|&k| self.timers[k].0 <= self.now).min_by_key(|&k| self.timers[k].0)
        {
            let (_, timer) = self.timers.swap_remove(k);
            let reaction = self.node.on_timer(timer);
            self.carry_out(reaction, &mut out);
        }
        out
    }

    /// When `poll` has something to do next (a timer or a greeting retry).
    pub fn next_deadline(&self) -> Option<u64> {
        let retry = (self.cfg.me + 1..self.cfg.n)
            .filter(|&j| !self.peers[j].confirmed)
            .map(|j| self.peers[j].tried_at + self.cfg.limits.handshake_retry);
        let resend = self.peers.iter().filter_map(|p| p.resend_due);
        self.timers.iter().map(|&(at, _)| at).chain(retry).chain(resend).min()
    }

    /// A packet from a connection that claims to come from `from`.
    pub fn on_packet(&mut self, from: usize, bytes: &[u8], now: u64) -> Delivery {
        self.now = self.now.max(now);
        let mut d = Delivery::default();
        if from >= self.cfg.n || from == self.cfg.me {
            self.refused.wrong_role += 1;
            return d;
        }
        let packet = match Packet::from_bytes(bytes, self.cfg.n) {
            Ok(p) => p,
            Err(_) => {
                self.refused.malformed_packet += 1;
                return d;
            }
        };
        let me = self.cfg.me;
        match packet {
            Packet::Hello { hello, .. } => {
                // Only a lower index greets this party.
                if from > me {
                    self.refused.wrong_role += 1;
                    return d;
                }
                // The tag first (change 27): without the pair key nothing
                // else happens, not even the turn of the peer is used.
                if !self.step(from, me, &[]).verify(&self.pair_keys, bytes) {
                    self.refused.bad_tag += 1;
                    return d;
                }
                // A copy (the Answer was lost, or takes longer than the retry
                // time) gets the same Answer, with no HQC work. It must not
                // start another greeting: the new one would push out the one
                // the peer is about to finish.
                let id: [u8; 32] = Sha256::digest(bytes).into();
                if let Some(h) = self.peers[from].responders.iter().find(|h| h.hello == id) {
                    d.vouched = true;
                    d.out.push(Outgoing { to: from, bytes: h.answer.clone(), route: Route::Reply });
                    return d;
                }
                // A Hello already answered whose greeting is over (finished,
                // or replaced by a newer Hello): the true peer never sends it
                // again, so it is a recording played back. Dropped for free,
                // so a recording cannot use up the turn of the peer.
                if self.peers[from].answered.contains(&id) {
                    self.refused.replayed_hello += 1;
                    return d;
                }
                d.vouched = true;
                // A new Hello can only come from the peer itself (it has the
                // key): the limit bounds what a corrupt peer can cost.
                let interval = self.cfg.limits.hello_interval;
                if self.peers[from].last_answer.is_some_and(|at| self.now < at + interval) {
                    self.refused.hello_rate += 1;
                    return d;
                }
                self.peers[from].last_answer = Some(self.now);
                let (responder, answer) =
                    Responder::answer(&self.identity, me, from, &self.keys[from], &hello, &mut self.rng);
                let mut answer = Packet::Answer { answer: Box::new(answer), mac: [0; MAC_BYTES] }.to_bytes();
                self.step(me, from, &id).sign(&self.pair_keys, &mut answer);
                let peer = &mut self.peers[from];
                if peer.responders.len() >= self.cfg.limits.pending_responders.max(1) {
                    peer.responders.pop_front();
                }
                if peer.answered.len() >= ANSWERED_KEPT {
                    peer.answered.pop_front();
                }
                peer.answered.push_back(id);
                peer.responders.push_back(HalfOpen { responder, hello: id, answer: answer.clone() });
                d.out.push(Outgoing { to: from, bytes: answer, route: Route::Reply });
            }
            Packet::Answer { answer, .. } => {
                if from < me {
                    self.refused.wrong_role += 1;
                    return d;
                }
                let Some(init) = self.peers[from].initiator.as_ref() else {
                    self.refused.bad_confirmation += 1;
                    return d;
                };
                // The tag before the two decapsulations (change 27, N16).
                let hello_id: [u8; 32] = Sha256::digest(&self.peers[from].hello).into();
                if !self.step(from, me, &hello_id).verify(&self.pair_keys, bytes) {
                    self.refused.bad_tag += 1;
                    return d;
                }
                d.vouched = true;
                match init.finish(&self.identity, &answer) {
                    Ok((channel, finish)) => {
                        self.peers[from].initiator = None;
                        d.authentic = true;
                        d.out.push(Outgoing {
                            to: from,
                            bytes: Packet::Finish(finish).to_bytes(),
                            route: Route::Reply,
                        });
                        self.install(from, channel, &mut d.out);
                    }
                    Err(_) => {
                        // A tagged Answer that does not complete the greeting
                        // comes from the peer itself (or a thief of the pair
                        // key), never from the network. Its greeting is
                        // dropped: the next try greets with a new Hello, so
                        // it costs two decapsulations per try at most, not
                        // per packet (change 27).
                        self.refused.bad_confirmation += 1;
                        self.peers[from].initiator = None;
                    }
                }
            }
            Packet::Finish(finish) => {
                if from > me {
                    self.refused.wrong_role += 1;
                    return d;
                }
                let peer = &mut self.peers[from];
                let Some(k) = peer.responders.iter().position(|h| h.responder.confirms(&finish)) else {
                    self.refused.bad_confirmation += 1;
                    return d;
                };
                let resp = peer.responders.remove(k).expect("position found").responder;
                peer.responders.clear();
                let channel = resp.finish(&finish).expect("it confirms");
                d.authentic = true;
                self.install(from, channel, &mut d.out);
            }
            Packet::Ping(sealed) => {
                let aad = self.ping_aad(from, me);
                if let Some(channel) = self.peers[from].channel.as_mut() {
                    match channel.open(&aad, &sealed) {
                        Ok(_) => {
                            d.authentic = true;
                            self.confirm(from, &mut d.out);
                        }
                        Err(e) => self.count(e),
                    }
                } else {
                    self.refused.no_channel += 1;
                }
            }
            Packet::Sealed { .. } => {
                // An honest peer seals nothing for this party before a Ping
                // of this party, so nothing sealed can come before the channel.
                if self.peers[from].channel.is_none() {
                    self.refused.no_channel += 1;
                    return d;
                }
                d.authentic = self.receive_sealed(from, packet, &mut d.out);
            }
        }
        d.vouched |= d.authentic;
        d
    }

    fn count(&mut self, e: ChannelError) {
        match e {
            ChannelError::Replayed => self.refused.replayed += 1,
            _ => self.refused.tampered += 1,
        }
    }

    fn ping_aad(&self, from: usize, to: usize) -> Vec<u8> {
        let mut aad = self.header(from, to, None).associated_data();
        aad.extend(PING_DOMAIN);
        aad
    }

    fn header(&self, from: usize, to: usize, instance: Option<usize>) -> Header {
        Header { session: self.session, from, to, instance }
    }

    fn params(&self, instance: Option<usize>) -> WireParams {
        // The consensus reads the same in both modes.
        let mode = if instance.is_some() { self.cfg.mode } else { ProximityMode::Exact };
        WireParams { n: self.cfg.n, t: self.cfg.t, mode }
    }

    /// Opens, decodes and hands a sealed packet to the node. `true` if it
    /// was authentic.
    fn receive_sealed(&mut self, from: usize, packet: Packet, out: &mut Vec<Outgoing>) -> bool {
        let Packet::Sealed { instance, sealed } = packet else { return false };
        let aad = self.header(from, self.cfg.me, instance).associated_data();
        let Some(channel) = self.peers[from].channel.as_mut() else { return false };
        let bytes = match channel.open(&aad, &sealed) {
            Ok(b) => Zeroizing::new(b),
            Err(e) => {
                self.count(e);
                return false;
            }
        };
        self.confirm(from, out);
        // The consensus has no instance; everything else has one.
        let body = decode(&bytes, &self.params(instance))
            .ok()
            .filter(|b| matches!(b, Body::Consensus(_)) == instance.is_none());
        match body {
            Some(body) => {
                let reaction = self.node.receive(from, instance, body);
                self.carry_out(reaction, out);
            }
            None => self.refused.malformed_body += 1,
        }
        true
    }

    /// The peer has the keys of the channel, in this DKG: a greeting under
    /// way is not needed any more, the peer gets the same proof from this
    /// party, and the waiting messages go out.
    fn confirm(&mut self, j: usize, out: &mut Vec<Outgoing>) {
        let peer = &mut self.peers[j];
        if peer.confirmed {
            return;
        }
        peer.confirmed = true;
        peer.initiator = None;
        let waiting = std::mem::take(&mut peer.waiting);
        self.push_ping(j, Route::Reply, out);
        for m in waiting {
            self.seal_and_send(j, m, out);
        }
    }

    /// A greeting completed: the new channel replaces the old one and has to
    /// be confirmed. Whatever was sealed in this DKG with the old one may
    /// not have arrived: it waits to be sealed again.
    fn install(&mut self, j: usize, channel: SecureChannel, out: &mut Vec<Outgoing>) {
        let sent = std::mem::take(&mut self.peers[j].sent);
        let mut again = Vec::new();
        if let Some(old) = &self.peers[j].channel {
            for p in sent {
                let Ok(Packet::Sealed { instance, sealed }) = Packet::from_bytes(&p.bytes, self.cfg.n) else {
                    continue;
                };
                let aad = self.header(self.cfg.me, j, instance).associated_data();
                if let Some(plain) = old.reopen(&aad, &sealed) {
                    again.push(Unsealed {
                        instance,
                        kind: p.kind,
                        repeatable: p.repeatable,
                        plain: Zeroizing::new(plain),
                    });
                }
            }
        }
        let peer = &mut self.peers[j];
        for m in std::mem::take(&mut peer.waiting) {
            keep(&mut again, m, |m| m.repeatable);
        }
        peer.waiting = again;
        peer.channel = Some(channel.starting_at(self.cfg.number));
        peer.confirmed = false;
        peer.tried_at = self.now;
        self.push_ping(j, Route::Reply, out);
    }

    /// Does what the node asked: messages to itself are handled at once,
    /// the others sealed (or kept until the channel is confirmed).
    fn carry_out(&mut self, reaction: Reaction, out: &mut Vec<Outgoing>) {
        let me = self.cfg.me;
        let mut queue: VecDeque<Action> = reaction.actions.into();
        while let Some(action) = queue.pop_front() {
            match action {
                Action::Send { to, instance, body } if to == me => {
                    queue.extend(self.node.receive(me, instance, body).actions);
                }
                Action::Send { to, instance, body } => {
                    // An honest message always encodes (the encoder is tested on every type).
                    let plain = Zeroizing::new(encode(&body, &self.params(instance)).expect("honest messages encode"));
                    let repeatable = Repeatable::of(&body, &plain);
                    let m = Unsealed { instance, kind: body_kind(&body), repeatable, plain };
                    if self.peers[to].confirmed {
                        self.seal_and_send(to, m, out);
                    } else {
                        keep(&mut self.peers[to].waiting, m, |m| m.repeatable);
                    }
                }
                Action::SetTimer { timer, after } => self.timers.push((self.now + after, timer)),
            }
        }
    }

    fn seal_and_send(&mut self, to: usize, m: Unsealed, out: &mut Vec<Outgoing>) {
        let Unsealed { instance, kind, repeatable, plain } = m;
        let aad = self.header(self.cfg.me, to, instance).associated_data();
        let channel = self.peers[to].channel.as_mut().expect("confirmed, so there is one");
        let bytes = Packet::Sealed { instance, sealed: channel.seal(&aad, &plain) }.to_bytes();
        *self.sent_log.entry(SentRecord { to, kind, bytes: bytes.len() }).or_default() += 1;
        keep(&mut self.peers[to].sent, SealedPacket { kind, repeatable, bytes: bytes.clone() }, |p| p.repeatable);
        out.push(Outgoing { to, bytes, route: Route::Active });
    }

    /// What a corrupt party can do with its own channel: seal any bytes as
    /// a protocol message (used by the tests of the receiver).
    pub fn seal_raw(&mut self, to: usize, instance: Option<usize>, plain: &[u8]) -> Option<Vec<u8>> {
        let aad = self.header(self.cfg.me, to, instance).associated_data();
        let channel = self.peers.get_mut(to)?.channel.as_mut()?;
        Some(Packet::Sealed { instance, sealed: channel.seal(&aad, plain) }.to_bytes())
    }

    /// A `Ping` for a new connection to `j` (`None` without a channel).
    pub fn ping(&mut self, j: usize) -> Option<Vec<u8>> {
        let aad = self.ping_aad(self.cfg.me, j);
        let channel = self.peers.get_mut(j)?.channel.as_mut()?;
        Some(Packet::Ping(channel.seal(&aad, &[])).to_bytes())
    }

    /// The sealed packets of this DKG that `j` may still need, to send again
    /// on a new connection. The receiver drops what it already has.
    pub fn resend(&self, j: usize) -> Vec<Vec<u8>> {
        self.peers.get(j).map(|p| p.sent.iter().map(|s| s.bytes.clone()).collect()).unwrap_or_default()
    }

    /// What to send again to `j`, which has just proved a new connection
    /// (change 27): everything, unless it already got everything less than
    /// [`Limits::resend_interval`] ago. Then it gets it when the interval
    /// ends ([`Party::poll`]), on the connection it has by then: a peer that
    /// reconnects in a loop is not sent the whole DKG each time.
    pub fn resend_on_new_connection(&mut self, j: usize, now: u64) -> Vec<Vec<u8>> {
        self.now = self.now.max(now);
        let interval = self.cfg.limits.resend_interval;
        let Some(peer) = self.peers.get_mut(j) else { return Vec::new() };
        match peer.resent_at {
            Some(at) if self.now < at + interval => {
                peer.resend_due = Some(at + interval);
                Vec::new()
            }
            _ => {
                peer.resent_at = Some(self.now);
                peer.resend_due = None;
                self.resend(j)
            }
        }
    }

    // ----- Queries -----

    pub fn index(&self) -> usize {
        self.cfg.me
    }

    pub fn config(&self) -> &PartyConfig {
        &self.cfg
    }

    /// Half-open greetings answered for `j` (bounded by [`Limits`]): all
    /// that a stranger who claims to be `j` can leave behind.
    pub fn half_open(&self, j: usize) -> usize {
        self.peers.get(j).map_or(0, |p| p.responders.len())
    }

    /// Whether `j` has shown in this DKG that it has the keys of the channel.
    pub fn is_confirmed(&self, j: usize) -> bool {
        self.peers.get(j).is_some_and(|p| p.confirmed)
    }

    /// Messages for `j` that wait, unsealed, for a confirmed channel.
    pub fn waiting_for(&self, j: usize) -> usize {
        self.peers.get(j).map_or(0, |p| p.waiting.len())
    }

    pub fn has_channel(&self, j: usize) -> bool {
        self.peers.get(j).is_some_and(|p| p.channel.is_some())
    }

    /// Peers with an established channel.
    pub fn channels_ready(&self) -> usize {
        self.peers.iter().filter(|p| p.channel.is_some()).count()
    }

    pub fn node(&self) -> &Node {
        &self.node
    }

    pub fn agreed(&self) -> Option<&[usize]> {
        self.node.agreed()
    }

    /// The party's share of the key, once it has Q and the AVSS share of
    /// every Dealer of Q.
    pub fn global_share(&self) -> Option<F> {
        global_share(self.agreed()?, |d| self.node.share(d))
    }

    pub fn is_done(&self) -> bool {
        self.global_share().is_some()
    }

    pub fn refused(&self) -> Refusals {
        self.refused
    }

    /// How many messages of each class this party sent, as a network
    /// observer sees them.
    pub fn sent_log(&self) -> &BTreeMap<SentRecord, usize> {
        &self.sent_log
    }
}

#[cfg(test)]
mod tests {
    use super::{Repeatable, keep};

    /// (view, content) of a consensus message, or `None` for an AVSS one.
    type Item = (Option<(Option<u64>, u8)>, usize);

    fn repeatable(item: &Item) -> Option<Repeatable> {
        item.0.map(|(view, id)| Repeatable { view, id: [id; 32] })
    }

    fn vote(view: u64, id: u8) -> Item {
        (Some((Some(view), id)), 0)
    }

    #[test]
    fn one_copy_of_each_repetition_and_only_of_the_last_two_views() {
        let mut list: Vec<Item> = Vec::new();
        let decided: Item = (Some((None, 99)), 0);
        for item in [(None, 1), (None, 1), decided, vote(1, 10), vote(1, 11)] {
            keep(&mut list, item, repeatable);
        }
        for _ in 0..100 {
            keep(&mut list, vote(1, 10), repeatable);
            keep(&mut list, decided, repeatable);
        }
        assert_eq!(list, [(None, 1), (None, 1), decided, vote(1, 10), vote(1, 11)], "AVSS messages are all kept");
        keep(&mut list, vote(2, 20), repeatable);
        assert_eq!(list.len(), 6, "view 1 is still alive in view 2");
        keep(&mut list, vote(3, 30), repeatable);
        assert_eq!(list, [(None, 1), (None, 1), decided, vote(2, 20), vote(3, 30)], "view 1 is dropped in view 3");
        for v in 4..500 {
            keep(&mut list, vote(v, 40), repeatable);
        }
        assert_eq!(list.len(), 5);
    }
}

//! One party of the DKG (change 23): everything it runs, and nothing else.
//!
//! A [`Node`] is party `me`. It holds its own state in the AVSS of every
//! Dealer (GetShare and, by default, Bracha's broadcast of the public Deal),
//! its consensus on Q, and its AVSS shares. It knows nothing about the
//! network, the clock or the adversary: it receives a message (or a timer)
//! and answers with what to send and which timers to set ([`Action`]).
//! This is the "sans-IO" design: the same `Node` runs inside the simulator
//! (n of them, one per party) or behind a real transport.
//!
//! What it receives and sends is a [`Body`], the message the wire format
//! encodes ([`crate::wire`]), with its AVSS instance (`None` for the
//! consensus). Sealing the bytes is the channel's job, below the node.
//!
//! The order of the actions is the order in which the protocol produces
//! them; the simulator keeps it, so a run with the same seeds is the same
//! run as before the change.

use std::rc::Rc;

use crate::primitives::field::F;
use crate::primitives::hygiene::secret_type;
use crate::protocol::agreement::{Consensus, Message as ConsensusMessage, Output, Timer, Timing};
use crate::protocol::avss::deal::{AvssSessionContext, BroadcastMessage, DealResult, ProximityMode};
use crate::protocol::avss::getshare::{DealResponse, ParticipantState};
use crate::protocol::broadcast::{RbcMessage, RbcState, Recipient};
use crate::protocol::dkg::{DealerSet, choose_input, is_valid};
use crate::wire::Body;

/// How the public part of the Deal reaches the parties.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BroadcastMode {
    /// Whatever the Dealer sends each party is delivered as it is. With an
    /// honest Dealer it is an ideal broadcast; an equivocating Dealer breaks it.
    Ideal,
    /// Bracha's reliable broadcast with digests (change 16).
    #[default]
    Bracha,
}

/// What the node asks its environment to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Send `body` to party `to` (possibly itself). `instance`: the AVSS
    /// (index of its Dealer), `None` for the consensus.
    Send { to: usize, instance: Option<usize>, body: Body },
    /// Wake the node up with `timer` after `after` time units.
    SetTimer { timer: Timer, after: u64 },
}

/// The answer of the node to one input.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reaction {
    /// In the order the protocol produced them.
    pub actions: Vec<Action>,
    /// The AVSS of this Dealer just finished for the node (it has its share).
    pub finished: Option<usize>,
    /// The consensus just decided Q.
    pub decided: bool,
}

impl Reaction {
    fn send(&mut self, to: usize, instance: Option<usize>, body: Body) {
        self.actions.push(Action::Send { to, instance, body });
    }
}

/// The node's part in the AVSS of one Dealer.
struct Instance {
    /// Exact or FRI: needed to read the messages of this instance.
    mode: ProximityMode,
    part: ParticipantState,
    /// Bracha state (`None` with ideal broadcast).
    rbc: Option<RbcState<BroadcastMessage>>,
    /// The node's AVSS share, once it has it.
    share: Option<F>,
    /// Times the share was tried (each one may be a decoding of the whole V).
    attempts: usize,
}

secret_type!(Instance { wipe: [share], show: [mode, attempts] });

/// What wakes up the consensus.
enum ConsensusEvent {
    Message(usize, ConsensusMessage<DealerSet>),
    Timer(Timer),
    /// One more AVSS finished for the node.
    AvssFinished,
}

/// One party of the DKG.
#[derive(Debug)]
pub struct Node {
    me: usize,
    n: usize,
    t: usize,
    broadcast: BroadcastMode,
    /// Indexed by Dealer; `None` until the instance is opened.
    instances: Vec<Option<Instance>>,
    /// `None`: Q comes from outside (the simulator's oracle).
    consensus: Option<Consensus<DealerSet>>,
    /// Dealers whose AVSS finished for the node, in that order.
    finished_order: Vec<usize>,
    /// Q, once the node has it.
    agreed: Option<Rc<Vec<usize>>>,
}

impl Node {
    /// Party `me` (0-based) of a system of `n` parties with threshold `t`.
    pub fn new(me: usize, n: usize, t: usize) -> Self {
        Node {
            me,
            n,
            t,
            broadcast: BroadcastMode::default(),
            instances: (0..n).map(|_| None).collect(),
            consensus: None,
            finished_order: Vec::new(),
            agreed: None,
        }
    }

    /// How the public Deal travels. Set it before opening the instances.
    pub fn with_broadcast(mut self, mode: BroadcastMode) -> Self {
        self.broadcast = mode;
        self
    }

    /// Q is decided by the consensus (change 17).
    pub fn with_consensus(mut self, timing: Timing) -> crate::Result<Self> {
        self.consensus = Some(Consensus::new(self.me, self.n, self.t, timing)?);
        Ok(self)
    }

    /// Joins the AVSS of Dealer `ctx.dealer_index` (every party does it for
    /// every Dealer, before its messages arrive).
    pub fn open_instance(&mut self, ctx: &AvssSessionContext) -> crate::Result<()> {
        let (me, n, t, dealer) = (self.me, self.n, self.t, ctx.dealer_index);
        let part = ParticipantState::new(me, n, t, ctx)?;
        let rbc = match self.broadcast {
            BroadcastMode::Ideal => None,
            BroadcastMode::Bracha => Some(RbcState::new(me, n, t, dealer)?),
        };
        let slot = self.instances.get_mut(dealer).ok_or(crate::Error::InvalidArgument("Dealer out of range"))?;
        *slot = Some(Instance { mode: ctx.proximity, part, rbc, share: None, attempts: 0 });
        Ok(())
    }

    /// The node is the Dealer of `deal` (from [`run_deal`](crate::protocol::avss::deal::run_deal)):
    /// the public part to everyone and each row to its owner, itself included.
    pub fn send_deal(&self, deal: DealResult) -> Reaction {
        let mut r = Reaction::default();
        let me = self.me;
        let public = Rc::new(deal.broadcast);
        for to in 0..self.n {
            r.send(to, Some(me), Body::PublicDeal(Rc::clone(&public)));
        }
        for (to, row) in deal.private.into_iter().enumerate() {
            r.send(to, Some(me), Body::PrivateRow(row));
        }
        r
    }

    /// A message from party `from`. The channel is authenticated: `from` is
    /// who really sent it.
    pub fn receive(&mut self, from: usize, instance: Option<usize>, body: Body) -> Reaction {
        let mut r = Reaction::default();
        if let Body::Consensus(m) = body {
            self.drive_consensus(ConsensusEvent::Message(from, m), &mut r);
            return r;
        }
        let Some(instance) = instance else { return r };
        let n = self.n;
        let bracha = self.broadcast == BroadcastMode::Bracha;
        let Some(inst) = self.instances.get_mut(instance).and_then(Option::as_mut) else { return r };
        // What the share depends on: V (it only grows) and the Ready count.
        let progress = |part: &ParticipantState| (part.valid_pairs().len(), part.ready_count());
        let before = progress(&inst.part);
        let mut response = DealResponse::default();
        let mut broadcast_out = Vec::new();
        let (rbc_msg, body) = match body {
            Body::PublicDeal(b) if bracha => (Some(RbcMessage::Send(b)), None),
            Body::BcEcho(h) if bracha => (Some(RbcMessage::Echo(h)), None),
            Body::BcReady(h) if bracha => (Some(RbcMessage::Ready(h)), None),
            Body::BcRequest(h) if bracha => (Some(RbcMessage::Request(h)), None),
            Body::BcReply(b) if bracha => (Some(RbcMessage::Reply(b)), None),
            other => (None, Some(other)),
        };
        if let (Some(msg), Some(rbc)) = (rbc_msg, inst.rbc.as_mut()) {
            // The broadcast checks itself that a Send comes from the Dealer.
            let out = rbc.receive(from, msg);
            broadcast_out = out.send;
            if let Some(public) = out.delivered {
                response = inst.part.receive_public_deal(&public);
            }
        } else if let Some(body) = body {
            let part = &mut inst.part;
            match body {
                // The Deal only counts if it comes from the Dealer (authenticated channel).
                Body::PublicDeal(b) if from == instance => response = part.receive_public_deal(&b),
                Body::PrivateRow(row) if from == instance => response = part.receive_private_row(&row),
                Body::Echo(echo) => response.send_ready = part.receive_echo(from, &echo).send_ready(),
                Body::Ready => response.send_ready = part.receive_ready(from),
                _ => {}
            }
        }
        // Only a new value or a new Ready can complete the share. A repeated or
        // useless message must not cost a decoding: in FRI mode with n = 512
        // a failed one takes about 0.6 s (change 26).
        if inst.share.is_none()
            && progress(&inst.part) != before
            && let Some(local) = {
                inst.attempts += 1;
                inst.part.reconstruct()
            }
        {
            inst.share = Some(local.phi_share.evaluate(F::from(0u64)));
            r.finished = Some(instance);
        }
        for (recipient, msg) in broadcast_out {
            let body = match msg {
                RbcMessage::Send(b) => Body::PublicDeal(b),
                RbcMessage::Echo(h) => Body::BcEcho(h),
                RbcMessage::Ready(h) => Body::BcReady(h),
                RbcMessage::Request(h) => Body::BcRequest(h),
                RbcMessage::Reply(b) => Body::BcReply(b),
            };
            match recipient {
                Recipient::All => (0..n).for_each(|j| r.send(j, Some(instance), body.clone())),
                Recipient::One(j) => r.send(j, Some(instance), body),
            }
        }
        for (j, echo) in response.echoes {
            r.send(j, Some(instance), Body::Echo(echo));
        }
        if response.send_ready {
            (0..n).for_each(|j| r.send(j, Some(instance), Body::Ready));
        }
        if r.finished.is_some() {
            self.finished_order.push(instance);
            self.drive_consensus(ConsensusEvent::AvssFinished, &mut r);
        }
        r
    }

    /// A timer the node asked for has fired.
    pub fn on_timer(&mut self, timer: Timer) -> Reaction {
        let mut r = Reaction::default();
        self.drive_consensus(ConsensusEvent::Timer(timer), &mut r);
        r
    }

    /// Q handed out by an ideal agreement (the simulator's oracle). The
    /// first one counts.
    pub fn accept_agreement(&mut self, q: Rc<Vec<usize>>) {
        if self.agreed.is_none() {
            self.agreed = Some(q);
        }
    }

    /// Hands an event to the consensus and adds what it asks to `r`.
    fn drive_consensus(&mut self, event: ConsensusEvent, r: &mut Reaction) {
        let (n, t) = (self.n, self.t);
        let instances = &self.instances;
        let Some(c) = self.consensus.as_mut() else { return };
        let finished = |d: usize| instances.get(d).and_then(Option::as_ref).is_some_and(|i| i.share.is_some());
        let valid = |q: &DealerSet| is_valid(q, n, t, finished);
        let out: Output<DealerSet> = match event {
            ConsensusEvent::Message(from, m) => c.receive(from, m, &valid),
            ConsensusEvent::Timer(timer) => c.on_timer(timer, &valid),
            ConsensusEvent::AvssFinished if c.is_started() => c.recheck(&valid),
            ConsensusEvent::AvssFinished => match choose_input(&self.finished_order, n, t) {
                Some(input) => c.start(input, &valid),
                None => Output::default(),
            },
        };
        if let Some(q) = out.decided {
            self.agreed = Some(Rc::new(q));
            r.decided = true;
        }
        for (timer, after) in out.timers {
            r.actions.push(Action::SetTimer { timer, after });
        }
        for m in out.broadcast {
            (0..n).for_each(|j| r.send(j, None, Body::Consensus(m.clone())));
        }
    }

    // ----- Queries -----

    pub fn index(&self) -> usize {
        self.me
    }

    pub fn broadcast_mode(&self) -> BroadcastMode {
        self.broadcast
    }

    /// Exact or FRI in the AVSS of `dealer` (`None` if not opened).
    pub fn mode(&self, dealer: usize) -> Option<ProximityMode> {
        self.instance(dealer).map(|i| i.mode)
    }

    fn instance(&self, dealer: usize) -> Option<&Instance> {
        self.instances.get(dealer)?.as_ref()
    }

    /// How many times the node tried to get its share in the AVSS of
    /// `dealer`: at most once per new Echo value or new Ready.
    pub fn share_attempts(&self, dealer: usize) -> usize {
        self.instance(dealer).map_or(0, |i| i.attempts)
    }

    /// The node's share in the AVSS of `dealer`, once it has it.
    pub fn share(&self, dealer: usize) -> Option<F> {
        self.instance(dealer)?.share
    }

    pub fn participant(&self, dealer: usize) -> Option<&ParticipantState> {
        self.instance(dealer).map(|i| &i.part)
    }

    /// Bracha state in the AVSS of `dealer` (`None` with ideal broadcast).
    pub fn broadcast_state(&self, dealer: usize) -> Option<&RbcState<BroadcastMessage>> {
        self.instance(dealer)?.rbc.as_ref()
    }

    pub fn consensus(&self) -> Option<&Consensus<DealerSet>> {
        self.consensus.as_ref()
    }

    /// Dealers whose AVSS finished for the node, in that order.
    pub fn finished_order(&self) -> &[usize] {
        &self.finished_order
    }

    /// Q, once the node has it.
    pub fn agreed(&self) -> Option<&[usize]> {
        self.agreed.as_deref().map(Vec::as_slice)
    }
}

//! The participants of every AVSS instance and the delivery loop.
//!
//! Each instance (one per Dealer) has the n `ParticipantState` of the
//! protocol code. The engine only carries messages: it hands each one to its
//! receiver and puts what the receiver sends back into the network. A
//! participant outputs its share the first time `reconstruct` gives one.
//!
//! The public Deal travels by ideal broadcast (the Dealer sends the same
//! message to everyone) or, since change 16 and by default, by Bracha's
//! reliable broadcast: the AVSS only sees the public part once the broadcast
//! delivers it.
//!
//! The list Q of Dealers comes from an oracle ([`Simulation::hand_out_agreement`])
//! or, since change 17, from the consensus ([`Simulation::with_consensus`]):
//! each party starts it when n - t AVSS finished for it (its input is those
//! Dealers), and re-checks the validity of a pending proposal every time
//! another AVSS finishes.
//!
//! With sealed links ([`Simulation::with_links`], change 20) every message
//! between two parties travels as bytes sealed with their channel, and the
//! receiver acts only on what it opens and decodes.

use std::fmt;
use std::rc::Rc;

use rand::{CryptoRng, RngCore};

use super::adversary::Adversary;
use super::links::Links;
use super::network::{Envelope, Network, ORACLE, Payload, Pending, Traffic};
use super::scheduler::Scheduler;
use crate::primitives::domain::{interpolate_at_zero, make_evaluation_points};
use crate::primitives::field::F;
use crate::primitives::hygiene::secret_type;
use crate::primitives::reed_solomon::rs_is_codeword;
use crate::protocol::agreement::{Consensus, Message as ConsensusMessage, Output, Timer, Timing};
use crate::protocol::avss::deal::{AvssSessionContext, BroadcastMessage, ProximityMode, run_deal};
use crate::protocol::avss::getshare::{DealResponse, ParticipantState};
use crate::protocol::broadcast::{RbcMessage, RbcState, Recipient};
use crate::protocol::dkg::{DealerSet, choose_input, is_valid};
use crate::wire::WireParams;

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

/// The simulator's view of one AVSS: it keeps every party's share to check
/// the run, which no real node does. Not printed, wiped (change 21).
struct AvssInstance {
    secret: F,
    /// Exact or FRI: the receiver needs it to read the messages.
    mode: ProximityMode,
    parts: Vec<ParticipantState>,
    /// Bracha state of each party (empty with ideal broadcast).
    rbc: Vec<RbcState<BroadcastMessage>>,
    /// AVSS share of each participant, once it has it.
    shares: Vec<Option<F>>,
    /// The AVSS finished for at least one honest party.
    finished_somewhere: bool,
}

secret_type!(AvssInstance { wipe: [secret, shares], show: [mode, finished_somewhere] });

/// How an instance ended for the honest parties.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstanceOutcome {
    /// Every honest party has its share, and the shares are coherent.
    Completed,
    /// No honest party has a share (allowed only for a corrupt Dealer).
    NotCompleted,
}

/// A property of the AVSS that a run broke. Party and Dealer ids are 1-based.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PropertyViolation {
    /// Honest Dealer, and an honest party has no share at the end of the run.
    Completeness { dealer: usize, party: usize },
    /// Some honest parties have their share and `party` does not.
    Agreement { dealer: usize, party: usize },
    /// The honest shares are not on one polynomial of degree t.
    Coherence { dealer: usize },
    /// Honest Dealer, and the honest shares do not give its secret.
    WrongSecret { dealer: usize },
    /// Broadcast: two honest parties delivered different public Deals.
    BroadcastAgreement { dealer: usize },
    /// Broadcast: an honest party delivered and `party` did not.
    BroadcastTotality { dealer: usize, party: usize },
}

impl fmt::Display for PropertyViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PropertyViolation::Completeness { dealer, party } => {
                write!(f, "completeness: honest Dealer P_{dealer}, but P_{party} has no share")
            }
            PropertyViolation::Agreement { dealer, party } => {
                write!(f, "agreement: AVSS of P_{dealer} finished for some honest parties but not for P_{party}")
            }
            PropertyViolation::Coherence { dealer } => {
                write!(f, "coherence: honest shares of P_{dealer} are not on one degree-t polynomial")
            }
            PropertyViolation::WrongSecret { dealer } => {
                write!(f, "coherence: honest shares of P_{dealer} do not give its secret")
            }
            PropertyViolation::BroadcastAgreement { dealer } => {
                write!(f, "broadcast agreement: honest parties delivered different public Deals of P_{dealer}")
            }
            PropertyViolation::BroadcastTotality { dealer, party } => {
                write!(
                    f,
                    "broadcast totality: public Deal of P_{dealer} delivered to some honest parties, not to P_{party}"
                )
            }
        }
    }
}

impl std::error::Error for PropertyViolation {}

/// A simulated run: the instances, the network, the scheduler and the adversary.
#[derive(Debug)]
pub struct Simulation<'a> {
    n: usize,
    t: usize,
    x_coords: Vec<F>,
    /// Indexed by Dealer.
    instances: Vec<Option<AvssInstance>>,
    network: Network,
    broadcast: BroadcastMode,
    scheduler: &'a mut dyn Scheduler,
    adversary: &'a mut dyn Adversary,
    /// Q as each party received it from the agreement.
    agreed: Vec<Option<Rc<Vec<usize>>>>,
    /// Consensus state of each party (empty with the oracle).
    consensus: Vec<Consensus<DealerSet>>,
    /// Dealers whose AVSS finished for each party, in that order.
    finished_order: Vec<Vec<usize>>,
    /// Sealed links (change 20); `None`: ideal channels.
    links: Option<Links>,
}

/// What wakes up a party's consensus.
enum ConsensusEvent {
    Message(usize, ConsensusMessage<DealerSet>),
    Timer(Timer),
    /// One more AVSS finished for the party.
    AvssFinished,
}

impl<'a> Simulation<'a> {
    pub fn new(
        n: usize,
        t: usize,
        scheduler: &'a mut dyn Scheduler,
        adversary: &'a mut dyn Adversary,
    ) -> crate::Result<Self> {
        Ok(Simulation {
            n,
            t,
            x_coords: make_evaluation_points(n)?,
            instances: (0..n).map(|_| None).collect(),
            network: Network::new(n),
            broadcast: BroadcastMode::default(),
            scheduler,
            adversary,
            agreed: vec![None; n],
            consensus: Vec::new(),
            finished_order: vec![Vec::new(); n],
            links: None,
        })
    }

    /// Every message between two parties is sealed with their channel
    /// (change 20). Set it before starting the instances.
    pub fn with_links(mut self, links: Links) -> Self {
        assert_eq!(links.mesh.n(), self.n, "one channel per pair of the n parties");
        self.links = Some(links);
        self
    }

    pub fn links(&self) -> Option<&Links> {
        self.links.as_ref()
    }

    /// Takes the links back at the end of a run (to ratchet the channels).
    pub fn take_links(&mut self) -> Option<Links> {
        self.links.take()
    }

    /// The parameters to read a message of `instance` (`None`: consensus,
    /// which reads the same in both modes).
    fn wire_params(&self, instance: Option<usize>) -> Option<WireParams> {
        let mode = match instance {
            None => ProximityMode::Exact,
            Some(d) => self.instances.get(d)?.as_ref()?.mode,
        };
        Some(WireParams { n: self.n, t: self.t, mode })
    }

    /// Puts a message of a party on the network: as it is with ideal
    /// channels, sealed (and through the network adversary) with links.
    fn post(&mut self, mut e: Envelope) {
        let Some(body) = e.payload.to_body() else {
            self.network.send(e);
            return;
        };
        let instance = (!matches!(e.payload, Payload::Consensus(_))).then_some(e.instance);
        let (Some(p), Some(links)) = (self.wire_params(instance), self.links.as_mut()) else {
            if self.links.is_none() {
                self.network.send(e);
            }
            return;
        };
        let frame = links.seal(e.from, e.to, instance, &body, &p);
        let routed = match links.adversary.as_mut() {
            Some(adv) if e.from != e.to => adv.on_frame(e.from, e.to, frame),
            _ => vec![(e.from, e.to, frame)],
        };
        for (from, to, frame) in routed {
            e.from = from;
            e.to = to;
            e.frame = Some(Rc::new(frame));
            self.network.send(e.clone());
        }
    }

    /// With links: opens the frame and replaces the payload by what the
    /// bytes say. `false` if the frame is dropped.
    fn open_frame(&mut self, e: &mut Envelope) -> bool {
        let Some(frame) = e.frame.clone() else { return true };
        if e.from >= self.n {
            return false;
        }
        let Some(p) = self.wire_params(frame.instance) else {
            if let Some(links) = self.links.as_mut() {
                links.rejected.encoding += 1;
            }
            return false;
        };
        let Some(links) = self.links.as_mut() else { return false };
        match links.open(e.from, e.to, &frame, &p) {
            Some(body) => {
                e.payload = Payload::from_body(body);
                e.instance = frame.instance.unwrap_or(0);
                true
            }
            None => false,
        }
    }

    /// Q is decided by the consensus (change 17) instead of the oracle. Set
    /// it before starting the instances.
    pub fn with_consensus(mut self, timing: Timing) -> crate::Result<Self> {
        self.consensus =
            (0..self.n).map(|i| Consensus::new(i, self.n, self.t, timing)).collect::<crate::Result<_>>()?;
        Ok(self)
    }

    /// How the public Deal travels (Bracha by default). Set it before
    /// starting the instances.
    pub fn with_broadcast(mut self, mode: BroadcastMode) -> Self {
        self.broadcast = mode;
        self
    }

    pub fn broadcast_mode(&self) -> BroadcastMode {
        self.broadcast
    }

    /// Starts the AVSS of Dealer `ctx.dealer_index`: it deals and sends the
    /// public part to everyone and each row to its owner (itself included).
    pub fn start_instance<R: RngCore + CryptoRng>(
        &mut self,
        secret: F,
        ctx: &AvssSessionContext,
        rng: &mut R,
    ) -> crate::Result<()> {
        let (n, t, dealer) = (self.n, self.t, ctx.dealer_index);
        let mut deal = run_deal(secret, n, t, ctx, rng)?;
        if let Some(links) = self.links.as_mut() {
            links.start_session(&ctx.session_id);
        }
        if self.adversary.is_corrupt(dealer) {
            self.adversary.corrupt_deal(dealer, ctx, t, &mut deal);
        }
        let parts = (0..n).map(|i| ParticipantState::new(i, n, t, ctx)).collect::<crate::Result<Vec<_>>>()?;
        let rbc = match self.broadcast {
            BroadcastMode::Ideal => Vec::new(),
            BroadcastMode::Bracha => {
                (0..n).map(|i| RbcState::new(i, n, t, dealer)).collect::<crate::Result<Vec<_>>>()?
            }
        };
        self.instances[dealer] = Some(AvssInstance {
            secret,
            mode: ctx.proximity,
            parts,
            rbc,
            shares: vec![None; n],
            finished_somewhere: false,
        });
        let public = Rc::new(deal.broadcast);
        for to in 0..n {
            self.send(Envelope::new(dealer, to, dealer, Payload::PublicDeal(Rc::clone(&public))));
        }
        for (to, row) in deal.private.into_iter().enumerate() {
            self.send(Envelope::new(dealer, to, dealer, Payload::PrivateRow(row)));
        }
        Ok(())
    }

    /// The opening moves of the adversary (call once, after starting the instances).
    pub fn open(&mut self) {
        let dealers = self.dealers();
        for m in self.adversary.opening_moves(self.n, &dealers) {
            if self.adversary.is_corrupt(m.from) {
                self.post(m);
            }
        }
    }

    /// The oracle of the ideal agreement hands Q to every party (through the network).
    pub fn hand_out_agreement(&mut self, q: Vec<usize>) {
        let q = Rc::new(q);
        for to in 0..self.n {
            self.network.send(Envelope::new(ORACLE, to, 0, Payload::Agreement(Rc::clone(&q))));
        }
    }

    /// Delivers one message. `false` if there was none left.
    pub fn step(&mut self) -> bool {
        let Some(e) = self.network.deliver_next(&mut *self.scheduler) else { return false };
        self.deliver(e);
        true
    }

    /// Delivers until the network is empty.
    pub fn run_to_end(&mut self) {
        while self.step() {}
    }

    /// A message from a corrupt party goes through the adversary first.
    fn send(&mut self, e: Envelope) {
        if !self.adversary.is_corrupt(e.from) {
            self.post(e);
            return;
        }
        let from = e.from;
        for m in self.adversary.tamper(e) {
            // It may only speak for corrupt parties.
            if m.from == from {
                self.post(m);
            }
        }
    }

    fn deliver(&mut self, mut e: Envelope) {
        if e.to >= self.n || !self.open_frame(&mut e) {
            return;
        }
        let (n, from, to, instance) = (self.n, e.from, e.to, e.instance);
        // A corrupt receiver may react on top of what its code does.
        if self.adversary.is_corrupt(to) {
            for m in self.adversary.on_receive(&e) {
                if m.from == to {
                    self.post(m);
                }
            }
        }
        match &e.payload {
            Payload::Agreement(q) => {
                if from == ORACLE && self.agreed[to].is_none() {
                    self.agreed[to] = Some(Rc::clone(q));
                }
                return;
            }
            Payload::Consensus(m) => {
                self.drive_consensus(to, ConsensusEvent::Message(from, m.clone()));
                return;
            }
            Payload::Timer(t) => {
                if from == to {
                    self.drive_consensus(to, ConsensusEvent::Timer(t.timer));
                }
                return;
            }
            _ => {}
        }
        let bracha = self.broadcast == BroadcastMode::Bracha;
        let Some(inst) = self.instances.get_mut(instance).and_then(Option::as_mut) else { return };
        let mut response = DealResponse::default();
        let mut broadcast_out = Vec::new();
        let rbc_msg = match &e.payload {
            Payload::PublicDeal(b) if bracha => Some(RbcMessage::Send(Rc::clone(b))),
            Payload::BcEcho(h) if bracha => Some(RbcMessage::Echo(*h)),
            Payload::BcReady(h) if bracha => Some(RbcMessage::Ready(*h)),
            Payload::BcRequest(h) if bracha => Some(RbcMessage::Request(*h)),
            Payload::BcReply(b) if bracha => Some(RbcMessage::Reply(Rc::clone(b))),
            _ => None,
        };
        if let Some(msg) = rbc_msg {
            // The broadcast checks itself that a Send comes from the Dealer.
            let out = inst.rbc[to].receive(from, msg);
            broadcast_out = out.send;
            if let Some(public) = out.delivered {
                response = inst.parts[to].receive_public_deal(&public);
            }
        } else {
            let part = &mut inst.parts[to];
            match &e.payload {
                // The Deal only counts if it comes from the Dealer (authenticated channel).
                Payload::PublicDeal(b) if from == instance => response = part.receive_public_deal(b),
                Payload::PrivateRow(row) if from == instance => response = part.receive_private_row(row),
                Payload::Echo(echo) => response.send_ready = part.receive_echo(from, echo).send_ready(),
                Payload::Ready => response.send_ready = part.receive_ready(from),
                _ => {}
            }
        }
        let mut finished_now = false;
        if inst.shares[to].is_none()
            && let Some(local) = inst.parts[to].reconstruct()
        {
            inst.shares[to] = Some(local.phi_share.evaluate(F::from(0u64)));
            inst.finished_somewhere |= !self.adversary.is_corrupt(to);
            finished_now = true;
        }
        for (recipient, msg) in broadcast_out {
            let payload = match msg {
                RbcMessage::Send(b) => Payload::PublicDeal(b),
                RbcMessage::Echo(h) => Payload::BcEcho(h),
                RbcMessage::Ready(h) => Payload::BcReady(h),
                RbcMessage::Request(h) => Payload::BcRequest(h),
                RbcMessage::Reply(b) => Payload::BcReply(b),
            };
            match recipient {
                Recipient::All => {
                    for j in 0..n {
                        self.send(Envelope::new(to, j, instance, payload.clone()));
                    }
                }
                Recipient::One(j) => self.send(Envelope::new(to, j, instance, payload)),
            }
        }
        for (j, echo) in response.echoes {
            self.send(Envelope::new(to, j, instance, Payload::Echo(echo)));
        }
        if response.send_ready {
            for j in 0..n {
                self.send(Envelope::new(to, j, instance, Payload::Ready));
            }
        }
        if finished_now {
            self.finished_order[to].push(instance);
            self.drive_consensus(to, ConsensusEvent::AvssFinished);
        }
    }

    /// Hands an event to the consensus of `p` and carries out what it asks.
    fn drive_consensus(&mut self, p: usize, event: ConsensusEvent) {
        if self.consensus.is_empty() {
            return;
        }
        let (n, t) = (self.n, self.t);
        let out: Output<DealerSet> = {
            let instances = &self.instances;
            let finished = |d: usize| instances.get(d).and_then(Option::as_ref).is_some_and(|i| i.shares[p].is_some());
            let valid = |q: &DealerSet| is_valid(q, n, t, finished);
            let c = &mut self.consensus[p];
            match event {
                ConsensusEvent::Message(from, m) => c.receive(from, m, &valid),
                ConsensusEvent::Timer(timer) => c.on_timer(timer, &valid),
                ConsensusEvent::AvssFinished if c.is_started() => c.recheck(&valid),
                ConsensusEvent::AvssFinished => match choose_input(&self.finished_order[p], n, t) {
                    Some(input) => c.start(input, &valid),
                    None => Output::default(),
                },
            }
        };
        if let Some(q) = out.decided {
            self.agreed[p] = Some(Rc::new(q));
        }
        for (timer, duration) in out.timers {
            self.network.set_timer(p, timer, duration);
        }
        for m in out.broadcast {
            for j in 0..n {
                self.send(Envelope::new(p, j, 0, Payload::Consensus(m.clone())));
            }
        }
    }

    // ----- Queries -----

    pub fn n(&self) -> usize {
        self.n
    }

    pub fn threshold(&self) -> usize {
        self.t
    }

    pub fn x_coords(&self) -> &[F] {
        &self.x_coords
    }

    /// Dealers (0-based) with a started instance.
    pub fn dealers(&self) -> Vec<usize> {
        (0..self.n).filter(|&d| self.instances[d].is_some()).collect()
    }

    pub fn is_honest(&self, party: usize) -> bool {
        !self.adversary.is_corrupt(party)
    }

    pub fn honest_parties(&self) -> Vec<usize> {
        (0..self.n).filter(|&p| self.is_honest(p)).collect()
    }

    /// Bracha state of `party` in the AVSS of `dealer` (`None` with ideal broadcast).
    pub fn broadcast_state(&self, dealer: usize, party: usize) -> Option<&RbcState<BroadcastMessage>> {
        self.instances.get(dealer)?.as_ref()?.rbc.get(party)
    }

    pub fn participant(&self, dealer: usize, party: usize) -> Option<&ParticipantState> {
        self.instances.get(dealer)?.as_ref()?.parts.get(party)
    }

    pub fn share(&self, dealer: usize, party: usize) -> Option<F> {
        *self.instances.get(dealer)?.as_ref()?.shares.get(party)?
    }

    pub fn secret(&self, dealer: usize) -> Option<F> {
        self.instances.get(dealer)?.as_ref().map(|i| i.secret)
    }

    /// The value the honest shares of `dealer` open at 0, if every honest
    /// party has its share.
    pub fn shared_value(&self, dealer: usize) -> Option<F> {
        let honest = self.honest_parties();
        let shares: Option<Vec<F>> = honest.iter().take(self.t + 1).map(|&p| self.share(dealer, p)).collect();
        let xs: Vec<F> = honest.iter().take(self.t + 1).map(|&p| self.x_coords[p]).collect();
        Some(interpolate_at_zero(&xs, &shares?))
    }

    /// Consensus state of `party` (`None` with the oracle).
    pub fn consensus(&self, party: usize) -> Option<&Consensus<DealerSet>> {
        self.consensus.get(party)
    }

    pub fn uses_consensus(&self) -> bool {
        !self.consensus.is_empty()
    }

    /// Virtual time of the network.
    pub fn now(&self) -> u64 {
        self.network.now()
    }

    pub fn timers_fired(&self) -> usize {
        self.network.timers_fired()
    }

    /// Dealers whose AVSS finished for `party`, in that order.
    pub fn finished_order(&self, party: usize) -> &[usize] {
        &self.finished_order[party]
    }

    pub fn agreed(&self, party: usize) -> Option<&[usize]> {
        self.agreed.get(party)?.as_deref().map(Vec::as_slice)
    }

    /// Dealers whose AVSS finished for at least one honest party.
    pub fn finished_somewhere(&self) -> Vec<usize> {
        (0..self.n).filter(|&d| self.instances[d].as_ref().is_some_and(|i| i.finished_somewhere)).collect()
    }

    pub fn is_idle(&self) -> bool {
        self.network.is_empty()
    }

    pub fn pending(&self) -> Pending<'_> {
        self.network.pending()
    }

    pub fn deliveries(&self) -> usize {
        self.network.delivered()
    }

    pub fn traffic(&self) -> &Traffic {
        self.network.traffic()
    }

    pub fn adversary_summary(&self) -> Option<String> {
        self.adversary.summary()
    }

    /// Checks completeness, agreement and coherence of the AVSS of `dealer`
    /// over the honest parties. Meant for the end of a run (empty network).
    pub fn check_instance(&self, dealer: usize) -> Result<InstanceOutcome, PropertyViolation> {
        let honest = self.honest_parties();
        let id = dealer + 1;
        if self.broadcast == BroadcastMode::Bracha {
            let delivered: Vec<_> =
                honest.iter().map(|&p| self.broadcast_state(dealer, p).and_then(|r| r.delivered_digest())).collect();
            let first = delivered.iter().flatten().next();
            if let Some(h) = first {
                if delivered.iter().flatten().any(|d| d != h) {
                    return Err(PropertyViolation::BroadcastAgreement { dealer: id });
                }
                if let Some(k) = delivered.iter().position(Option::is_none) {
                    return Err(PropertyViolation::BroadcastTotality { dealer: id, party: honest[k] + 1 });
                }
            }
        }
        let with_share: Vec<(F, F)> =
            honest.iter().filter_map(|&p| self.share(dealer, p).map(|s| (self.x_coords[p], s))).collect();
        if let Some(&p) = honest.iter().find(|&&p| self.share(dealer, p).is_none()) {
            if !with_share.is_empty() {
                return Err(PropertyViolation::Agreement { dealer: id, party: p + 1 });
            }
            if self.is_honest(dealer) {
                return Err(PropertyViolation::Completeness { dealer: id, party: p + 1 });
            }
            return Ok(InstanceOutcome::NotCompleted);
        }
        let (xs, ys): (Vec<F>, Vec<F>) = with_share.into_iter().unzip();
        if !rs_is_codeword(&xs, &ys, self.t).unwrap_or(false) {
            return Err(PropertyViolation::Coherence { dealer: id });
        }
        let secret = self.secret(dealer).expect("instance started");
        if self.is_honest(dealer) && interpolate_at_zero(&xs[..=self.t], &ys[..=self.t]) != secret {
            return Err(PropertyViolation::WrongSecret { dealer: id });
        }
        Ok(InstanceOutcome::Completed)
    }
}

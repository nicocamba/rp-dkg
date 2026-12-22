//! The parties and the delivery loop.
//!
//! Since change 23 every party is a [`Node`]: the engine holds n of them and
//! only carries messages. It hands each one to its receiver's node and puts
//! what the node asks for (messages, timers) back into the network, in the
//! order the node gave them. A party outputs its share the first time
//! `reconstruct` gives one. What only the simulator knows (each Dealer's
//! secret, who is corrupt) stays here, outside the nodes.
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
use crate::protocol::agreement::{Consensus, Timing};
use crate::protocol::avss::deal::{AvssSessionContext, BroadcastMessage, ProximityMode, run_deal};
use crate::protocol::avss::getshare::ParticipantState;
use crate::protocol::broadcast::RbcState;
use crate::protocol::dkg::DealerSet;
pub use crate::protocol::node::BroadcastMode;
use crate::protocol::node::{Action, Node, Reaction};
use crate::wire::WireParams;

/// What only the simulator knows about one AVSS: the Dealer's secret (to
/// check the run, which no real node can do). Not printed, wiped (change 21).
struct InstanceRecord {
    secret: F,
    /// Exact or FRI: the receiver needs it to read the messages.
    mode: ProximityMode,
    /// The AVSS finished for at least one honest party.
    finished_somewhere: bool,
}

secret_type!(InstanceRecord { wipe: [secret], show: [mode, finished_somewhere] });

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
    /// One per party (change 23).
    nodes: Vec<Node>,
    /// Indexed by Dealer.
    instances: Vec<Option<InstanceRecord>>,
    network: Network,
    broadcast: BroadcastMode,
    uses_consensus: bool,
    scheduler: &'a mut dyn Scheduler,
    adversary: &'a mut dyn Adversary,
    /// Sealed links (change 20); `None`: ideal channels.
    links: Option<Links>,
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
            nodes: (0..n).map(|i| Node::new(i, n, t)).collect(),
            instances: (0..n).map(|_| None).collect(),
            network: Network::new(n),
            broadcast: BroadcastMode::default(),
            uses_consensus: false,
            scheduler,
            adversary,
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
        self.nodes = self.nodes.into_iter().map(|node| node.with_consensus(timing)).collect::<crate::Result<_>>()?;
        self.uses_consensus = true;
        Ok(self)
    }

    /// How the public Deal travels (Bracha by default). Set it before
    /// starting the instances.
    pub fn with_broadcast(mut self, mode: BroadcastMode) -> Self {
        self.broadcast = mode;
        self.nodes = self.nodes.into_iter().map(|node| node.with_broadcast(mode)).collect();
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
        for node in &mut self.nodes {
            node.open_instance(ctx)?;
        }
        self.instances[dealer] = Some(InstanceRecord { secret, mode: ctx.proximity, finished_somewhere: false });
        let reaction = self.nodes[dealer].send_deal(deal);
        self.carry_out(dealer, reaction);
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
        let (from, to, instance) = (e.from, e.to, e.instance);
        // A corrupt receiver may react on top of what its code does.
        if self.adversary.is_corrupt(to) {
            for m in self.adversary.on_receive(&e) {
                if m.from == to {
                    self.post(m);
                }
            }
        }
        let reaction = match e.payload {
            Payload::Agreement(q) => {
                if from == ORACLE {
                    self.nodes[to].accept_agreement(q);
                }
                return;
            }
            Payload::Timer(t) if from == to => self.nodes[to].on_timer(t.timer),
            Payload::Timer(_) => return,
            payload => {
                let instance = (!matches!(payload, Payload::Consensus(_))).then_some(instance);
                let Some(body) = payload.into_body() else { return };
                self.nodes[to].receive(from, instance, body)
            }
        };
        self.carry_out(to, reaction);
    }

    /// Does what node `p` asked, in its order.
    fn carry_out(&mut self, p: usize, reaction: Reaction) {
        if let Some(d) = reaction.finished
            && !self.adversary.is_corrupt(p)
            && let Some(record) = self.instances.get_mut(d).and_then(Option::as_mut)
        {
            record.finished_somewhere = true;
        }
        for action in reaction.actions {
            match action {
                Action::Send { to, instance, body } => {
                    self.send(Envelope::new(p, to, instance.unwrap_or(0), Payload::from_body(body)))
                }
                Action::SetTimer { timer, after } => self.network.set_timer(p, timer, after),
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
        self.nodes.get(party)?.broadcast_state(dealer)
    }

    pub fn participant(&self, dealer: usize, party: usize) -> Option<&ParticipantState> {
        self.nodes.get(party)?.participant(dealer)
    }

    pub fn share(&self, dealer: usize, party: usize) -> Option<F> {
        self.nodes.get(party)?.share(dealer)
    }

    /// The node of `party` (change 23).
    pub fn node(&self, party: usize) -> Option<&Node> {
        self.nodes.get(party)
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
        self.nodes.get(party)?.consensus()
    }

    pub fn uses_consensus(&self) -> bool {
        self.uses_consensus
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
        self.nodes[party].finished_order()
    }

    pub fn agreed(&self, party: usize) -> Option<&[usize]> {
        self.nodes.get(party)?.agreed()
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

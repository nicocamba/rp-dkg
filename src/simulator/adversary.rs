//! What the corrupt parties do.
//!
//! A corrupt party runs the same code as an honest one on what it receives;
//! the adversary decides what it really sends: it may withhold, change,
//! repeat or send different things to each party, inject messages at the
//! start and react to what corrupt parties receive. It cannot speak for an
//! honest party: the channels are authenticated.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::rc::Rc;

use rand::SeedableRng;
use rand::rngs::StdRng;

use super::network::{Envelope, Payload};
use crate::primitives::field::{F, random_element};
use crate::primitives::merkle::Digest;
use crate::primitives::polynomial::BivPoly;
use crate::protocol::agreement::{Message as ConsensusMessage, UacMessage};
use crate::protocol::avss::deal::{AvssSessionContext, BroadcastMessage, DealResult, ProximityProof, run_deal};
use crate::protocol::broadcast::Digestible;
use crate::runs::avss::AvssFaultPlan;

pub trait Adversary: fmt::Debug {
    /// Whether `party` (0-based) is corrupt.
    fn is_corrupt(&self, party: usize) -> bool;

    /// A corrupt Dealer may change its Deal before sending it (`t`: threshold,
    /// in case it wants to deal a second one).
    fn corrupt_deal(&mut self, _dealer: usize, _ctx: &AvssSessionContext, _t: usize, _deal: &mut DealResult) {}

    /// Messages the corrupt parties send before anything is delivered
    /// (`dealers`: the AVSS instances of the run).
    fn opening_moves(&mut self, _n: usize, _dealers: &[usize]) -> Vec<Envelope> {
        Vec::new()
    }

    /// What a corrupt party really sends instead of `msg` (empty: withheld).
    fn tamper(&mut self, msg: Envelope) -> Vec<Envelope> {
        vec![msg]
    }

    /// Extra messages a corrupt party sends when it receives `msg` (on top
    /// of what its code sends).
    fn on_receive(&mut self, _msg: &Envelope) -> Vec<Envelope> {
        Vec::new()
    }

    /// One line on what it did, for the logs.
    fn summary(&self) -> Option<String> {
        None
    }
}

/// Everyone is honest.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoAdversary;

impl Adversary for NoAdversary {
    fn is_corrupt(&self, _party: usize) -> bool {
        false
    }
}

/// Second Deal of an equivocating Dealer, for the second half of the parties.
#[derive(Clone, Debug)]
struct SecondDeal {
    n: usize,
    first: Rc<BroadcastMessage>,
    second: Rc<BroadcastMessage>,
    second_digest: Digest,
    rows: DealResult,
}

impl SecondDeal {
    fn gets_second(&self, party: usize) -> bool {
        party >= self.n / 2
    }
}

/// The fault plans of the tests (`AvssFaultPlan`, `DkgFaultPlan`) written as
/// an adversary. Inside it every index is 0-based.
#[derive(Clone, Debug)]
pub struct PlanAdversary {
    corrupt: BTreeSet<usize>,
    invalid_proof_dealers: BTreeSet<usize>,
    bad_row_dealers: BTreeSet<usize>,
    equivocating_dealers: BTreeSet<usize>,
    bad_row_receivers: BTreeSet<usize>,
    missing_row_receivers: BTreeSet<usize>,
    missing_public_receivers: BTreeSet<usize>,
    echo_withholders: BTreeSet<usize>,
    forged_echo_senders: BTreeSet<usize>,
    equivocating_echo_senders: BTreeSet<usize>,
    premature_ready_senders: BTreeSet<usize>,
    duplicate_ready_senders: BTreeSet<usize>,
    second_deals: BTreeMap<usize, SecondDeal>,
    /// Change 17: parties that send nothing in the consensus.
    silent_in_consensus: BTreeSet<usize>,
    /// Change 17: parties that send another Q to the second half in the consensus.
    equivocating_in_consensus: BTreeSet<usize>,
    /// Parties (to forge a Q of the right size).
    n: usize,
    rng: StdRng,
    counts: Counts,
}

/// Consensus faults (change 17), 0-based.
#[derive(Clone, Debug, Default)]
pub struct ConsensusFaults {
    /// Send no consensus message at all (and so never lead a view).
    pub silent: Vec<usize>,
    /// Every Q they send (proposal, votes, Commit, Adopt, Decided) goes as it
    /// is to P_1..P_{n/2} and changed (one Dealer swapped) to the rest.
    pub equivocating: Vec<usize>,
}

#[derive(Clone, Copy, Debug, Default)]
struct Counts {
    invalid_proofs: usize,
    bad_rows: usize,
    missing_rows: usize,
    missing_public: usize,
    equivocations: usize,
    wrong_replies: usize,
    silenced_consensus: usize,
    forged_consensus: usize,
    withheld_echoes: usize,
    corrupted_echoes: usize,
    extra_ready: usize,
}

fn zero_based(ids: &[usize]) -> BTreeSet<usize> {
    ids.iter().filter(|&&id| id >= 1).map(|id| id - 1).collect()
}

/// Dealers (0-based) with each kind of Dealer fault.
#[derive(Clone, Debug, Default)]
pub struct DealerFaults {
    /// Publish an invalid proximity proof.
    pub invalid_proof: Vec<usize>,
    /// Send wrong rows to `plan.bad_row_receivers`, and no row or no public
    /// part to `plan.missing_row_receivers` / `plan.missing_public_receivers`.
    pub bad_rows: Vec<usize>,
    /// Change 16: deal twice and send the first public part (and rows) to
    /// P_1..P_{n/2} and the second to the rest. Its corrupt helpers back the
    /// second version in the broadcast and answer requests with the first.
    pub equivocating: Vec<usize>,
}

impl PlanAdversary {
    /// `plan` uses 1-based ids; `dealers` and `extra_corrupt` are 0-based.
    pub fn new(plan: &AvssFaultPlan, dealers: &DealerFaults, extra_corrupt: &[usize]) -> Self {
        let set = |v: &[usize]| v.iter().copied().collect::<BTreeSet<usize>>();
        let mut a = PlanAdversary {
            corrupt: BTreeSet::new(),
            invalid_proof_dealers: set(&dealers.invalid_proof),
            bad_row_dealers: set(&dealers.bad_rows),
            equivocating_dealers: set(&dealers.equivocating),
            bad_row_receivers: zero_based(&plan.bad_row_receivers),
            missing_row_receivers: zero_based(&plan.missing_row_receivers),
            missing_public_receivers: zero_based(&plan.missing_public_receivers),
            echo_withholders: zero_based(&plan.echo_withholders),
            forged_echo_senders: zero_based(&plan.forged_echo_senders),
            equivocating_echo_senders: zero_based(&plan.equivocating_echo_senders),
            premature_ready_senders: zero_based(&plan.premature_ready_senders),
            duplicate_ready_senders: zero_based(&plan.duplicate_ready_senders),
            second_deals: BTreeMap::new(),
            silent_in_consensus: BTreeSet::new(),
            equivocating_in_consensus: BTreeSet::new(),
            n: 0,
            // The adversary's own randomness (second Deals): fixed, so runs repeat.
            rng: StdRng::seed_from_u64(0xADD),
            counts: Counts::default(),
        };
        let mut corrupt: BTreeSet<usize> = extra_corrupt.iter().copied().collect();
        for s in [
            &a.invalid_proof_dealers,
            &a.bad_row_dealers,
            &a.equivocating_dealers,
            &a.echo_withholders,
            &a.forged_echo_senders,
            &a.equivocating_echo_senders,
            &a.premature_ready_senders,
            &a.duplicate_ready_senders,
        ] {
            corrupt.extend(s);
        }
        a.corrupt = corrupt;
        a
    }

    /// Adds consensus faults (their parties become corrupt).
    pub fn with_consensus_faults(mut self, n: usize, faults: &ConsensusFaults) -> Self {
        self.n = n;
        self.silent_in_consensus = faults.silent.iter().copied().collect();
        self.equivocating_in_consensus = faults.equivocating.iter().copied().collect();
        self.corrupt.extend(faults.silent.iter().chain(&faults.equivocating));
        self
    }

    /// Q with its last Dealer replaced by the first one missing (same size).
    fn forge(&self, q: &[usize]) -> Vec<usize> {
        let mut forged = q.to_vec();
        if let (Some(last), Some(missing)) = (forged.last_mut(), (0..self.n).find(|d| !q.contains(d))) {
            *last = missing;
        }
        forged.sort_unstable();
        forged
    }

    /// The plan of one AVSS with Dealer `dealer` (0-based): the Dealer
    /// faults of the plan are its own.
    pub fn for_avss(plan: &AvssFaultPlan, dealer: usize) -> Self {
        let mine = |on: bool| if on { vec![dealer] } else { Vec::new() };
        let rows = !plan.bad_row_receivers.is_empty()
            || !plan.missing_row_receivers.is_empty()
            || !plan.missing_public_receivers.is_empty();
        let dealers = DealerFaults {
            invalid_proof: mine(plan.corrupt_dealer_proximity_proof),
            bad_rows: mine(rows),
            equivocating: mine(plan.equivocating_dealer),
        };
        PlanAdversary::new(plan, &dealers, &[])
    }
}

/// psi of degree t+1 in X (exact mode) or a wrong final FRI value: in both
/// modes every honest party rejects the public Deal.
fn break_proof(deal: &mut DealResult) {
    let one = F::from(1u64);
    match &mut deal.broadcast.proof {
        ProximityProof::Exact { psi } => {
            let mut coeffs = psi.coeffs_x().to_vec();
            coeffs.push(vec![one; coeffs[0].len()]);
            *psi = BivPoly::from_coeffs(coeffs);
        }
        ProximityProof::Fri { pi, .. } => pi.final_value += one,
    }
}

impl Adversary for PlanAdversary {
    fn is_corrupt(&self, party: usize) -> bool {
        self.corrupt.contains(&party)
    }

    fn corrupt_deal(&mut self, dealer: usize, ctx: &AvssSessionContext, t: usize, deal: &mut DealResult) {
        if self.invalid_proof_dealers.contains(&dealer) {
            break_proof(deal);
            self.counts.invalid_proofs += 1;
        }
        if self.bad_row_dealers.contains(&dealer) {
            for &p in &self.bad_row_receivers {
                if let Some(row) = deal.private.get_mut(p) {
                    row.a_i[0] += F::from(1u64);
                    self.counts.bad_rows += 1;
                }
            }
        }
        if self.equivocating_dealers.contains(&dealer) {
            let n = deal.private.len();
            let secret = random_element(&mut self.rng);
            let rows = run_deal(secret, n, t, ctx, &mut self.rng).expect("same parameters as the first Deal");
            let second = Rc::new(rows.broadcast.clone());
            self.second_deals.insert(
                dealer,
                SecondDeal { n, first: Rc::new(deal.broadcast.clone()), second_digest: second.digest(), second, rows },
            );
            self.counts.equivocations += 1;
        }
    }

    fn opening_moves(&mut self, n: usize, dealers: &[usize]) -> Vec<Envelope> {
        let mut moves = Vec::new();
        for &p in &self.premature_ready_senders {
            let copies = if self.duplicate_ready_senders.contains(&p) { 2 } else { 1 };
            for &d in dealers {
                for to in 0..n {
                    for _ in 0..copies {
                        moves.push(Envelope::new(p, to, d, Payload::Ready));
                    }
                }
            }
        }
        self.counts.extra_ready += moves.len();
        moves
    }

    fn tamper(&mut self, mut msg: Envelope) -> Vec<Envelope> {
        let (from, to, instance) = (msg.from, msg.to, msg.instance);
        if let Payload::Consensus(m) = &mut msg.payload {
            if self.silent_in_consensus.contains(&from) {
                self.counts.silenced_consensus += 1;
                return Vec::new();
            }
            if self.equivocating_in_consensus.contains(&from) && to >= self.n / 2 {
                let forged = |q: &mut Vec<usize>, a: &Self| *q = a.forge(q);
                match m {
                    ConsensusMessage::Propose { value, .. } | ConsensusMessage::Decided(value) => forged(value, self),
                    ConsensusMessage::Uac { msg: UacMessage::Vote(q) | UacMessage::Commit(q), .. } => forged(q, self),
                    ConsensusMessage::Uac { msg: UacMessage::Cand(Some(q)) | UacMessage::Adopt(Some(q)), .. } => {
                        forged(q, self)
                    }
                    ConsensusMessage::Uac { .. } | ConsensusMessage::Active { .. } => {}
                }
                self.counts.forged_consensus += 1;
            }
            return vec![msg];
        }
        let dealer_faults = self.bad_row_dealers.contains(&from) && from == instance;
        if let Some(sd) = self.second_deals.get(&instance) {
            match &mut msg.payload {
                // The equivocating Dealer: the second version to the second half.
                Payload::PublicDeal(b) if from == instance && sd.gets_second(to) => *b = Rc::clone(&sd.second),
                Payload::PrivateRow(row) if from == instance && sd.gets_second(to) => {
                    *row = sd.rows.private[to].clone();
                }
                // Its helpers back the second version in the broadcast.
                Payload::BcEcho(h) | Payload::BcReady(h) => *h = sd.second_digest,
                _ => {}
            }
        }
        match &mut msg.payload {
            Payload::PublicDeal(_) if dealer_faults && self.missing_public_receivers.contains(&to) => {
                self.counts.missing_public += 1;
                return Vec::new();
            }
            Payload::PrivateRow(_) if dealer_faults && self.missing_row_receivers.contains(&to) => {
                self.counts.missing_rows += 1;
                return Vec::new();
            }
            Payload::Echo(_) if self.echo_withholders.contains(&from) => {
                self.counts.withheld_echoes += 1;
                return Vec::new();
            }
            Payload::Echo(echo) => {
                let equivocate = self.equivocating_echo_senders.contains(&from) && (to + 1) % 2 == 0;
                if self.forged_echo_senders.contains(&from) || equivocate {
                    // Breaks its paths in c_phi_Y and (or the check) in psi.
                    echo.a_ij += F::from(1u64);
                    self.counts.corrupted_echoes += 1;
                }
            }
            Payload::Ready if self.duplicate_ready_senders.contains(&from) => {
                self.counts.extra_ready += 1;
                return vec![msg.clone(), msg];
            }
            _ => {}
        }
        vec![msg]
    }

    fn on_receive(&mut self, msg: &Envelope) -> Vec<Envelope> {
        // Asked for the second version of an equivocating Dealer, a corrupt
        // party answers at once with the first one (a wrong Reply).
        let Payload::BcRequest(h) = msg.payload else { return Vec::new() };
        match self.second_deals.get(&msg.instance) {
            Some(sd) if h == sd.second_digest => {
                self.counts.wrong_replies += 1;
                vec![Envelope::new(msg.to, msg.from, msg.instance, Payload::BcReply(Rc::clone(&sd.first)))]
            }
            _ => Vec::new(),
        }
    }

    fn summary(&self) -> Option<String> {
        let c = self.counts;
        let items = [
            (c.invalid_proofs, "invalid proximity proofs"),
            (c.equivocations, "equivocating Dealers"),
            (c.bad_rows, "wrong private rows"),
            (c.missing_rows, "private rows never sent"),
            (c.missing_public, "public Deals never sent"),
            (c.wrong_replies, "wrong broadcast replies"),
            (c.withheld_echoes, "Echo withheld"),
            (c.corrupted_echoes, "Echo corrupted"),
            (c.extra_ready, "premature or duplicate Ready"),
            (c.silenced_consensus, "consensus messages withheld"),
            (c.forged_consensus, "consensus messages with a forged Q"),
        ];
        let parts: Vec<String> = items.iter().filter(|(k, _)| *k != 0).map(|(k, what)| format!("{k} {what}")).collect();
        (!parts.is_empty()).then(|| parts.join(", "))
    }
}

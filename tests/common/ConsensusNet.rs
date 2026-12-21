//! A small timed network for the consensus alone: messages, timers, GST,
//! late inputs and corrupt parties. Values are numbers; party p's input is p.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};

use dkg_avss::protocol::agreement::{Consensus, Message, Output, Timer, Timing, UacMessage};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

/// Values at or above this are invalid for every honest party.
pub const INVALID: u64 = 1000;

/// What the corrupt parties do with what their code sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Byz {
    /// Send nothing.
    Silent,
    /// Every value goes to the even parties as it is and changed (but still
    /// valid) to the odd ones.
    Equivocate,
    /// Equivocate, and on top send random messages for random views.
    Chaos,
    /// Change every value to an invalid one.
    Invalid,
    /// Change every value to this one (valid), for everybody.
    Lie(u64),
}

/// Extra delay for a message (from, to): to build a precise schedule.
pub type DelayRule = fn(&Message<u64>, usize, usize) -> Option<u64>;

#[derive(Clone, Debug)]
pub struct Config {
    pub n: usize,
    pub f: usize,
    pub corrupt: Vec<usize>,
    pub byz: Byz,
    pub seed: u64,
    pub timing: Timing,
    /// Global stabilization time: from then on delays are in [1, Δ].
    pub gst: u64,
    /// Before GST a delay is in [1, pre_gst_delay] (and never past GST + Δ).
    pub pre_gst_delay: u64,
    /// Before GST timers fire at random (anywhere in [0, 2 · duration]).
    pub early_timers: bool,
    /// When each party gets its input (default: 0).
    pub start: Vec<u64>,
    /// From when each party considers the values valid (default: 0).
    pub valid_from: Vec<u64>,
    pub max_events: usize,
    /// If it returns `Some(d)`, the message takes exactly `d`.
    pub rule: Option<DelayRule>,
    /// Parties cut off until GST: what they send or receive before GST
    /// arrives just after it.
    pub isolated: Vec<usize>,
    /// The network delivers every message twice.
    pub duplicate: bool,
}

impl Config {
    pub fn new(n: usize, f: usize, seed: u64) -> Self {
        Config {
            n,
            f,
            corrupt: Vec::new(),
            byz: Byz::Silent,
            seed,
            // A short ρ (2Δ): more retransmissions, more interleavings to test.
            timing: Timing { delta: 10, validity_slack: 60, rho: 20 },
            gst: 0,
            pre_gst_delay: 10,
            early_timers: false,
            start: vec![0; n],
            valid_from: vec![0; n],
            max_events: 2_000_000,
            rule: None,
            isolated: Vec::new(),
            duplicate: false,
        }
    }
}

#[derive(Clone, Debug)]
enum Event {
    Msg { from: usize, to: usize, msg: Message<u64> },
    Timer { party: usize, timer: Timer },
    Start { party: usize },
    Recheck { party: usize },
}

#[derive(Debug, Default)]
pub struct Report {
    /// (value, time) of each party's decision.
    pub decisions: Vec<Option<(u64, u64)>>,
    pub halted: Vec<bool>,
    /// View whose UAC committed the decision (None: decided via Decided messages).
    pub decided_views: Vec<Option<u64>>,
    /// Messages sent by honest parties, by type.
    pub honest_messages: BTreeMap<&'static str, usize>,
    pub events: usize,
    pub end_time: u64,
    /// Per party: the most messages it kept at once ([`Consensus::stored_messages`]).
    pub peak_stored: Vec<usize>,
    /// Per party: the most UAC instances it had alive at once.
    pub peak_window: Vec<usize>,
    /// Per party: the highest view with a live instance it reached.
    pub top_view: Vec<u64>,
}

impl Report {
    pub fn honest_decisions(&self, cfg: &Config) -> Vec<Option<(u64, u64)>> {
        (0..cfg.n).filter(|p| !cfg.corrupt.contains(p)).map(|p| self.decisions[p]).collect()
    }

    /// Safety: no two honest parties decided different values, and the value is valid.
    pub fn check_safety(&self, cfg: &Config) {
        let values: Vec<u64> = self.honest_decisions(cfg).iter().flatten().map(|d| d.0).collect();
        if let Some(&v) = values.first() {
            assert!(values.iter().all(|&w| w == v), "seed {}: honest parties decided {values:?}", cfg.seed);
            assert!(v < INVALID, "seed {}: an invalid value {v} was decided", cfg.seed);
        }
    }

    /// Liveness: every honest party decided and stopped.
    pub fn check_all_decided(&self, cfg: &Config) {
        for p in (0..cfg.n).filter(|p| !cfg.corrupt.contains(p)) {
            assert!(self.decisions[p].is_some(), "seed {}: P{p} never decided", cfg.seed);
            assert!(self.halted[p], "seed {}: P{p} decided but did not stop", cfg.seed);
        }
    }

    pub fn last_decision_time(&self, cfg: &Config) -> u64 {
        self.honest_decisions(cfg).iter().flatten().map(|d| d.1).max().unwrap_or(0)
    }
}

fn kind(m: &Message<u64>) -> &'static str {
    match m {
        Message::Propose { .. } => "Propose",
        Message::Uac { msg: UacMessage::Vote(_), .. } => "Vote",
        Message::Uac { msg: UacMessage::Cand(_), .. } => "Cand",
        Message::Uac { msg: UacMessage::Adopt(_), .. } => "Adopt",
        Message::Uac { msg: UacMessage::Commit(_), .. } => "Commit",
        Message::Active { .. } => "Active",
        Message::Decided(_) => "Decided",
    }
}

fn change(m: &Message<u64>, f: impl Fn(u64) -> u64) -> Message<u64> {
    let opt = |x: &Option<u64>| x.map(&f);
    match m {
        Message::Propose { view, value } => Message::Propose { view: *view, value: f(*value) },
        Message::Uac { view, msg } => Message::Uac {
            view: *view,
            msg: match msg {
                UacMessage::Vote(x) => UacMessage::Vote(f(*x)),
                UacMessage::Commit(x) => UacMessage::Commit(f(*x)),
                UacMessage::Cand(x) => UacMessage::Cand(opt(x)),
                UacMessage::Adopt(x) => UacMessage::Adopt(opt(x)),
            },
        },
        Message::Active { view } => Message::Active { view: *view },
        Message::Decided(x) => Message::Decided(f(*x)),
    }
}

struct Net<'c> {
    cfg: &'c Config,
    parties: Vec<Consensus<u64>>,
    queue: BinaryHeap<Reverse<(u64, u64, usize)>>,
    events: Vec<Option<Event>>,
    now: u64,
    rng: StdRng,
    report: Report,
}

impl Net<'_> {
    fn push(&mut self, at: u64, e: Event) {
        let id = self.events.len();
        self.events.push(Some(e));
        self.queue.push(Reverse((at, id as u64, id)));
    }

    fn delay(&mut self) -> u64 {
        let (gst, delta) = (self.cfg.gst, self.cfg.timing.delta);
        if self.now >= gst {
            self.rng.gen_range(1..=delta)
        } else {
            let latest = gst + delta - self.now;
            self.rng.gen_range(1..=self.cfg.pre_gst_delay.min(latest).max(1))
        }
    }

    fn send(&mut self, from: usize, to: usize, msg: Message<u64>) {
        let copies = if self.cfg.duplicate { 2 } else { 1 };
        for _ in 0..copies {
            let ruled = self.cfg.rule.and_then(|r| r(&msg, from, to));
            let mut at = self.now + ruled.unwrap_or_else(|| self.delay());
            let cut = self.cfg.isolated.contains(&from) || self.cfg.isolated.contains(&to);
            if cut && self.now < self.cfg.gst {
                at = self.cfg.gst + self.rng.gen_range(1..=self.cfg.timing.delta);
            }
            self.push(at, Event::Msg { from, to, msg: msg.clone() });
        }
    }

    fn apply(&mut self, p: usize, out: Output<u64>) {
        let (n, corrupt) = (self.cfg.n, self.cfg.corrupt.contains(&p));
        if let Some(v) = out.decided {
            self.report.decisions[p] = Some((v, self.now));
        }
        for (timer, duration) in out.timers {
            let d = if self.cfg.early_timers && self.now < self.cfg.gst {
                self.rng.gen_range(0..=2 * duration)
            } else {
                duration
            };
            self.push(self.now + d, Event::Timer { party: p, timer });
        }
        for msg in out.broadcast {
            if !corrupt {
                *self.report.honest_messages.entry(kind(&msg)).or_default() += n;
                for j in 0..n {
                    self.send(p, j, msg.clone());
                }
                continue;
            }
            match self.cfg.byz {
                Byz::Silent => {}
                Byz::Invalid => {
                    for j in 0..n {
                        self.send(p, j, change(&msg, |x| INVALID + x));
                    }
                }
                Byz::Lie(value) => {
                    for j in 0..n {
                        self.send(p, j, change(&msg, |_| value));
                    }
                }
                Byz::Equivocate | Byz::Chaos => {
                    for j in 0..n {
                        let m = if j % 2 == 0 { msg.clone() } else { change(&msg, |x| (x + 1 + p as u64) % n as u64) };
                        self.send(p, j, m);
                    }
                    if self.cfg.byz == Byz::Chaos {
                        for _ in 0..3 {
                            let view = self.rng.gen_range(0..6u64);
                            let x = self.rng.gen_range(0..n as u64);
                            let pick = self.rng.gen_range(0..6);
                            let m = match pick {
                                0 => Message::Propose { view, value: x },
                                1 => Message::Uac { view, msg: UacMessage::Vote(x) },
                                2 => Message::Uac { view, msg: UacMessage::Cand(Some(x)) },
                                3 => Message::Uac { view, msg: UacMessage::Adopt(None) },
                                4 => Message::Active { view },
                                _ => Message::Uac { view, msg: UacMessage::Commit(x) },
                            };
                            let j = self.rng.gen_range(0..n);
                            self.send(p, j, m);
                        }
                    }
                }
            }
        }
        let halted = self.parties[p].is_halted();
        if halted && !self.report.halted[p] && !corrupt {
            // An honest party only stops once n - 2f honest parties decided
            // (they will make everyone else decide).
            let honest_decided =
                (0..n).filter(|q| !self.cfg.corrupt.contains(q) && self.report.decisions[*q].is_some()).count();
            assert!(
                honest_decided >= n - 2 * self.cfg.f,
                "seed {}: P{p} stopped when only {honest_decided} honest parties had decided",
                self.cfg.seed
            );
        }
        self.report.halted[p] = halted;
        self.report.decided_views[p] = self.parties[p].decided_view();
        let c = &self.parties[p];
        let window = c.active_views();
        self.report.peak_stored[p] = self.report.peak_stored[p].max(c.stored_messages());
        self.report.peak_window[p] = self.report.peak_window[p].max(window.len());
        self.report.top_view[p] = self.report.top_view[p].max(window.last().copied().unwrap_or(0));
    }
}

pub fn run(cfg: &Config) -> Report {
    let n = cfg.n;
    let mut net = Net {
        cfg,
        parties: (0..n).map(|p| Consensus::new(p, n, cfg.f, cfg.timing).unwrap()).collect(),
        queue: BinaryHeap::new(),
        events: Vec::new(),
        now: 0,
        rng: StdRng::seed_from_u64(cfg.seed),
        report: Report {
            decisions: vec![None; n],
            halted: vec![false; n],
            decided_views: vec![None; n],
            peak_stored: vec![0; n],
            peak_window: vec![0; n],
            top_view: vec![0; n],
            ..Report::default()
        },
    };
    for p in 0..n {
        net.push(cfg.start[p], Event::Start { party: p });
        if cfg.valid_from[p] > 0 {
            net.push(cfg.valid_from[p], Event::Recheck { party: p });
        }
    }
    while let Some(Reverse((at, _, id))) = net.queue.pop() {
        net.report.events += 1;
        if net.report.events > cfg.max_events {
            break;
        }
        net.now = at;
        let event = net.events[id].take().expect("each event is delivered once");
        let p = match &event {
            Event::Msg { to, .. } => *to,
            Event::Timer { party, .. } | Event::Start { party } | Event::Recheck { party } => *party,
        };
        let valid_from = cfg.valid_from[p];
        let now = net.now;
        let valid = move |x: &u64| *x < INVALID && now >= valid_from;
        let out = match event {
            Event::Msg { from, msg, .. } => net.parties[p].receive(from, msg, &valid),
            Event::Timer { timer, .. } => net.parties[p].on_timer(timer, &valid),
            Event::Start { .. } => net.parties[p].start(p as u64, &valid),
            Event::Recheck { .. } => net.parties[p].recheck(&valid),
        };
        net.apply(p, out);
    }
    net.report.end_time = net.now;
    net.report
}

/// Number of seeds per test (`DKG_SIM_SEEDS` multiplies it).
pub fn seeds(base: u64) -> u64 {
    base * std::env::var("DKG_SIM_SEEDS").ok().and_then(|s| s.parse().ok()).unwrap_or(1)
}

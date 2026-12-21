//! Consensus by repeated UAC (Figure 2 of the paper), plus termination.
//!
//! Views 0, 1, 2... each with a leader (round robin) and its own UAC
//! instance. Each party keeps a **lock**: the value that may have been
//! decided in an earlier view (`None` = "safe": nothing may have been).
//!
//! - Entering a view, its leader proposes its lock, or its own input if safe.
//! - A party votes the proposal in the view's UAC only if it is valid and
//!   does not contradict its lock (lock = proposal, or lock safe).
//! - If no valid proposal arrives in time (`timer_propose`), it votes its
//!   lock or its own input.
//! - UAC `commit(x)`: decide x and lock x.
//! - first UAC `adopt(x)`: lock x (x may have been decided in this view).
//! - UAC `adopt(⊥)`, or two different adopts in the same view: no value was
//!   decided there; unlock (lock = safe).
//! - After an output of the current view's UAC, wait `timer_commit` (so the
//!   others can catch up) and move to the next view.
//!
//! Termination (ours, not in the paper; it does not touch safety): a party
//! that decides x sends `Decided(x)`. f + 1 `Decided(x)` mean an honest party
//! decided x, so x can be decided too; n - f `Decided(x)` mean every honest
//! party will decide x, so the party stops (it halts and sends nothing more).
//!
//! External validity: `valid(x)` may become true later at a party (for the
//! DKG: once the AVSS of every Dealer of x finished there). A proposal that is
//! not valid yet waits; [`Consensus::recheck`] re-evaluates it. The proposal
//! timer has an extra margin (`Timing::validity_slack`) for this.
//!
//! Bounded memory (§6 of the paper, change 19). A **UAC manager** keeps only
//! two UAC instances alive, those of views v - 1 and v (v - 1 so that a party
//! one view behind can still finish it). Older instances are stopped and never
//! restarted; messages for a view without a live instance are dropped. Each
//! party announces the highest view it runs (`Active(v)`). When f + 1 parties
//! announce v+ or more, an honest party is there: a party below jumps its
//! window to {v+ - 1, v+} instead of walking through every view. Since
//! dropped messages would otherwise be lost, every party sends again what it
//! sent in its live instances every ρ (`TimerKind::Retransmit`), with its
//! `Active` (and its `Decided`, ours). Of the leaders' proposals only the one
//! with the highest view of each party is kept, and of `Decided` only the
//! first of each party. Nothing is kept from before the start except those
//! proposals, the `Active` views and the `Decided`. Memory: O(n) per party.
//!
//! The state machine never reads a clock: it asks for timers (`Output::timers`)
//! and is told when they expire ([`Consensus::on_timer`]).

use std::collections::{BTreeMap, VecDeque};

use super::adopt_commit::{AdoptCommit, UacMessage, UacOutput};

/// A consensus message. Every message is broadcast to all the parties.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message<V> {
    Propose {
        view: u64,
        value: V,
    },
    Uac {
        view: u64,
        msg: UacMessage<V>,
    },
    /// The highest view the sender runs a UAC instance for (UAC manager).
    Active {
        view: u64,
    },
    Decided(V),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TimerKind {
    Propose,
    Commit,
    /// Every ρ: send again what the live instances sent.
    Retransmit,
}

/// A timer request. Only the last one of each kind counts: older ones
/// (stopped or restarted) are ignored when they fire.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timer {
    pub kind: TimerKind,
    pub generation: u64,
}

/// Durations, in the time unit of the network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timing {
    /// Δ: known bound on the message delay after GST.
    pub delta: u64,
    /// Extra wait for a proposal that becomes valid later (DKG: the time for
    /// an AVSS that finished at the leader to finish everywhere).
    pub validity_slack: u64,
    /// ρ: period of the retransmissions (O(Δ) in the paper). Default 5Δ:
    /// longer than a good-case run, so then nothing is sent twice.
    pub rho: u64,
}

impl Default for Timing {
    fn default() -> Self {
        Timing { delta: 10, validity_slack: 60, rho: 50 }
    }
}

impl Timing {
    /// UAC deadlines of the paper's implementation (§5): D2 = 2Δ, D3 = 3Δ.
    fn d2(&self) -> u64 {
        2 * self.delta
    }

    fn d3(&self) -> u64 {
        3 * self.delta
    }

    /// τc = Δ + ρ + D3 + D2 (Figure 2, bounded-space version).
    pub fn commit_timeout(&self) -> u64 {
        self.delta + self.rho + self.d3() + self.d2()
    }

    /// τp = Δ + ρ + D3 + τc + max(Δ, ρ + D3), plus the validity margin.
    pub fn propose_timeout(&self) -> u64 {
        self.delta
            + self.rho
            + self.d3()
            + self.commit_timeout()
            + self.delta.max(self.rho + self.d3())
            + self.validity_slack
    }

    /// ρ, at least 1 (a period of 0 would retransmit without end).
    pub fn retransmit_period(&self) -> u64 {
        self.rho.max(1)
    }
}

/// What the party asks for after an event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Output<V> {
    /// To send to every party (the sender included).
    pub broadcast: Vec<Message<V>>,
    /// Timers to start: (timer, duration).
    pub timers: Vec<(Timer, u64)>,
    /// Set the first time the party decides.
    pub decided: Option<V>,
}

impl<V> Default for Output<V> {
    fn default() -> Self {
        Output { broadcast: Vec::new(), timers: Vec::new(), decided: None }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct TimerState {
    generation: u64,
    running: bool,
    expired: bool,
}

/// Views from messages above this are ignored: they could not be reached in
/// practice, and the wire format writes a view in 32 bits (change 20; until
/// then the cap was 2^40).
pub const MAX_VIEW: u64 = u32::MAX as u64;

/// The consensus state of one party.
#[derive(Clone, Debug)]
pub struct Consensus<V> {
    me: usize,
    n: usize,
    f: usize,
    timing: Timing,
    /// Own input; `None` until [`Consensus::start`].
    val: Option<V>,
    view: i64,
    lock: Option<V>,
    locked_view: i64,
    proposed_view: i64,
    timer_commit_view: i64,
    propose_timer: TimerState,
    commit_timer: TimerState,
    retransmit_timer: TimerState,
    next_generation: u64,
    /// Per party: its proposal (as leader) with the highest view.
    proposals: Vec<Option<(u64, V)>>,
    /// The live UAC instances (the manager's `active`): one or two
    /// consecutive views.
    uac: BTreeMap<u64, AdoptCommit<V>>,
    /// Per party: the highest view announced in `Active` (`views` of the paper).
    views: Vec<i64>,
    decided: Option<V>,
    decided_view: Option<u64>,
    /// Per party: the first `Decided` value it sent.
    decided_by: Vec<Option<V>>,
    halted: bool,
}

/// Work items of one event (UAC outputs may trigger more UAC calls).
enum Work<V> {
    Uac(u64, UacOutput<V>),
}

impl<V: Clone + Ord + std::fmt::Debug> Consensus<V> {
    pub fn new(me: usize, n: usize, f: usize, timing: Timing) -> crate::Result<Self> {
        if n < 3 * f + 1 || me >= n {
            return Err(crate::Error::InvalidArgument("consensus needs n >= 3f+1 and me < n"));
        }
        Ok(Consensus {
            me,
            n,
            f,
            timing,
            val: None,
            view: -1,
            lock: None,
            locked_view: -1,
            proposed_view: -1,
            timer_commit_view: -1,
            propose_timer: TimerState::default(),
            commit_timer: TimerState::default(),
            retransmit_timer: TimerState::default(),
            next_generation: 0,
            proposals: vec![None; n],
            uac: BTreeMap::new(),
            views: vec![-1; n],
            decided: None,
            decided_view: None,
            decided_by: vec![None; n],
            halted: false,
        })
    }

    /// The leader of view `v` (round robin).
    pub fn leader(&self, v: u64) -> usize {
        (v % self.n as u64) as usize
    }

    pub fn is_started(&self) -> bool {
        self.val.is_some()
    }

    pub fn decided(&self) -> Option<&V> {
        self.decided.as_ref()
    }

    /// The view whose UAC committed the decision (`None` if decided through
    /// `Decided` messages or not decided).
    pub fn decided_view(&self) -> Option<u64> {
        self.decided_view
    }

    pub fn is_halted(&self) -> bool {
        self.halted
    }

    /// Current view (`None` before the start).
    pub fn view(&self) -> Option<u64> {
        (self.view >= 0).then_some(self.view as u64)
    }

    /// Current lock (`None` = safe).
    pub fn locked_value(&self) -> Option<&V> {
        self.lock.as_ref()
    }

    /// Views with a live UAC instance (at most two, consecutive).
    pub fn active_views(&self) -> Vec<u64> {
        self.uac.keys().copied().collect()
    }

    /// Messages kept from the other parties: UAC messages of the live
    /// instances, proposals and `Decided`. At most 2 · 11n + 2n.
    pub fn stored_messages(&self) -> usize {
        self.uac.values().map(AdoptCommit::stored_messages).sum::<usize>()
            + self.proposals.iter().flatten().count()
            + self.decided_by.iter().flatten().count()
    }

    /// Starts with input `x` (must be valid here). Messages received before
    /// are processed now.
    pub fn start(&mut self, x: V, valid: &dyn Fn(&V) -> bool) -> Output<V> {
        let mut out = Output::default();
        if self.halted || self.val.is_some() {
            return out;
        }
        self.val = Some(x);
        self.new_view(0, &mut out);
        self.start_timer(TimerKind::Retransmit, &mut out);
        // `Active` received before the start.
        self.follow_others(&mut out);
        self.settle(valid, &mut out);
        out
    }

    /// A message from party `from` (authenticated channel).
    pub fn receive(&mut self, from: usize, msg: Message<V>, valid: &dyn Fn(&V) -> bool) -> Output<V> {
        let mut out = Output::default();
        if self.halted || from >= self.n {
            return out;
        }
        self.handle(from, msg, &mut out);
        if self.val.is_some() {
            self.settle(valid, &mut out);
        }
        out
    }

    /// A timer expired.
    pub fn on_timer(&mut self, timer: Timer, valid: &dyn Fn(&V) -> bool) -> Output<V> {
        let mut out = Output::default();
        if self.halted || self.val.is_none() {
            return out;
        }
        let state = match timer.kind {
            TimerKind::Propose => &mut self.propose_timer,
            TimerKind::Commit => &mut self.commit_timer,
            TimerKind::Retransmit => &mut self.retransmit_timer,
        };
        if !(state.running && state.generation == timer.generation) {
            return out;
        }
        state.running = false;
        state.expired = true;
        if timer.kind == TimerKind::Retransmit {
            self.retransmit(&mut out);
        } else {
            self.settle(valid, &mut out);
        }
        out
    }

    /// `valid` may have changed (for example an AVSS finished): re-evaluates
    /// a pending proposal.
    pub fn recheck(&mut self, valid: &dyn Fn(&V) -> bool) -> Output<V> {
        let mut out = Output::default();
        if !self.halted && self.val.is_some() {
            self.settle(valid, &mut out);
        }
        out
    }

    // ----- internals -----

    fn handle(&mut self, from: usize, msg: Message<V>, out: &mut Output<V>) {
        match msg {
            Message::Propose { view, value } => {
                // Only the leader's, and of each leader only the highest view.
                let newer = self.proposals[from].as_ref().is_none_or(|(v, _)| *v < view);
                if view <= MAX_VIEW && from == self.leader(view) && newer {
                    self.proposals[from] = Some((view, value));
                }
            }
            Message::Uac { view, msg } => {
                // Only for a live instance (and so never before the start).
                if let Some(inst) = self.uac.get_mut(&view) {
                    let o = inst.receive(from, msg);
                    self.run(vec![Work::Uac(view, o)], out);
                }
            }
            Message::Active { view } => {
                if view <= MAX_VIEW && self.views[from] < view as i64 {
                    self.views[from] = view as i64;
                    if self.val.is_some() {
                        self.follow_others(out);
                    }
                }
            }
            Message::Decided(x) => {
                if self.decided_by[from].is_some() {
                    return;
                }
                self.decided_by[from] = Some(x.clone());
                let count = self.decided_by.iter().flatten().filter(|y| **y == x).count();
                if count > self.f {
                    self.decide(x.clone(), None, out);
                }
                if count >= self.n - self.f && self.decided.as_ref() == Some(&x) {
                    self.halted = true;
                    self.propose_timer.running = false;
                    self.commit_timer.running = false;
                    self.retransmit_timer.running = false;
                }
            }
        }
    }

    // ----- UAC manager (Figure 6) -----

    /// initialize(v): a party entering view v moves its window up to v.
    fn initialize(&mut self, view: u64, out: &mut Output<V>) {
        if self.uac.keys().all(|&w| w < view) {
            self.start_instance(view, out);
        }
    }

    /// The window becomes {v - 1, v} ({0} for v = 0), and the party says so.
    fn start_instance(&mut self, view: u64, out: &mut Output<V>) {
        let (n, f) = (self.n, self.f);
        let lowest = view.saturating_sub(1);
        self.uac.retain(|&w, _| w >= lowest);
        for w in lowest..=view {
            self.uac.entry(w).or_insert_with(|| AdoptCommit::new(n, f).expect("n >= 3f+1 checked"));
        }
        out.broadcast.push(Message::Active { view });
    }

    /// v+: the (f + 1)-th highest announced view. f + 1 parties run it or
    /// more, so an honest one does. If the window is below, jump to it.
    fn follow_others(&mut self, out: &mut Output<V>) {
        let mut views = self.views.clone();
        views.sort_unstable_by(|a, b| b.cmp(a));
        let v_plus = views[self.f];
        if v_plus >= 0 && self.uac.keys().all(|&w| (w as i64) < v_plus) {
            self.start_instance(v_plus as u64, out);
        }
    }

    /// Every ρ: what the live instances sent, `Active` and `Decided`, again.
    fn retransmit(&mut self, out: &mut Output<V>) {
        for (&view, inst) in &self.uac {
            out.broadcast.extend(inst.sent().iter().cloned().map(|msg| Message::Uac { view, msg }));
        }
        if let Some(&view) = self.uac.keys().next_back() {
            out.broadcast.push(Message::Active { view });
        }
        if let Some(x) = &self.decided {
            out.broadcast.push(Message::Decided(x.clone()));
        }
        self.start_timer(TimerKind::Retransmit, out);
    }

    /// UAC[view].propose(x); nothing if the instance is not live (after a
    /// jump the party may still be in a view whose instance was stopped).
    fn propose_in(&mut self, view: u64, x: V) -> Option<Work<V>> {
        self.uac.get_mut(&view).map(|inst| Work::Uac(view, inst.propose(x)))
    }

    /// Processes UAC outputs (and the UAC calls they cause) until none is left.
    fn run(&mut self, work: Vec<Work<V>>, out: &mut Output<V>) {
        let mut queue: VecDeque<Work<V>> = work.into();
        while let Some(Work::Uac(view, o)) = queue.pop_front() {
            out.broadcast.extend(o.broadcast.into_iter().map(|msg| Message::Uac { view, msg }));
            let v = view as i64;
            if let Some(x) = o.commit {
                self.decide(x.clone(), Some(view), out);
                if self.locked_view <= v {
                    self.lock(Some(x), view, &mut queue, out);
                }
            }
            for x in o.adopt {
                if self.locked_view < v && x.is_some() {
                    self.lock(x, view, &mut queue, out);
                } else if (self.locked_view <= v && x.is_none()) || (self.locked_view == v && self.lock != x) {
                    self.lock(None, view, &mut queue, out);
                }
            }
        }
    }

    /// lock(x, v) of Figure 2: lock, vote in UAC[v] if not done yet, and
    /// (re)start the commit timer.
    fn lock(&mut self, x: Option<V>, view: u64, queue: &mut VecDeque<Work<V>>, out: &mut Output<V>) {
        let v = view as i64;
        self.lock = x.clone();
        self.locked_view = v;
        if self.proposed_view < v {
            self.proposed_view = v;
            let vote = x.or_else(|| self.val.clone()).expect("started");
            queue.extend(self.propose_in(view, vote));
        }
        if self.timer_commit_view < v {
            self.timer_commit_view = v;
            self.start_timer(TimerKind::Commit, out);
        }
    }

    fn decide(&mut self, x: V, view: Option<u64>, out: &mut Output<V>) {
        if self.decided.is_none() {
            self.decided = Some(x.clone());
            self.decided_view = view;
            out.decided = Some(x.clone());
            out.broadcast.push(Message::Decided(x));
        }
    }

    fn start_timer(&mut self, kind: TimerKind, out: &mut Output<V>) {
        self.next_generation += 1;
        let generation = self.next_generation;
        let (state, duration) = match kind {
            TimerKind::Propose => (&mut self.propose_timer, self.timing.propose_timeout()),
            TimerKind::Commit => (&mut self.commit_timer, self.timing.commit_timeout()),
            TimerKind::Retransmit => (&mut self.retransmit_timer, self.timing.retransmit_period()),
        };
        *state = TimerState { generation, running: true, expired: false };
        out.timers.push((Timer { kind, generation }, duration));
    }

    fn new_view(&mut self, view: u64, out: &mut Output<V>) {
        self.view = view as i64;
        self.initialize(view, out);
        self.commit_timer = TimerState::default();
        self.start_timer(TimerKind::Propose, out);
        if self.leader(view) == self.me {
            let value = self.lock.clone().or_else(|| self.val.clone()).expect("started");
            out.broadcast.push(Message::Propose { view, value });
        }
    }

    /// Evaluates the guarded rules of Figure 2 until none applies.
    fn settle(&mut self, valid: &dyn Fn(&V) -> bool, out: &mut Output<V>) {
        loop {
            if self.halted {
                return;
            }
            let view = self.view as u64;
            // Accept the leader's proposal (line 18).
            if self.proposed_view < self.view
                && let Some((pv, x)) = self.proposals[self.leader(view)].clone()
                && pv == view
                && (self.lock.is_none() || self.lock.as_ref() == Some(&x))
                && valid(&x)
            {
                self.proposed_view = self.view;
                let work = self.propose_in(view, x);
                self.run(work.into_iter().collect(), out);
                continue;
            }
            // No valid proposal in time: vote own lock or input (line 22).
            if self.proposed_view < self.view && self.propose_timer.expired {
                self.proposed_view = self.view;
                let x = self.lock.clone().or_else(|| self.val.clone()).expect("started");
                let work = self.propose_in(view, x);
                self.run(work.into_iter().collect(), out);
                continue;
            }
            // Output of this view (or a later one) and commit timer expired: next view (line 48).
            if self.locked_view >= self.view && self.commit_timer.expired {
                let next = (self.locked_view + 1) as u64;
                self.new_view(next, out);
                continue;
            }
            return;
        }
    }
}

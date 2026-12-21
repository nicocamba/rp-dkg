//! Uniform Adopt-Commit (UAC): the vote of one view (Figure 4 of the paper).
//!
//! Each party proposes (votes) once. With the votes it sees, a party sends:
//!
//! - R1. `Commit(x)` when n - f votes are x (at most one Commit);
//! - R2. `Cand(x)` when n - 2f votes are x;
//! - R3. `Cand(⊥)` when it has n - f votes and no value reaches n - 2f of them.
//!
//! Then, as in Bracha's broadcast:
//!
//! - n - f `Commit(x)`: commit x;
//! - n - f `Commit(x)` or `Cand(x)`: send `Adopt(x)`;
//! - f + 1 `Adopt(x)`: send `Adopt(x)` too (amplification);
//! - n - f `Adopt(x)`: adopt x (if not committed).
//!
//! Properties (Figure 1): if an honest party commits x, x is the only value
//! any honest party commits or adopts (agreement); anything adopted or
//! committed was proposed by an honest party (validity); what an honest
//! party adopts or commits, every honest party eventually adopts or commits
//! (uniformity); if every honest party proposes x, they all commit x
//! (unanimity). `⊥` is written `None`.
//!
//! Bounded memory (§5 and A.3 of the paper, change 19): an honest party
//! sends at most 1 Vote, 3 Cand, 6 Adopt and 1 Commit per instance, all for
//! different values. So the instance keeps at most that many messages from
//! each sender and ignores the rest: they can only come from a corrupt party.
//! It also keeps what it sent itself (at most 11 messages), which the
//! consensus sends again every ρ ([`AdoptCommit::sent`]).

use std::collections::{BTreeMap, BTreeSet};

/// The most Cand messages an honest party sends in one instance (Lemma 25).
pub const MAX_CANDS: usize = 3;
/// The most Adopt messages an honest party sends in one instance (Lemma 30).
pub const MAX_ADOPTS: usize = 6;

/// A message of one UAC instance.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum UacMessage<V> {
    Vote(V),
    Cand(Option<V>),
    Adopt(Option<V>),
    Commit(V),
}

/// What the instance asks for after an event: messages to broadcast (to
/// every party, the sender included) and outputs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UacOutput<V> {
    pub broadcast: Vec<UacMessage<V>>,
    pub commit: Option<V>,
    pub adopt: Vec<Option<V>>,
}

impl<V> Default for UacOutput<V> {
    fn default() -> Self {
        UacOutput { broadcast: Vec::new(), commit: None, adopt: Vec::new() }
    }
}

/// One UAC instance at one party.
#[derive(Clone, Debug)]
pub struct AdoptCommit<V> {
    n: usize,
    f: usize,
    proposed: bool,
    /// `vote[j]`: the first vote received from party j (immutable).
    vote: Vec<Option<V>>,
    /// C: values already sent in Commit or Cand.
    sent: BTreeSet<Option<V>>,
    commit_sent: bool,
    committed: bool,
    commit_from: BTreeMap<V, BTreeSet<usize>>,
    /// Parties that sent Commit(x) or Cand(x).
    support_from: BTreeMap<Option<V>, BTreeSet<usize>>,
    /// A: values already sent in Adopt.
    adopt_sent: BTreeSet<Option<V>>,
    adopt_from: BTreeMap<Option<V>, BTreeSet<usize>>,
    adopted: BTreeSet<Option<V>>,
    /// What each party sent, as far as it is kept: its Commit, its first
    /// [`MAX_CANDS`] Cand values and its first [`MAX_ADOPTS`] Adopt values.
    commit_of: Vec<Option<V>>,
    cands_of: Vec<Vec<Option<V>>>,
    adopts_of: Vec<Vec<Option<V>>>,
    /// The messages this party sent (the set `msg` of the paper).
    sent_msgs: Vec<UacMessage<V>>,
}

impl<V: Clone + Ord> AdoptCommit<V> {
    /// `f`: the corrupt parties tolerated; needs n ≥ 3f + 1.
    pub fn new(n: usize, f: usize) -> crate::Result<Self> {
        if n < 3 * f + 1 {
            return Err(crate::Error::InvalidArgument("UAC needs n >= 3f+1"));
        }
        Ok(AdoptCommit {
            n,
            f,
            proposed: false,
            vote: vec![None; n],
            sent: BTreeSet::new(),
            commit_sent: false,
            committed: false,
            commit_from: BTreeMap::new(),
            support_from: BTreeMap::new(),
            adopt_sent: BTreeSet::new(),
            adopt_from: BTreeMap::new(),
            adopted: BTreeSet::new(),
            commit_of: vec![None; n],
            cands_of: vec![Vec::new(); n],
            adopts_of: vec![Vec::new(); n],
            sent_msgs: Vec::new(),
        })
    }

    pub fn has_proposed(&self) -> bool {
        self.proposed
    }

    pub fn has_committed(&self) -> bool {
        self.committed
    }

    /// The messages sent so far (at most 1 + 3 + 6 + 1 = 11), to send
    /// again.
    pub fn sent(&self) -> &[UacMessage<V>] {
        &self.sent_msgs
    }

    /// Messages kept from the others: at most 11 per party.
    pub fn stored_messages(&self) -> usize {
        self.vote.iter().flatten().count()
            + self.commit_of.iter().flatten().count()
            + self.cands_of.iter().map(Vec::len).sum::<usize>()
            + self.adopts_of.iter().map(Vec::len).sum::<usize>()
    }

    /// Votes x (only the first call counts).
    pub fn propose(&mut self, x: V) -> UacOutput<V> {
        let mut out = UacOutput::default();
        if !self.proposed {
            self.proposed = true;
            out.broadcast.push(UacMessage::Vote(x));
        }
        self.sent_msgs.extend(out.broadcast.iter().cloned());
        out
    }

    /// A message from party `from` (the channel is authenticated).
    pub fn receive(&mut self, from: usize, msg: UacMessage<V>) -> UacOutput<V> {
        let mut out = UacOutput::default();
        if from >= self.n || !self.keep(from, &msg) {
            return out;
        }
        self.receive_kept(from, msg, &mut out);
        self.sent_msgs.extend(out.broadcast.iter().cloned());
        out
    }

    /// Whether a message from `from` is kept: within what an honest party
    /// sends. A repeated message is kept (it changes nothing).
    fn keep(&mut self, from: usize, msg: &UacMessage<V>) -> bool {
        fn first_values<T: Clone + PartialEq>(seen: &mut Vec<T>, x: &T, cap: usize) -> bool {
            if seen.contains(x) {
                return true;
            }
            if seen.len() >= cap {
                return false;
            }
            seen.push(x.clone());
            true
        }
        match msg {
            UacMessage::Vote(_) => true,
            UacMessage::Commit(x) => match &self.commit_of[from] {
                Some(c) => c == x,
                None => {
                    self.commit_of[from] = Some(x.clone());
                    true
                }
            },
            UacMessage::Cand(x) => first_values(&mut self.cands_of[from], x, MAX_CANDS),
            UacMessage::Adopt(x) => first_values(&mut self.adopts_of[from], x, MAX_ADOPTS),
        }
    }

    fn receive_kept(&mut self, from: usize, msg: UacMessage<V>, out: &mut UacOutput<V>) {
        match msg {
            UacMessage::Vote(x) => {
                if self.vote[from].is_none() {
                    self.vote[from] = Some(x);
                    self.check_votes(out);
                }
            }
            UacMessage::Commit(x) => {
                let commits = self.commit_from.entry(x.clone()).or_default();
                commits.insert(from);
                if commits.len() >= self.n - self.f && !self.committed {
                    self.committed = true;
                    out.commit = Some(x.clone());
                }
                self.add_support(from, Some(x), out);
            }
            UacMessage::Cand(x) => self.add_support(from, x, out),
            UacMessage::Adopt(x) => {
                let adopts = self.adopt_from.entry(x.clone()).or_default();
                adopts.insert(from);
                let count = adopts.len();
                if count > self.f && !self.adopt_sent.contains(&x) {
                    self.adopt_sent.insert(x.clone());
                    out.broadcast.push(UacMessage::Adopt(x.clone()));
                }
                if count >= self.n - self.f && !self.committed && !self.adopted.contains(&x) {
                    self.adopted.insert(x.clone());
                    out.adopt.push(x);
                }
            }
        }
    }

    fn add_support(&mut self, from: usize, x: Option<V>, out: &mut UacOutput<V>) {
        let support = self.support_from.entry(x.clone()).or_default();
        support.insert(from);
        if support.len() >= self.n - self.f && !self.adopt_sent.contains(&x) {
            self.adopt_sent.insert(x.clone());
            out.broadcast.push(UacMessage::Adopt(x));
        }
    }

    /// Rules R1-R3 on the vote array.
    fn check_votes(&mut self, out: &mut UacOutput<V>) {
        let (n, f) = (self.n, self.f);
        let mut counts: BTreeMap<&V, usize> = BTreeMap::new();
        for v in self.vote.iter().flatten() {
            *counts.entry(v).or_default() += 1;
        }
        // R1 before R2: a Commit may follow a Cand of the same value, never the reverse.
        if !self.commit_sent
            && let Some((&x, _)) = counts.iter().find(|&(_, &c)| c >= n - f)
        {
            self.commit_sent = true;
            self.sent.insert(Some(x.clone()));
            out.broadcast.push(UacMessage::Commit(x.clone()));
        }
        for (&x, &c) in &counts {
            if c >= n - 2 * f && !self.sent.contains(&Some(x.clone())) {
                self.sent.insert(Some(x.clone()));
                out.broadcast.push(UacMessage::Cand(Some(x.clone())));
            }
        }
        // R3: is there a set of n - f votes where no value reaches n - 2f?
        // Taking at most n - 2f - 1 votes of each value, the largest such
        // set has sum(min(c, n - 2f - 1)) votes.
        let filled: usize = counts.values().sum();
        let spread: usize = counts.values().map(|&c| c.min(n - 2 * f - 1)).sum();
        if filled >= n - f && spread >= n - f && !self.sent.contains(&None) {
            self.sent.insert(None);
            out.broadcast.push(UacMessage::Cand(None));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Delivers every broadcast of `outs` from `from` to all `insts`, until quiet.
    fn flood(insts: &mut [AdoptCommit<u8>], mut queue: Vec<(usize, UacMessage<u8>)>) -> Vec<UacOutput<u8>> {
        let mut results = vec![UacOutput::default(); insts.len()];
        while let Some((from, msg)) = queue.pop() {
            for (to, inst) in insts.iter_mut().enumerate() {
                let out = inst.receive(from, msg.clone());
                queue.extend(out.broadcast.iter().cloned().map(|m| (to, m)));
                if out.commit.is_some() {
                    results[to].commit = out.commit;
                }
                results[to].adopt.extend(out.adopt);
            }
        }
        results
    }

    #[test]
    fn needs_three_f_plus_one() {
        assert!(AdoptCommit::<u8>::new(3, 1).is_err());
        assert!(AdoptCommit::<u8>::new(4, 1).is_ok());
    }

    #[test]
    fn unanimous_votes_commit() {
        let mut insts: Vec<_> = (0..4).map(|_| AdoptCommit::new(4, 1).unwrap()).collect();
        let queue = (0..4).map(|p| (p, UacMessage::Vote(7))).collect();
        for r in flood(&mut insts, queue) {
            assert_eq!(r.commit, Some(7));
        }
    }

    #[test]
    fn split_votes_adopt_bottom() {
        // Two parties vote 1 and two vote 2 (n = 4, f = 1): n - 2f = 2 votes
        // for each value, so both get a Cand but no Commit (n - f = 3).
        let mut insts: Vec<_> = (0..4).map(|_| AdoptCommit::new(4, 1).unwrap()).collect();
        let queue = vec![
            (0, UacMessage::Vote(1)),
            (1, UacMessage::Vote(1)),
            (2, UacMessage::Vote(2)),
            (3, UacMessage::Vote(2)),
        ];
        for r in flood(&mut insts, queue) {
            assert_eq!(r.commit, None);
            assert!(!r.adopt.is_empty());
        }
    }

    #[test]
    fn never_commit_and_cand_for_different_values() {
        // Lemma 1: whatever the votes, a party never sends Commit(x) and Cand(y), y != x.
        let mut inst = AdoptCommit::new(7, 2).unwrap();
        let mut sent = Vec::new();
        for (from, v) in [(0, 1u8), (1, 1), (2, 2), (3, 1), (4, 1), (5, 2), (6, 1)] {
            sent.extend(inst.receive(from, UacMessage::Vote(v)).broadcast);
        }
        let commits: Vec<_> =
            sent.iter().filter_map(|m| if let UacMessage::Commit(x) = m { Some(*x) } else { None }).collect();
        assert_eq!(commits, vec![1]);
        for m in &sent {
            if let UacMessage::Cand(c) = m {
                assert_eq!(*c, Some(1), "Cand for another value next to Commit(1)");
            }
        }
    }

    #[test]
    fn cand_bottom_needs_no_value_with_n_minus_2f() {
        // n = 7, f = 2: n - f = 5 votes, n - 2f = 3. Votes 1,1,2,2,3: no value
        // reaches 3, so Cand(⊥). Votes 1,1,1,2,3: 1 reaches 3, so Cand(1) and no Cand(⊥).
        let run = |votes: [u8; 5]| {
            let mut inst = AdoptCommit::new(7, 2).unwrap();
            let mut sent = Vec::new();
            for (from, v) in votes.into_iter().enumerate() {
                sent.extend(inst.receive(from, UacMessage::Vote(v)).broadcast);
            }
            sent
        };
        assert!(run([1, 1, 2, 2, 3]).contains(&UacMessage::Cand(None)));
        let sent = run([1, 1, 1, 2, 3]);
        assert!(sent.contains(&UacMessage::Cand(Some(1))));
        assert!(!sent.contains(&UacMessage::Cand(None)));
    }

    #[test]
    fn only_the_first_vote_of_a_party_counts() {
        let mut inst = AdoptCommit::new(4, 1).unwrap();
        inst.receive(3, UacMessage::Vote(1));
        inst.receive(3, UacMessage::Vote(2));
        inst.receive(3, UacMessage::Vote(2));
        // Party 3 voted 1: its later votes for 2 are ignored, so one more
        // vote for 2 is not yet n - 2f = 2 votes for 2.
        let out = inst.receive(0, UacMessage::Vote(2));
        assert!(out.broadcast.is_empty());
        assert_eq!(inst.vote[3], Some(1));
    }

    #[test]
    fn adopt_is_amplified_at_f_plus_one() {
        let mut inst = AdoptCommit::<u8>::new(4, 1).unwrap();
        assert!(inst.receive(0, UacMessage::Adopt(Some(5))).broadcast.is_empty());
        let out = inst.receive(1, UacMessage::Adopt(Some(5)));
        assert_eq!(out.broadcast, vec![UacMessage::Adopt(Some(5))]);
        assert!(out.adopt.is_empty());
        let out = inst.receive(2, UacMessage::Adopt(Some(5)));
        assert_eq!(out.adopt, vec![Some(5)]);
    }
}

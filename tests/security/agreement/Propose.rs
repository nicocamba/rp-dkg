//! Entry point AG-PROPOSE: the leader's proposal (and DKG-Q.MALF: the
//! validity check that every proposal goes through).

use super::*;
use dkg_avss::protocol::dkg::{DealerSet, is_valid};

fn propose(view: u64, value: u64) -> Message<u64> {
    Message::Propose { view, value }
}

/// Covers: AG-PROPOSE.DUP.
#[test]
fn only_the_first_proposal_of_the_leader_counts() {
    // Before the start (buffered) ...
    let mut c = Consensus::new(ME, N, F, Timing::default()).unwrap();
    c.receive(0, propose(0, 7), &valid);
    c.receive(0, propose(0, 8), &valid);
    assert_eq!(votes(&c.start(5, &valid), 0), vec![7]);
    // ... and after it.
    let (mut c, _) = started();
    assert_eq!(votes(&c.receive(0, propose(0, 7), &valid), 0), vec![7]);
    assert!(c.receive(0, propose(0, 8), &valid).broadcast.is_empty(), "a second proposal changes nothing");
}

/// Covers: AG-PROPOSE.ORDER.
#[test]
fn a_proposal_for_a_later_view_is_not_used_early() {
    let (mut c, _) = started();
    // P2 leads view 1, P3 view 2: their proposals arrive during view 0.
    let out = feed(&mut c, [1], propose(1, 7));
    let out2 = feed(&mut c, [2], propose(2, 8));
    assert!(out.broadcast.is_empty() && out2.broadcast.is_empty(), "no vote outside the current view");
    assert_eq!(c.view(), Some(0));
}

/// Covers: AG-PROPOSE.FLOOD.
#[test]
fn proposals_for_many_views_keep_one_per_leader() {
    let (mut c, _) = started();
    for k in 0..10_000u64 {
        for leader in [1, 2, 3] {
            c.receive(leader, propose(leader as u64 + k * N as u64, 7), &valid);
        }
    }
    assert_eq!(c.stored_messages(), 3, "the highest view of each leader");
    assert_eq!(c.active_views(), vec![0]);
}

/// Covers: AG-PROPOSE.SPOOF.
#[test]
fn a_proposal_from_anyone_but_the_leader_is_ignored() {
    let (mut c, start) = started();
    for from in [1, 3, ME, 15, N, 999, usize::MAX] {
        assert!(c.receive(from, propose(0, 7), &valid).broadcast.is_empty(), "Propose for view 0 from {from}");
    }
    // Views that would overflow or that are absurdly far away: no panic.
    for view in [u64::MAX, u64::MAX - 1, 1 << 41, (1 << 40) + 16] {
        let leader = (view % N as u64) as usize;
        assert!(c.receive(leader, propose(view, 7), &valid).broadcast.is_empty(), "view {view}");
    }
    // With no valid proposal, the timer makes it vote its own input.
    let out = c.on_timer(timer(&start, TimerKind::Propose), &valid);
    assert_eq!(votes(&out, 0), vec![5]);
}

/// Covers: AG-PROPOSE.MALF, DKG-Q.MALF.
#[test]
fn malformed_dealer_sets_are_invalid() {
    let (n, t) = (N, F);
    let all_finished = |_d: usize| true;
    let good: DealerSet = (0..n - t).collect();
    assert!(is_valid(&good, n, t, all_finished));
    let mut bad: Vec<(&str, DealerSet)> = vec![
        ("empty", vec![]),
        ("one short", (0..n - t - 1).collect()),
        ("one too many", (0..n - t + 1).collect()),
        ("all n", (0..n).collect()),
        ("a repeated Dealer", [vec![0], (0..n - t - 1).collect()].concat()),
        ("not increasing", (0..n - t).rev().collect()),
        ("index n", [(0..n - t - 1).collect::<Vec<_>>(), vec![n]].concat()),
        ("index usize::MAX", [(0..n - t - 1).collect::<Vec<_>>(), vec![usize::MAX]].concat()),
    ];
    let mut swapped = good.clone();
    swapped.swap(3, 4);
    bad.push(("two swapped", swapped));
    for (what, q) in &bad {
        assert!(!is_valid(q, n, t, all_finished), "{what}: {q:?}");
    }

    // Through the consensus: the leader proposes each malformed set; P10
    // never votes for it, and votes its own input when the timer expires.
    let valid_q = |q: &DealerSet| is_valid(q, n, t, all_finished);
    for (what, q) in bad {
        let mut c: Consensus<DealerSet> = Consensus::new(ME, N, F, Timing::default()).unwrap();
        let start = c.start(good.clone(), &valid_q);
        let out = c.receive(0, Message::Propose { view: 0, value: q }, &valid_q);
        assert!(out.broadcast.is_empty(), "{what}: no vote for it");
        let t = start.timers.iter().map(|(t, _)| *t).find(|t| t.kind == TimerKind::Propose).unwrap();
        let out = c.on_timer(t, &valid_q);
        assert!(
            out.broadcast.contains(&Message::Uac { view: 0, msg: UacMessage::Vote(good.clone()) }),
            "{what}: votes its own input"
        );
    }
}

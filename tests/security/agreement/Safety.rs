//! Entry points AG-*: two honest parties never decide different values, whatever the corrupt parties send.

use crate::common::ConsensusNet::{Byz, Config, run, seeds};
use dkg_avss::protocol::agreement::{Message, UacMessage};

fn chaotic(n: usize, f: usize, byz: Byz, seed: u64) -> Config {
    let mut cfg = Config::new(n, f, seed);
    // The corrupt parties are the first leaders: they lead views 0..f.
    cfg.corrupt = (0..f).collect();
    cfg.byz = byz;
    cfg.gst = 3_000;
    cfg.pre_gst_delay = 400;
    cfg.early_timers = true;
    cfg
}

fn many(n: usize, f: usize, byz: Byz, base: u64) {
    for seed in 0..seeds(base) {
        let cfg = chaotic(n, f, byz, seed);
        let report = run(&cfg);
        report.check_safety(&cfg);
        // After GST the run must also end with everyone decided.
        report.check_all_decided(&cfg);
        // And no honest party ever kept more than the bound of change 19.
        for p in (0..n).filter(|p| !cfg.corrupt.contains(p)) {
            assert!(report.peak_window[p] <= 2, "seed {seed}: P{p} ran {} instances", report.peak_window[p]);
            let bound = 2 * 11 * n + 2 * n;
            assert!(report.peak_stored[p] <= bound, "seed {seed}: P{p} kept {}", report.peak_stored[p]);
        }
    }
}

/// Covers: NET-SCHED.DUP.
#[test]
fn every_message_delivered_twice_changes_nothing() {
    for seed in 0..seeds(40) {
        let mut cfg = chaotic(7, 2, Byz::Equivocate, seed);
        cfg.duplicate = true;
        let report = run(&cfg);
        report.check_safety(&cfg);
        report.check_all_decided(&cfg);
    }
}

/// Covers: AG-PROPOSE.EQUIV, AG-VOTE.EQUIV, AG-CAND.EQUIV, AG-ADOPT.EQUIV, AG-COMMIT.EQUIV, AG-DECIDED.EQUIV, NET-SCHED.ORDER.
#[test]
fn equivocating_parties_n4() {
    many(4, 1, Byz::Equivocate, 200);
}

/// Covers: AG-PROPOSE.EQUIV, AG-VOTE.EQUIV, AG-CAND.EQUIV, AG-ADOPT.EQUIV, AG-COMMIT.EQUIV, AG-DECIDED.EQUIV, NET-SCHED.ORDER.
#[test]
fn equivocating_parties_n7() {
    many(7, 2, Byz::Equivocate, 100);
}

/// Covers: AG-PROPOSE.EQUIV, AG-VOTE.EQUIV, AG-CAND.EQUIV, AG-ADOPT.EQUIV, AG-COMMIT.EQUIV, AG-VOTE.FORGE, AG-CAND.FORGE, AG-ADOPT.FORGE, AG-COMMIT.FORGE, AG-VOTE.REPLAY, AG-CAND.REPLAY, AG-ADOPT.REPLAY, AG-COMMIT.REPLAY, AG-PROPOSE.REPLAY, AG-DECIDED.FORGE.
#[test]
fn chaotic_parties_n7() {
    many(7, 2, Byz::Chaos, 100);
}

/// Covers: AG-PROPOSE.EQUIV, AG-VOTE.EQUIV, AG-CAND.EQUIV, AG-ADOPT.EQUIV, AG-COMMIT.EQUIV, AG-VOTE.FORGE, AG-CAND.FORGE, AG-ADOPT.FORGE, AG-COMMIT.FORGE, AG-VOTE.REPLAY, AG-CAND.REPLAY, AG-ADOPT.REPLAY, AG-COMMIT.REPLAY, AG-PROPOSE.REPLAY, AG-DECIDED.FORGE.
#[test]
fn chaotic_parties_n16() {
    many(16, 5, Byz::Chaos, 20);
}

/// Covers: AG-PROPOSE.FORGE, AG-VOTE.FORGE, AG-CAND.FORGE, AG-ADOPT.FORGE, AG-COMMIT.FORGE, AG-DECIDED.FORGE.
#[test]
fn invalid_values_are_never_decided() {
    many(7, 2, Byz::Invalid, 100);
}

/// Covers: AG-PROPOSE.OMIT, AG-VOTE.OMIT, AG-CAND.OMIT, AG-ADOPT.OMIT, AG-COMMIT.OMIT.
#[test]
fn silent_parties() {
    many(7, 2, Byz::Silent, 100);
}

/// Covers: AG-VOTE.EQUIV, AG-CAND.EQUIV, AG-ADOPT.EQUIV, AG-COMMIT.EQUIV, AG-VOTE.FORGE, AG-CAND.FORGE, AG-ADOPT.FORGE, AG-COMMIT.FORGE.
#[test]
fn corrupt_parties_spread_out() {
    // Corrupt parties that are not the first leaders.
    for seed in 0..seeds(100) {
        let mut cfg = chaotic(7, 2, Byz::Chaos, seed);
        cfg.corrupt = vec![2, 5];
        let report = run(&cfg);
        report.check_safety(&cfg);
        report.check_all_decided(&cfg);
    }
}

/// Covers: NET-SCHED.ORDER, AG-VOTE.EQUIV, AG-CAND.EQUIV, AG-ADOPT.EQUIV, AG-COMMIT.EQUIV.
#[test]
fn late_inputs_and_late_validity() {
    // Parties get their input, and see the values as valid, at random times.
    for seed in 0..seeds(100) {
        let mut cfg = chaotic(7, 2, Byz::Equivocate, seed);
        cfg.start = (0..7).map(|p| (seed * 37 + p * 131) % 2_000).collect();
        cfg.valid_from = (0..7).map(|p| (seed * 53 + p * 97) % 2_500).collect();
        let report = run(&cfg);
        report.check_safety(&cfg);
        report.check_all_decided(&cfg);
    }
}

/// Covers: AG-PROPOSE.FORGE, NET-SCHED.ORDER.
#[test]
fn a_lying_leader_after_a_partial_decision() {
    // n = 4, f = 1, P1 corrupt and leader of view 1. In view 0 (leader P0)
    // only P0 gets the Commit messages in time and decides 0; P2 and P3 only
    // adopt 0 (so they lock 0) and move to view 1, where P1 proposes 3 (a
    // valid value) and votes 3. The locks make P2 and P3 refuse it: without
    // them P0, P2 and P3 would vote 3 too and 3 would be committed.
    fn rule(m: &Message<u64>, _from: usize, to: usize) -> Option<u64> {
        let late = 100_000;
        match m {
            Message::Uac { view: 0, msg: UacMessage::Commit(_) } if to != 0 => Some(late),
            Message::Decided(_) => Some(late),
            _ => Some(1),
        }
    }
    let mut cfg = Config::new(4, 1, 0);
    cfg.corrupt = vec![1];
    cfg.byz = Byz::Lie(3);
    cfg.rule = Some(rule);
    cfg.gst = 200_000;
    let report = run(&cfg);
    report.check_safety(&cfg);
    report.check_all_decided(&cfg);
    assert_eq!(report.decisions[0].unwrap().0, 0, "P0 decides the value of view 0");
}

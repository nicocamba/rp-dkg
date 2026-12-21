//! The consensus decides: in view 0 with an honest leader, and soon after GST.

use crate::common::ConsensusNet::{Byz, Config, run, seeds};

/// Every party that committed through its own UAC did it in view 0, and
/// most did. (A party may decide first through f + 1 `Decided` messages: then
/// it has no view of its own, `None`.)
fn assert_views_are_zero(views: &[Option<u64>], seed: u64) {
    assert!(views.iter().flatten().all(|&v| v == 0), "seed {seed}: {views:?}");
    assert!(views.iter().flatten().count() > views.len() / 2, "seed {seed}: {views:?}");
}

#[test]
fn good_case_decides_in_view_0_in_three_delays() {
    for seed in 0..seeds(20) {
        let cfg = Config::new(16, 5, seed);
        let report = run(&cfg);
        report.check_all_decided(&cfg);
        report.check_safety(&cfg);
        let delta = cfg.timing.delta;
        // Propose, Vote, Commit: three hops of at most Δ.
        assert!(report.last_decision_time(&cfg) <= 3 * delta, "seed {seed}: {}", report.last_decision_time(&cfg));
        // The leader of view 0 is P0: everyone decides its input in view 0.
        for d in report.honest_decisions(&cfg) {
            assert_eq!(d.unwrap().0, 0);
        }
        assert_views_are_zero(&report.decided_views, seed);
    }
}

#[test]
fn good_case_message_count() {
    // ρ longer than the whole run (everyone stops by 4Δ = 40): no
    // retransmission, so each message is sent once.
    let mut cfg = Config::new(16, 5, 1);
    cfg.timing.rho = 50;
    let report = run(&cfg);
    let n = cfg.n;
    let m = &report.honest_messages;
    assert_eq!(m.get("Propose"), Some(&n));
    // Vote, Cand, Commit, Adopt, Active(0) and Decided: one broadcast each per party.
    for k in ["Vote", "Cand", "Commit", "Adopt", "Active", "Decided"] {
        assert_eq!(m.get(k), Some(&(n * n)), "{k}");
    }
    assert_eq!(m.values().sum::<usize>(), 6 * n * n + n);
}

/// Covers: AG-PROPOSE.OMIT.
#[test]
fn silent_leaders_cost_one_view_each() {
    // The first f leaders say nothing: the decision comes in view f, the first
    // with an honest leader, and it is the input of that leader.
    for seed in 0..seeds(20) {
        let mut cfg = Config::new(7, 2, seed);
        cfg.corrupt = vec![0, 1];
        cfg.byz = Byz::Silent;
        let report = run(&cfg);
        report.check_all_decided(&cfg);
        report.check_safety(&cfg);
        for d in report.honest_decisions(&cfg) {
            assert_eq!(d.unwrap().0, 2, "seed {seed}");
        }
    }
}

/// Covers: NET-SCHED.ORDER, AG-VOTE.FORGE, AG-CAND.FORGE, AG-ADOPT.FORGE, AG-COMMIT.FORGE.
#[test]
fn decides_soon_after_gst() {
    // A long asynchronous period, then the network becomes synchronous: the
    // decision comes within a few views after GST.
    for seed in 0..seeds(50) {
        let mut cfg = Config::new(7, 2, seed);
        cfg.corrupt = vec![0, 3];
        cfg.byz = Byz::Chaos;
        cfg.gst = 5_000;
        cfg.pre_gst_delay = 2_000;
        cfg.early_timers = true;
        let report = run(&cfg);
        report.check_all_decided(&cfg);
        report.check_safety(&cfg);
        let t = cfg.timing;
        let per_view = t.propose_timeout() + t.commit_timeout() + 10 * t.delta;
        let bound = cfg.gst + (cfg.f as u64 + 2) * per_view;
        assert!(
            report.last_decision_time(&cfg) <= bound,
            "seed {seed}: decided at {}",
            report.last_decision_time(&cfg)
        );
    }
}

/// Covers: NET-SCHED.OMIT, AG-ACTIVE.OMIT.
#[test]
fn a_party_cut_off_until_gst_jumps_to_the_others_view() {
    // P6 hears nothing and says nothing until GST. Nothing is valid before
    // GST, so the others go through views without deciding. After GST, P6
    // learns their views from Active and jumps instead of walking.
    for seed in 0..seeds(10) {
        let mut cfg = Config::new(7, 2, seed);
        cfg.gst = 3_000;
        cfg.isolated = vec![6];
        cfg.valid_from = vec![3_000; 7];
        let report = run(&cfg);
        report.check_all_decided(&cfg);
        report.check_safety(&cfg);
        let reached = *report.top_view[..6].iter().min().unwrap();
        assert!(reached >= 5, "seed {seed}: the others only reached view {reached}");
        assert!(report.top_view[6] + 1 >= reached, "seed {seed}: P6 stayed at {}", report.top_view[6]);
        assert!(report.peak_window.iter().all(|&w| w <= 2), "seed {seed}");
    }
}

/// Covers: NET-SCHED.ORDER.
#[test]
fn validity_that_comes_late_is_waited_for() {
    // The leader's value becomes valid at the others only after a while
    // (shorter than the validity margin): it is still decided in view 0.
    for seed in 0..seeds(20) {
        let mut cfg = Config::new(7, 2, seed);
        cfg.valid_from = (0..7).map(|p| if p == 0 { 0 } else { 40 }).collect();
        let report = run(&cfg);
        report.check_all_decided(&cfg);
        assert_views_are_zero(&report.decided_views, seed);
        for d in report.honest_decisions(&cfg) {
            assert_eq!(d.unwrap().0, 0);
        }
    }
}

#[test]
fn everybody_stops() {
    // After the decision nothing is left in the network: the run ends by itself.
    let mut cfg = Config::new(16, 5, 3);
    cfg.corrupt = vec![1, 4, 9];
    cfg.byz = Byz::Equivocate;
    let report = run(&cfg);
    report.check_all_decided(&cfg);
    assert!(report.events < cfg.max_events);
}

//! Entry point AG-ACTIVE: "the highest view I run is v", the message of the
//! UAC manager (§6 of the paper, change 19). It moves windows, so a corrupt
//! party must not be able to drag an honest one to views no honest party runs.

use super::*;
use crate::common::ConsensusNet::{Byz, Config, run, seeds};

fn active(view: u64) -> Message<u64> {
    Message::Active { view }
}

/// Covers: AG-ACTIVE.FORGE.
#[test]
fn f_parties_cannot_move_the_window() {
    let (mut c, _) = started();
    assert_eq!(c.active_views(), vec![0]);
    let out = feed(&mut c, [1, 2, 3], active(1_000_000));
    assert_eq!(c.active_views(), vec![0], "f claims of a far view: no jump");
    assert!(out.broadcast.is_empty());
    // One more (f + 1 in all) at view 5 or above: an honest party is there.
    let out = feed(&mut c, [4], active(5));
    assert_eq!(c.active_views(), vec![4, 5], "jump to the (f+1)-th highest view");
    assert!(out.broadcast.contains(&active(5)), "and say so");
    assert_eq!(c.view(), Some(0), "the consensus waits for an output of UAC[4] to enter view 5");
}

/// Covers: AG-ACTIVE.DUP.
#[test]
fn a_repeated_active_counts_once() {
    let (mut c, _) = started();
    feed(&mut c, std::iter::repeat_n(1, 50), active(8));
    feed(&mut c, [2, 3], active(8));
    assert_eq!(c.active_views(), vec![0], "f distinct senders, however many times");
    feed(&mut c, [4], active(8));
    assert_eq!(c.active_views(), vec![7, 8]);
}

/// Covers: AG-ACTIVE.ORDER.
#[test]
fn an_older_active_changes_nothing_and_an_early_one_counts() {
    let (mut c, _) = started();
    feed(&mut c, [1, 2, 3], active(6));
    // Older announcements of the same parties: ignored (else v+ would be 2).
    feed(&mut c, [1, 2, 3], active(2));
    feed(&mut c, [4], active(6));
    assert_eq!(c.active_views(), vec![5, 6]);
    // Before the start nothing runs, but the views are remembered.
    let mut c = Consensus::new(ME, N, F, Timing::default()).unwrap();
    feed(&mut c, [1, 2, 3, 4], active(3));
    assert!(c.active_views().is_empty());
    let out = c.start(5, &valid);
    assert_eq!(c.active_views(), vec![2, 3]);
    assert!(out.broadcast.contains(&active(0)) && out.broadcast.contains(&active(3)));
}

/// Covers: AG-ACTIVE.SPOOF.
#[test]
fn active_from_out_of_range_senders_is_ignored() {
    let (mut c, _) = started();
    feed(&mut c, [N, N + 1, 999, usize::MAX], active(9));
    assert_eq!(c.active_views(), vec![0]);
}

/// Covers: AG-ACTIVE.MALF.
#[test]
fn absurd_views_are_ignored_without_panicking() {
    let (mut c, _) = started();
    for view in [u64::MAX, u64::MAX - 1, (1 << 40) + 1, 1 << 63, u32::MAX as u64 + 1] {
        feed(&mut c, others(), active(view));
        assert_eq!(c.active_views(), vec![0], "view {view}");
    }
}

/// Covers: AG-ACTIVE.FLOOD.
#[test]
fn many_active_messages_cost_no_memory() {
    let (mut c, _) = started();
    for view in 0..10_000 {
        feed(&mut c, [1, 2, 3], active(view));
    }
    assert_eq!(c.active_views(), vec![0]);
    assert_eq!(c.stored_messages(), 0, "one view per party is kept, and no message");
}

/// Covers: AG-ACTIVE.OMIT.
#[test]
fn what_was_sent_is_sent_again_every_rho() {
    let (mut c, start) = started();
    let out = c.receive(0, Message::Propose { view: 0, value: 7 }, &valid);
    assert_eq!(votes(&out, 0), vec![7]);
    let out = c.on_timer(timer(&start, TimerKind::Retransmit), &valid);
    assert!(out.broadcast.contains(&Message::Uac { view: 0, msg: UacMessage::Vote(7) }), "the Vote, again");
    assert!(out.broadcast.contains(&active(0)), "and Active");
    // And again ρ later.
    let again = c.on_timer(timer(&out, TimerKind::Retransmit), &valid);
    assert!(again.broadcast.contains(&active(0)));
    // An old timer does nothing.
    assert!(c.on_timer(timer(&start, TimerKind::Retransmit), &valid).broadcast.is_empty());
}

/// Covers: AG-ACTIVE.EQUIV, AG-ACTIVE.FORGE.
#[test]
fn random_active_views_from_corrupt_parties_change_nothing() {
    // Chaos: each corrupt party sends, besides its distorted messages,
    // random Active / Vote / Cand / Adopt / Commit / Propose for random views
    // to random parties.
    for seed in 0..seeds(40) {
        let mut cfg = Config::new(7, 2, seed);
        cfg.corrupt = vec![1, 4];
        cfg.byz = Byz::Chaos;
        cfg.gst = 1_500;
        cfg.pre_gst_delay = 300;
        cfg.early_timers = true;
        let report = run(&cfg);
        report.check_safety(&cfg);
        report.check_all_decided(&cfg);
        assert!(report.peak_window.iter().all(|&w| w <= 2), "seed {seed}: {:?}", report.peak_window);
    }
}

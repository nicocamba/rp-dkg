//! The consensus on Q inside the DKG: decision, traffic, partition until GST.

use crate::common::ConsensusSetup::{DELTA, N, T, run, seeds, views};
use dkg_avss::runs::dkg::DkgFaultPlan;
use dkg_avss::simulator::{Fifo, MessageKind, PartialSync};

#[test]
fn honest_run_decides_in_view_0() {
    for seed in 0..seeds(4) {
        let out = run(&DkgFaultPlan::default(), &mut PartialSync::new(seed, 0, DELTA), seed);
        assert!(views(&out, |_| true).iter().all(|&v| v == 0), "seed {seed}");
        assert_eq!(out.agreed_dealers.len(), N - T);
    }
}

#[test]
fn honest_consensus_traffic() {
    // In sending order the leader's Q is valid everywhere: one view. Per
    // party one Vote, Cand, Commit, Adopt, Active(0) and Decided to everyone,
    // plus the leader's proposal: 6n^2 + n messages of 5 + n/8 bytes
    // (Decided: 1 + n/8, Active: 5). Nothing is retransmitted.
    let out = run(&DkgFaultPlan::default(), &mut Fifo, 0);
    let c = out.traffic.consensus();
    assert_eq!(out.traffic.get(MessageKind::Propose).messages, N);
    for k in [
        MessageKind::Vote,
        MessageKind::Cand,
        MessageKind::Commit,
        MessageKind::Adopt,
        MessageKind::Active,
        MessageKind::Decided,
    ] {
        assert_eq!(out.traffic.get(k).messages, N * N, "{k:?}");
    }
    assert_eq!(c.messages, 6 * N * N + N);
    assert_eq!(c.bytes, 4 * N * N * 7 + N * N * 3 + N * N * 5 + N * 7);
    assert_eq!(out.traffic.get(MessageKind::Timer).messages, 0, "timers are not traffic");
}

/// Covers: NET-SCHED.OMIT.
#[test]
fn partition_until_gst() {
    // Three honest parties are cut off until GST: the others cannot decide
    // without them (they need n - t = 13), and after GST everyone decides.
    for seed in 0..seeds(3) {
        let gst = 2_000;
        let mut s = PartialSync::new(seed, gst, DELTA).with_partition(vec![12, 13, 14]);
        let out = run(&DkgFaultPlan::default(), &mut s, seed);
        assert!(out.end_time > gst, "seed {seed}");
    }
}

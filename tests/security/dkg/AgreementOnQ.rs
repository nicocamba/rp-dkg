//! Entry point DKG-Q: corrupt parties in the consensus on Q, alone or with AVSS faults.

use crate::common::ConsensusSetup::{CONSENSUS, DELTA, N, T, run, seeds, views};
use dkg_avss::F;
use dkg_avss::primitives::field::random_element;
use dkg_avss::primitives::polynomial::Poly;
use dkg_avss::protocol::avss::deal::{AvssSessionContext, ProximityMode};
use dkg_avss::runs::avss::AvssFaultPlan;
use dkg_avss::runs::dkg::{Agreement, DkgFaultPlan};
use dkg_avss::simulator::{Envelope, NoAdversary, PartialSync, Payload, Pending, Random, Scheduler, Simulation};
use rand::SeedableRng;
use rand::rngs::StdRng;
use std::cell::Cell;
use std::rc::Rc;

/// Covers: AG-PROPOSE.OMIT, AG-VOTE.OMIT, AG-CAND.OMIT, AG-ADOPT.OMIT, AG-COMMIT.OMIT, DKG-Q.OMIT.
#[test]
fn silent_leaders() {
    // P_1..P_3 (leaders of views 0, 1, 2) say nothing in the consensus: Q is
    // committed in view 3, whose leader P_4 is honest.
    let f = DkgFaultPlan { consensus_silent: vec![1, 2, 3], ..Default::default() };
    for seed in 0..seeds(3) {
        let out = run(&f, &mut PartialSync::new(seed, 0, DELTA), seed);
        let v = views(&out, |p| p >= 3);
        assert!(!v.is_empty() && v.iter().all(|&v| v == 3), "seed {seed}: {v:?}");
    }
}

/// Covers: AG-PROPOSE.EQUIV, AG-VOTE.EQUIV, AG-CAND.EQUIV, AG-ADOPT.EQUIV, AG-COMMIT.EQUIV, AG-DECIDED.EQUIV, DKG-Q.EQUIV.
#[test]
fn equivocating_parties_with_random_order() {
    // P_1..P_3 send a forged Q to half of the parties; the order is random.
    let f = DkgFaultPlan { consensus_equivocating: vec![1, 2, 3], ..Default::default() };
    for seed in 0..seeds(6) {
        run(&f, &mut Random::new(seed), seed);
    }
}

/// Covers: AG-VOTE.EQUIV, AG-CAND.EQUIV, AG-ADOPT.EQUIV, AG-COMMIT.EQUIV, NET-SCHED.ORDER, DKG-Q.EQUIV.
#[test]
fn equivocating_parties_with_early_timers() {
    // Full asynchrony: timers fire at random moments, views change all the
    // time. Safety must hold; in these runs the consensus still ends.
    let f = DkgFaultPlan { consensus_equivocating: vec![1, 2, 3], ..Default::default() };
    for seed in 0..seeds(6) {
        run(&f, &mut Random::with_early_timers(seed), seed);
    }
}

/// Covers: AG-PROPOSE.EQUIV, AG-VOTE.EQUIV, AG-CAND.EQUIV, AG-ADOPT.EQUIV, AG-COMMIT.EQUIV, AG-DECIDED.EQUIV, DKG-Q.EQUIV.
#[test]
fn equivocating_parties_before_gst() {
    let f = DkgFaultPlan { consensus_equivocating: vec![2, 5, 9], ..Default::default() };
    for seed in 0..seeds(4) {
        run(&f, &mut PartialSync::new(seed, 1_500, DELTA).with_partition(vec![0, 7]), seed);
    }
}

/// Covers: DKG-Q.EQUIV, DKG-KEY.FORGE, BC-SEND.EQUIV, AV-ECHO.FORGE, DKG-KEY.EQUIV.
#[test]
fn avss_and_consensus_faults_together() {
    // Corrupt P_1..P_3: equivocating Dealers, forged Echo, and a forged Q in
    // the consensus; partial synchrony with a late GST.
    let f = DkgFaultPlan {
        byzantine_party_ids: vec![1, 2, 3],
        equivocating_dealers: vec![1, 2, 3],
        consensus_equivocating: vec![1, 2, 3],
        avss_participant_faults: AvssFaultPlan { forged_echo_senders: vec![1, 2, 3], ..Default::default() },
        ..Default::default()
    };
    for seed in 0..seeds(4) {
        run(&f, &mut PartialSync::new(seed, 1_000, DELTA), seed);
        run(&f, &mut Random::new(seed), seed);
    }
}

/// Covers: DKG-Q.FORGE, AG-PROPOSE.FORGE.
#[test]
fn invalid_dealers_never_enter_q_even_with_a_lying_leader() {
    // P_1 (leader of view 0) has an invalid proof, so its AVSS never finishes
    // anywhere; P_1..P_3 forge Q in the consensus. Q never contains P_1.
    let f = DkgFaultPlan {
        byzantine_party_ids: vec![1, 2, 3],
        dealers_with_invalid_proof: vec![1],
        consensus_equivocating: vec![1, 2, 3],
        ..Default::default()
    };
    for seed in 0..seeds(4) {
        let out = run(&f, &mut PartialSync::new(seed, 500, DELTA), seed);
        assert!(!out.agreed_dealers.contains(&1), "seed {seed}");
    }
}

/// Holds back every AVSS message of the `late` Dealers (their Deal, Echo,
/// Ready and broadcast) until `released`; the rest, consensus included,
/// moves in random order. If only held messages are pending, it must deliver
/// one anyway: the test checks that this never happened before the release.
#[derive(Debug)]
struct HoldBack {
    late: Vec<usize>,
    released: Rc<Cell<bool>>,
    inner: Random,
}

impl Scheduler for HoldBack {
    fn pick(&mut self, pending: &Pending<'_>) -> usize {
        let held = |e: &Envelope| {
            self.late.contains(&e.instance) && !matches!(e.payload, Payload::Consensus(_) | Payload::Timer(_))
        };
        let free: Vec<usize> = (0..pending.len()).filter(|&k| !held(pending.get(k))).collect();
        if self.released.get() || free.is_empty() || free.len() == pending.len() {
            return self.inner.pick(pending);
        }
        let seqs: Vec<u64> = free.iter().map(|&k| pending.seq(k)).collect();
        free[self.inner.pick(&pending.restricted(&seqs))]
    }
}

/// One step of the run, with a bound so a bug cannot hang the test.
fn step(sim: &mut Simulation<'_>, events: &mut usize) -> bool {
    *events += 1;
    assert!(*events < 500_000, "the run does not end");
    sim.step()
}

/// Covers: DKG-Q.ORDER.
#[test]
fn dealers_that_finish_after_the_decision_are_not_needed() {
    // The AVSS of P_14..P_16 (honest) are held back by the network. All 16
    // parties decide Q without them and compute their global share; only
    // then do those three AVSS move, finish everywhere, and change nothing.
    let late = [13, 14, 15];
    let timing = match CONSENSUS {
        Agreement::Consensus(timing) => timing,
        _ => unreachable!(),
    };
    for seed in 0..seeds(3) {
        let rng = &mut StdRng::seed_from_u64(seed);
        let released = Rc::new(Cell::new(false));
        let mut sched = HoldBack { late: late.to_vec(), released: Rc::clone(&released), inner: Random::new(seed) };
        let mut adv = NoAdversary;
        let mut sim = Simulation::new(N, T, &mut sched, &mut adv).unwrap().with_consensus(timing).unwrap();
        let session = format!("order-{seed}").into_bytes();
        for dealer in 0..N {
            let c = AvssSessionContext {
                session_id: session.clone(),
                dealer_index: dealer,
                proximity: ProximityMode::Exact,
            };
            sim.start_instance(random_element(rng), &c, rng).unwrap();
        }
        sim.open();

        let global = |sim: &Simulation<'_>, p: usize| -> Option<F> {
            sim.agreed(p)?.iter().map(|&d| sim.share(d, p)).sum::<Option<F>>()
        };
        let mut events = 0;
        while !(0..N).all(|p| global(&sim, p).is_some()) {
            assert!(step(&mut sim, &mut events), "seed {seed}: some party never got its global share");
        }
        let q = sim.agreed(0).unwrap().to_vec();
        assert!((0..N).all(|p| sim.agreed(p) == Some(q.as_slice())), "seed {seed}: one Q");
        let early: Vec<F> = (0..N).map(|p| global(&sim, p).unwrap()).collect();
        let finished = sim.finished_somewhere();
        for d in late {
            assert!(!q.contains(&d), "seed {seed}: late Dealer P_{} is in Q", d + 1);
            assert!(!finished.contains(&d), "seed {seed}: late Dealer P_{} finished before the release", d + 1);
        }
        let x = sim.x_coords().to_vec();
        let poly = Poly::interpolate(&x[..=T], &early[..=T]);
        assert!((0..N).all(|p| poly.evaluate(x[p]) == early[p]), "seed {seed}: shares on one polynomial");
        let key: F = q.iter().map(|&d| sim.secret(d).unwrap()).sum();
        assert_eq!(poly.evaluate(F::from(0u64)), key, "seed {seed}: the key is the sum over Q");

        // Now the three late AVSS move and finish everywhere, after the
        // decision: no share and no Q changes.
        released.set(true);
        while step(&mut sim, &mut events) {}
        for p in 0..N {
            assert!(
                late.iter().all(|d| sim.finished_order(p).contains(d)),
                "seed {seed}: late AVSS finish at P_{}",
                p + 1
            );
        }
        assert!((0..N).all(|p| sim.agreed(p) == Some(q.as_slice())), "seed {seed}: Q does not change");
        let after: Vec<F> = (0..N).map(|p| global(&sim, p).unwrap()).collect();
        assert_eq!(early, after, "seed {seed}: late Dealers change no global share");
    }
}

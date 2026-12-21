//! Entry points BC-*: a Dealer that equivocates or omits its public Deal, and corrupt helpers.

use dkg_avss::primitives::field::random_element;
use dkg_avss::protocol::avss::deal::{AvssSessionContext, ProximityMode};
use dkg_avss::runs::avss::AvssFaultPlan;
use dkg_avss::simulator::{
    Adversary, BroadcastMode, DealerFaults, Envelope, Fifo, InstanceOutcome, MessageKind, Payload, PlanAdversary,
    PropertyViolation, Random, Reverse, Scheduler, Simulation, Slow,
};
use rand::SeedableRng;
use rand::rngs::StdRng;

const N: usize = 16;

const T: usize = 3;

const DEALER: usize = 0;

fn seeds(mode: ProximityMode) -> u64 {
    let default = match mode {
        ProximityMode::Exact => 30,
        ProximityMode::Fri => 4,
    };
    std::env::var("DKG_SIM_SEEDS").ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

/// The equivocating Dealer P_1 with helpers P_2 and P_3: P_1..P_8 get one
/// public Deal (and rows for it), P_9..P_16 another, and the helpers back
/// the second one in the broadcast and answer requests with the first.
fn equivocation() -> PlanAdversary {
    let dealers = DealerFaults { equivocating: vec![DEALER], ..Default::default() };
    PlanAdversary::new(&AvssFaultPlan::default(), &dealers, &[1, 2])
}

/// The Dealer never sends the public part to these parties (1-based).
fn missing_public(ids: Vec<usize>) -> PlanAdversary {
    PlanAdversary::for_avss(&AvssFaultPlan { missing_public_receivers: ids, ..Default::default() }, DEALER)
}

struct Run {
    outcome: Result<InstanceOutcome, PropertyViolation>,
    requests: Vec<usize>,
    replies: usize,
}

fn run(
    mut adv: PlanAdversary,
    broadcast: BroadcastMode,
    mode: ProximityMode,
    scheduler: &mut dyn Scheduler,
    seed: u64,
) -> Run {
    let ctx = AvssSessionContext { session_id: seed.to_le_bytes().to_vec(), dealer_index: DEALER, proximity: mode };
    let mut rng = StdRng::seed_from_u64(seed);
    let mut sim = Simulation::new(N, T, scheduler, &mut adv).unwrap().with_broadcast(broadcast);
    sim.start_instance(random_element(&mut rng), &ctx, &mut rng).unwrap();
    sim.open();
    sim.run_to_end();
    Run {
        outcome: sim.check_instance(DEALER),
        requests: (0..N).map(|p| sim.broadcast_state(DEALER, p).map_or(0, |r| r.requests_sent())).collect(),
        replies: sim.traffic().get(MessageKind::BcReply).messages,
    }
}

/// The broadcast's own t+1 rule. The corrupt Dealer sends the public part to
/// P_1..P_10 only (7 honest), so the honest Echo are 7 < 10. The corrupt
/// parties send their Echo only to H1 = P_4..P_7, who reach 10 and send Ready
/// (4 Ready), and their Ready only to H1 and P_8. P_8 delivers (4 + 3 = 7);
/// P_9..P_16 deliver only because 4 = t+1 Ready make them send their own.
#[derive(Debug)]
struct SplitBroadcast;

const CORRUPT: [usize; 3] = [0, 1, 2];

const H1: [usize; 4] = [3, 4, 5, 6];

impl Adversary for SplitBroadcast {
    fn is_corrupt(&self, party: usize) -> bool {
        CORRUPT.contains(&party)
    }

    fn tamper(&mut self, msg: Envelope) -> Vec<Envelope> {
        let to = msg.to;
        let keep = match msg.payload {
            Payload::PublicDeal(_) => to < 10,
            Payload::BcEcho(_) => H1.contains(&to) || CORRUPT.contains(&to),
            Payload::BcReady(_) => H1.contains(&to) || CORRUPT.contains(&to) || to == 7,
            _ => true,
        };
        if keep { vec![msg] } else { Vec::new() }
    }
}

/// Without Bracha the equivocation works: each half takes the shares of its
/// own polynomial, and the honest shares are not on one polynomial.
/// Covers: BC-SEND.EQUIV.
#[test]
fn equivocation_breaks_ideal_broadcast() {
    for seed in 0..5 {
        let r = run(equivocation(), BroadcastMode::Ideal, ProximityMode::Exact, &mut Random::new(seed), seed);
        assert_eq!(r.outcome, Err(PropertyViolation::Coherence { dealer: 1 }), "seed {seed}");
    }
}

/// With Bracha everyone delivers the same public part (the second one: the
/// helpers push it past the Echo threshold), and the first half fetches it.
/// The first half then holds rows of the other version, so they are wrong:
/// in exact mode the 8 parties of the second half are enough (2t+1 = 7) and
/// everyone finishes; in FRI mode they are not (n - t = 13) and nobody does.
/// In both, the honest parties end the same way, with coherent shares.
/// Covers: BC-SEND.EQUIV.
#[test]
fn equivocation_with_bracha() {
    for (mode, expected) in
        [(ProximityMode::Exact, InstanceOutcome::Completed), (ProximityMode::Fri, InstanceOutcome::NotCompleted)]
    {
        let mut schedulers: Vec<(u64, Box<dyn Scheduler>)> =
            (0..seeds(mode)).map(|s| (s, Box::new(Random::new(s)) as Box<dyn Scheduler>)).collect();
        schedulers.push((100, Box::new(Reverse)));
        schedulers.push((101, Box::new(Slow::new(vec![3, 4, 5], Random::new(7)))));
        for (seed, mut s) in schedulers {
            let r = run(equivocation(), BroadcastMode::Bracha, mode, s.as_mut(), seed);
            assert_eq!(r.outcome, Ok(expected), "[{mode}] seed {seed}");
            // P_4..P_8 (honest, first half) had to fetch the second version.
            assert!((3..8).all(|p| (1..=T + 1).contains(&r.requests[p])), "[{mode}] seed {seed}: {:?}", r.requests);
        }
    }
}

/// A Dealer that does not send the public part to P_5..P_7: without Bracha
/// they never get it and are left without a share while the rest finish;
/// with Bracha they ask for it (at most t+1 requests each) and everyone finishes.
/// With ideal broadcast this attack is not even possible in theory (an ideal
/// broadcast reaches everyone); the run only shows what the fetch is for.
/// Covers: BC-SEND.OMIT.
#[test]
fn missing_public_part_is_fetched() {
    let ids = || vec![5, 6, 7];
    let r = run(missing_public(ids()), BroadcastMode::Ideal, ProximityMode::Exact, &mut Fifo, 0);
    assert!(matches!(r.outcome, Err(PropertyViolation::Agreement { .. })), "{:?}", r.outcome);
    for mode in [ProximityMode::Exact, ProximityMode::Fri] {
        for seed in 0..seeds(mode) {
            let r = run(missing_public(ids()), BroadcastMode::Bracha, mode, &mut Random::new(seed), seed);
            assert_eq!(r.outcome, Ok(InstanceOutcome::Completed), "[{mode}] seed {seed}");
            // The three without it must ask; anyone may ask if its copy is
            // merely late. Never more than t+1 requests per party.
            for p in 0..N {
                let expected = if (4..7).contains(&p) { 1..=T + 1 } else { 0..=T + 1 };
                assert!(expected.contains(&r.requests[p]), "[{mode}] seed {seed}: {:?}", r.requests);
            }
            assert!(r.replies <= r.requests.iter().sum(), "[{mode}] seed {seed}: {} replies", r.replies);
        }
    }
}

/// If the public part reaches only 9 parties (the Dealer among them), there
/// are 9 < 10 Echo: nobody sends Ready, nobody delivers, nobody finishes.
/// All or nothing.
/// Covers: BC-SEND.OMIT, BC-ECHO.OMIT.
#[test]
fn too_few_echoes_nobody_delivers() {
    for seed in 0..5 {
        let r = run(
            missing_public((10..=16).collect()),
            BroadcastMode::Bracha,
            ProximityMode::Exact,
            &mut Random::new(seed),
            seed,
        );
        assert_eq!(r.outcome, Ok(InstanceOutcome::NotCompleted), "seed {seed}");
        assert_eq!(r.replies, 0);
    }
}

/// Covers: BC-READY.OMIT.
#[test]
fn broadcast_amplification_keeps_totality() {
    for mode in [ProximityMode::Exact, ProximityMode::Fri] {
        for seed in 0..seeds(mode) {
            let ctx = AvssSessionContext { session_id: vec![3], dealer_index: DEALER, proximity: mode };
            let mut rng = StdRng::seed_from_u64(seed);
            let (mut adv, mut s) = (SplitBroadcast, Random::new(seed));
            let mut sim = Simulation::new(N, T, &mut s, &mut adv).unwrap();
            sim.start_instance(random_element(&mut rng), &ctx, &mut rng).unwrap();
            sim.run_to_end();
            let ready_by_echo = (0..N).filter(|&p| sim.broadcast_state(DEALER, p).unwrap().ready_sent()).count();
            assert_eq!(ready_by_echo, N, "[{mode}] with the rule everyone ends up sending Ready");
            assert_eq!(sim.check_instance(DEALER), Ok(InstanceOutcome::Completed), "[{mode}] seed {seed}");
        }
    }
}

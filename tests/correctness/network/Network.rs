//! The simulated network and its schedulers.

use dkg_avss::primitives::field::F;
use dkg_avss::protocol::avss::deal::{AvssSessionContext, ProximityMode};
use dkg_avss::simulator::{
    Envelope, Fifo, MessageKind, Network, NoAdversary, Payload, Random, Reverse, Scheduler, Simulation, Slow,
};
use rand::SeedableRng;
use rand::rngs::StdRng;
use std::rc::Rc;

const N: usize = 16;

const T: usize = 3;

/// Six messages k = 0..5 from k % 3 to (k + 1) % 3, sent in that order:
/// returns the order in which the scheduler delivers them.
fn order(s: &mut dyn Scheduler) -> Vec<u64> {
    let mut net = Network::default();
    for k in 0..6 {
        net.send(Envelope::new(k % 3, (k + 1) % 3, 0, Payload::Agreement(Rc::new(vec![k]))));
    }
    std::iter::from_fn(|| net.deliver_next(s).map(|e| e.seq)).collect()
}

#[test]
fn fifo_and_reverse() {
    assert_eq!(order(&mut Fifo), vec![0, 1, 2, 3, 4, 5]);
    assert_eq!(order(&mut Reverse), vec![5, 4, 3, 2, 1, 0]);
}

#[test]
fn slow_parties_go_last() {
    // Party 2 is slow: the messages from or to it go last.
    let got = order(&mut Slow::new(vec![2], Fifo));
    let touches = |k: u64| (k % 3) == 2 || ((k + 1) % 3) == 2;
    let first_slow = got.iter().position(|&k| touches(k)).unwrap();
    assert!(got[first_slow..].iter().all(|&k| touches(k)), "{got:?}");
}

#[test]
fn random_is_reproducible() {
    assert_eq!(order(&mut Random::new(7)), order(&mut Random::new(7)));
    let distinct: std::collections::BTreeSet<Vec<u64>> = (0..20).map(|s| order(&mut Random::new(s))).collect();
    assert!(distinct.len() > 5, "different seeds give different orders");
}

/// Honest AVSS: n public Deals, n rows, n(n-1) Echo and n^2 Ready, plus the
/// broadcast, whatever the order.
#[test]
fn honest_traffic_does_not_depend_on_the_order() {
    let ctx = AvssSessionContext { session_id: b"net".to_vec(), dealer_index: 0, proximity: ProximityMode::Exact };
    let mut schedulers: Vec<Box<dyn Scheduler>> =
        vec![Box::new(Fifo), Box::new(Reverse), Box::new(Random::new(3)), Box::new(Slow::new(vec![4, 9], Fifo))];
    let mut results = Vec::new();
    for s in schedulers.iter_mut() {
        let fifo = format!("{s:?}") == "Fifo";
        let mut adv = NoAdversary;
        let mut sim = Simulation::new(N, T, s.as_mut(), &mut adv).unwrap();
        sim.start_instance(F::from(42u64), &ctx, &mut StdRng::seed_from_u64(1)).unwrap();
        sim.run_to_end();
        let tr = sim.traffic();
        assert_eq!(tr.get(MessageKind::PublicDeal).messages, N);
        assert_eq!(tr.get(MessageKind::PrivateRow).messages, N);
        assert_eq!(tr.get(MessageKind::Echo).messages, N * (N - 1));
        assert_eq!(tr.get(MessageKind::Ready).messages, N * N);
        // Bracha (the default) adds n^2 Echo and n^2 Ready of 32 bytes. A
        // party whose public Deal is merely slow may see 2t+1 Ready first and
        // ask for it anyway: at most t+1 requests each, none in sending order.
        assert_eq!(tr.get(MessageKind::BcEcho).messages, N * N);
        assert_eq!(tr.get(MessageKind::BcReady).messages, N * N);
        let requests = tr.get(MessageKind::BcRequest).messages;
        assert!(requests <= N * (T + 1) && tr.get(MessageKind::BcReply).messages <= requests);
        if fifo {
            assert_eq!(requests, 0, "in sending order the public Deal is never late");
        }
        assert!(sim.check_instance(0).is_ok());
        results.push((0..N).map(|p| sim.share(0, p).unwrap()).collect::<Vec<_>>());
    }
    assert!(results.windows(2).all(|w| w[0] == w[1]), "same Deal, same shares in every order");
}

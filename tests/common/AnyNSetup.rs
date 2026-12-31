//! Whole DKGs with any number of parties (change 29), on the simulator.
#![allow(dead_code)]

use dkg_avss::channel::{Identity, Mesh, Renewal};
use dkg_avss::primitives::domain::{interpolate_at_zero, make_evaluation_points};
use dkg_avss::primitives::field::{F, random_element};
use dkg_avss::primitives::reed_solomon::rs_is_codeword;
use dkg_avss::protocol::agreement::Timing;
use dkg_avss::protocol::avss::deal::{AvssSessionContext, ProximityMode};
use dkg_avss::protocol::dkg::global_share;
use dkg_avss::simulator::{Adversary, Links, Random, Simulation};
use rand::SeedableRng;
use rand::rngs::StdRng;

const TIMING: Timing = Timing { delta: 10, validity_slack: 60, rho: 20 };
const MAX_EVENTS: usize = 2_000_000;

/// (n, t) with n not a power of 2: the smallest n of several t (3t+1), one
/// below, one above and several between powers of 2.
pub const SIZES: [(usize, usize); 7] = [(7, 2), (10, 3), (13, 4), (14, 4), (15, 3), (17, 5), (20, 6)];

/// The channels of n parties, greeted with HQC.
pub fn links(n: usize) -> Links {
    let rng = &mut StdRng::seed_from_u64(42);
    let ids: Vec<Identity> = (0..n).map(|_| Identity::generate(rng)).collect();
    Links::new(Mesh::greet_all(&ids, Renewal::default(), rng).expect("honest greetings"))
}

/// Runs a DKG with the consensus and checks what it promises to the honest
/// parties: they all decide the same Q of n - t Dealers, and their global
/// shares are one polynomial of degree t whose value at 0 is the sum of the
/// secrets of Q. Returns Q.
pub fn check_dkg(n: usize, t: usize, adversary: &mut dyn Adversary, links: Option<Links>, seed: u64) -> Vec<usize> {
    let what = format!("[n={n}, t={t}, seed {seed}]");
    let rng = &mut StdRng::seed_from_u64(seed);
    let mut scheduler = Random::new(seed);
    let mut sim = Simulation::new(n, t, &mut scheduler, adversary).unwrap().with_consensus(TIMING).unwrap();
    if let Some(links) = links {
        sim = sim.with_links(links);
    }
    for dealer in 0..n {
        let ctx =
            AvssSessionContext { session_id: b"any n".to_vec(), dealer_index: dealer, proximity: ProximityMode::Exact };
        sim.start_instance(random_element(rng), &ctx, rng).unwrap();
    }
    sim.open();
    let mut events = 0;
    while sim.step() {
        events += 1;
        assert!(events < MAX_EVENTS, "{what} the run does not end");
    }

    let honest = sim.honest_parties();
    assert!(honest.len() >= n - t, "{what} at most t corrupt parties");
    let q = sim.agreed(honest[0]).unwrap_or_else(|| panic!("{what} no decision")).to_vec();
    assert_eq!(q.len(), n - t, "{what} |Q| = n - t");
    for &p in &honest {
        assert_eq!(sim.agreed(p), Some(q.as_slice()), "{what} P_{} decided another Q", p + 1);
    }
    let points = make_evaluation_points(n).unwrap();
    let xs: Vec<F> = honest.iter().map(|&p| points[p]).collect();
    let shares: Vec<F> = honest
        .iter()
        .map(|&p| global_share(&q, |d| sim.share(d, p)).unwrap_or_else(|| panic!("{what} P_{} has no share", p + 1)))
        .collect();
    assert!(rs_is_codeword(&xs, &shares, t).unwrap(), "{what} the global shares have degree t");
    if t > 0 {
        assert!(!rs_is_codeword(&xs, &shares, t - 1).unwrap(), "{what} the degree is exactly t");
    }
    let expected: F = q.iter().map(|&d| sim.shared_value(d).expect("fixed value")).sum();
    assert_eq!(interpolate_at_zero(&xs[..=t], &shares[..=t]), expected, "{what} the key is the sum over Q");
    q
}

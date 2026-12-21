//! Sealed DKG runs (change 20): identities, the mesh of channels and a
//! network adversary built from a closure.
#![allow(dead_code)]

use std::fmt;

use dkg_avss::channel::{Identity, Mesh, Renewal};
use dkg_avss::protocol::avss::deal::ProximityMode;
use dkg_avss::runs::dkg::{DkgError, DkgFaultPlan, ParallelDkgOutput, run_dkg_parallel, run_dkg_parallel_sealed};
use dkg_avss::simulator::{Frame, Links, Random, WireAdversary};
use rand::SeedableRng;
use rand::rngs::StdRng;

use super::ParallelDkgSetup::{CONSENSUS, N};

/// The long-term identities of the n parties and the channels of every pair.
pub fn deploy(renewal: Renewal) -> (Vec<Identity>, Mesh) {
    let rng = &mut StdRng::seed_from_u64(42);
    let ids: Vec<Identity> = (0..N).map(|_| Identity::generate(rng)).collect();
    let mesh = Mesh::greet_all(&ids, renewal, rng).expect("honest greetings");
    (ids, mesh)
}

pub fn links() -> Links {
    Links::new(deploy(Renewal::default()).1)
}

/// A parallel DKG (consensus, random order `seed`) on sealed links.
pub fn sealed(links: Links, mode: ProximityMode, seed: u64) -> (Result<ParallelDkgOutput, DkgError>, Links) {
    let rng = &mut StdRng::seed_from_u64(seed);
    run_dkg_parallel_sealed(&DkgFaultPlan::default(), mode, &mut Random::new(seed), CONSENSUS, links, rng)
}

/// The same run with ideal channels.
pub fn ideal(mode: ProximityMode, seed: u64) -> ParallelDkgOutput {
    let rng = &mut StdRng::seed_from_u64(seed);
    run_dkg_parallel(&DkgFaultPlan::default(), mode, &mut Random::new(seed), CONSENSUS, rng).expect("honest run")
}

type Rule = Box<dyn FnMut(usize, usize, Frame) -> Vec<(usize, usize, Frame)>>;

/// A network adversary given by a closure.
pub struct Attack(pub Rule);

impl fmt::Debug for Attack {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Attack")
    }
}

impl WireAdversary for Attack {
    fn on_frame(&mut self, from: usize, to: usize, frame: Frame) -> Vec<(usize, usize, Frame)> {
        (self.0)(from, to, frame)
    }
}

pub fn attack(rule: impl FnMut(usize, usize, Frame) -> Vec<(usize, usize, Frame)> + 'static) -> Box<Attack> {
    Box::new(Attack(Box::new(rule)))
}

//! The DKG with a number of parties that is not a power of 2 (change 29).

use crate::common::AnyNSetup::{SIZES, check_dkg, links};
use dkg_avss::primitives::domain::{Domain, make_evaluation_points};
use dkg_avss::protocol::avss::deal::{ProximityMode, run_deal};
use dkg_avss::simulator::NoAdversary;
use rand::SeedableRng;
use rand::rngs::StdRng;

use crate::common::{ctx, rand_f};

#[test]
fn honest_parties_get_one_key() {
    for (n, t) in SIZES {
        for seed in 0..3 {
            check_dkg(n, t, &mut NoAdversary, None, seed);
        }
    }
}

#[test]
fn on_sealed_channels() {
    for (n, t) in [(7, 2), (14, 4), (17, 5)] {
        check_dkg(n, t, &mut NoAdversary, Some(links(n)), 1);
    }
}

/// The smallest DKGs: one fault out of 4, and no fault at all.
#[test]
fn smallest_sizes() {
    for (n, t) in [(4, 1), (5, 1), (6, 1), (2, 0), (3, 0)] {
        check_dkg(n, t, &mut NoAdversary, None, 5);
    }
}

/// The N - n spare points of the FFT are internal: nobody gets a value at
/// one of them, and no message grows because of them.
#[test]
fn spare_points_never_leave_the_dealer() {
    for (n, t) in SIZES {
        let deal =
            run_deal(rand_f(), n, t, &ctx(b"spare", ProximityMode::Exact), &mut StdRng::seed_from_u64(9)).unwrap();
        assert_eq!(deal.private.len(), n, "one row per party");
        assert_eq!((deal.broadcast.c_phi_y.len(), deal.broadcast.c_r_y.len()), (n, n), "one root per party");
        assert!(deal.private.iter().all(|m| m.a_i.len() == n && m.b_i.len() == n), "rows of n values");
        let d = Domain::new(n).unwrap();
        assert_eq!((d.size(), d.order()), (n, n.next_power_of_two()));
        assert_eq!(make_evaluation_points(n).unwrap(), d.points());
    }
}

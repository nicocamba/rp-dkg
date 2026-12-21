//! The mesh of channels (change 20): greet once, ratchet after each DKG,
//! greet again every K DKGs or when a party reboots.

use dkg_avss::channel::handshake::HANDSHAKE_BYTES;
use dkg_avss::channel::{Identity, Mesh, Renewal};
use rand::SeedableRng;
use rand::rngs::StdRng;

const N: usize = 5;

fn deploy(renewal: Renewal) -> (Vec<Identity>, Mesh, StdRng) {
    let mut rng = StdRng::seed_from_u64(7);
    let ids: Vec<Identity> = (0..N).map(|_| Identity::generate(&mut rng)).collect();
    let mesh = Mesh::greet_all(&ids, renewal, &mut rng).unwrap();
    (ids, mesh, rng)
}

/// i seals, j opens.
fn talks(mesh: &mut Mesh, i: usize, j: usize) -> bool {
    let sealed = mesh.end(i, j).unwrap().seal(b"h", b"hello");
    mesh.end(j, i).unwrap().open(b"h", &sealed).as_deref() == Ok(b"hello".as_slice())
}

#[test]
fn deployment_greets_every_pair_once() {
    let (_, mut mesh, _) = deploy(Renewal::default());
    let pairs = N * (N - 1) / 2;
    assert_eq!(mesh.greetings(), pairs);
    assert_eq!(mesh.greeting_bytes(), pairs * HANDSHAKE_BYTES);
    for i in 0..N {
        assert!(mesh.end(i, i).is_none(), "no channel with oneself");
        for j in (0..N).filter(|&j| j != i) {
            assert!(talks(&mut mesh, i, j), "{i} -> {j}");
        }
    }
}

/// K = 3: two ratchets, and the third DKG ends with a new greeting.
/// K = 1 greets after every DKG, K = ∞ never.
#[test]
fn every_k_dkgs_every_pair_greets_again() {
    let pairs = N * (N - 1) / 2;
    for (renewal, greeted) in [
        (Renewal::EveryDkgs(3), [false, false, true, false, false, true]),
        (Renewal::EveryDkgs(1), [true; 6]),
        (Renewal::Never, [false; 6]),
    ] {
        let (ids, mut mesh, mut rng) = deploy(renewal);
        for (k, &expected) in greeted.iter().enumerate() {
            assert_eq!(mesh.after_dkg(&ids, &mut rng).unwrap(), expected, "{renewal:?} DKG {k}");
            assert!(talks(&mut mesh, 0, 1) && talks(&mut mesh, 3, 2), "{renewal:?} DKG {k}");
        }
        let rounds = 1 + greeted.iter().filter(|&&g| g).count();
        assert_eq!(mesh.greetings(), rounds * pairs, "{renewal:?}");
    }
}

/// A reboot: the party greets the other n - 1; the channels between the
/// others are not touched (their counters go on).
#[test]
fn a_rebooted_party_greets_everyone_again() {
    let (ids, mut mesh, mut rng) = deploy(Renewal::Never);
    let before = mesh.greetings();
    let old = mesh.end(2, 4).unwrap().seal(b"h", b"before the reboot");
    let untouched = mesh.end(0, 1).unwrap().seal(b"h", b"other pair");
    mesh.regreet_party(&ids, 4, &mut rng).unwrap();
    assert_eq!(mesh.greetings(), before + N - 1);
    assert!(mesh.end(4, 2).unwrap().open(b"h", &old).is_err(), "new keys: the old message no longer opens");
    assert!(mesh.end(1, 0).unwrap().open(b"h", &untouched).is_ok(), "the pair (0, 1) keeps its keys");
    assert!(talks(&mut mesh, 4, 2) && talks(&mut mesh, 2, 4));
}

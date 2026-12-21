//! Entry point PR-FS: Fiat-Shamir challenges bound to all their inputs.

use dkg_avss::primitives::transcript::Transcript;
use std::num::NonZeroUsize;

fn nz(n: usize) -> NonZeroUsize {
    NonZeroUsize::new(n).unwrap()
}

/// Covers: PR-FS.FORGE, PR-FS.REPLAY, PR-FS.MALF.
#[test]
fn transcript_object() {
    let mut a = Transcript::new("P");
    let mut b = Transcript::new("P");
    a.absorb_bytes("x", b"hello");
    b.absorb_bytes("x", b"hello");
    assert_eq!(a.challenge_field("c"), b.challenge_field("c"), "deterministic");

    let (mut c1, mut c2) = (Transcript::new("P"), Transcript::new("P"));
    c1.absorb_bytes("ab", b"c");
    c2.absorb_bytes("a", b"bc");
    assert_ne!(c1.state(), c2.state(), "injective encoding");

    let (mut d1, mut d2) = (Transcript::new("P"), Transcript::new("P"));
    d1.absorb_bytes("x", b"ab");
    d2.absorb_bytes("x", b"a");
    d2.absorb_bytes("x", b"b");
    assert_ne!(d1.state(), d2.state(), "absorbing \"ab\" != \"a\" then \"b\"");

    let (mut e1, mut e2) = (Transcript::new("P"), Transcript::new("P"));
    e1.absorb_bytes("x", b"1");
    e1.absorb_bytes("y", b"2");
    e2.absorb_bytes("y", b"2");
    e2.absorb_bytes("x", b"1");
    assert_ne!(e1.state(), e2.state(), "the absorption order matters");

    assert_ne!(Transcript::new("P").state(), Transcript::new("Q").state(), "the label separates transcripts");

    let mut f = Transcript::new("P");
    assert_ne!(f.challenge_field("r"), f.challenge_field("r"), "two consecutive challenges differ");

    let (mut g1, mut g2) = (Transcript::new("P"), Transcript::new("P"));
    g1.challenge_field("alpha");
    g1.absorb_bytes("m", b"z");
    g2.absorb_bytes("m", b"z");
    assert_ne!(g1.challenge_field("beta"), g2.challenge_field("beta"), "each challenge bound to the previous ones");

    let mut h = Transcript::new("P");
    let mut hits = [0usize; 16];
    for _ in 0..2000 {
        let v = h.challenge_index("q", nz(16));
        assert!(v < 16);
        hits[v] += 1;
    }
    assert!(hits.iter().all(|&x| x > 0), "challenge_index(16): all 16 values appear");

    let mut h3 = Transcript::new("P");
    assert!((0..500).all(|_| h3.challenge_index("q", nz(3)) < 3), "bound not a power of 2");
    assert_eq!(Transcript::new("P").challenge_index("q", nz(1)), 0, "bound 1");
    // challenge_index(0): in C++ it threw at run time; here the bound cannot even be built.
    assert!(NonZeroUsize::new(0).is_none());
}

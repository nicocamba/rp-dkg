//! The network as an attacker of the bytes (change 20): it sees every
//! sealed frame and can drop it, copy it, change it, send it to someone
//! else, claim another sender, or keep it for another session. It has no
//! keys, so nothing it changes opens; the protocol only sees what the
//! honest parties sealed.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use dkg_avss::protocol::avss::deal::ProximityMode;
use dkg_avss::simulator::{Frame, FrameBody, Links};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use crate::common::ParallelDkgSetup::N;
use crate::common::SealedSetup::{attack, links, sealed};

/// A run under `attack`: it must end well, and the frames the attack made
/// up must all be rejected by the seal.
fn survives(l: Links, seed: u64, made_up: &Rc<Cell<usize>>) -> Links {
    let (out, l) = sealed(l, ProximityMode::Exact, seed);
    out.unwrap_or_else(|e| panic!("seed {seed}: {e}"));
    assert!(made_up.get() > 0, "the attack did something");
    assert_eq!(l.rejected().sealing, made_up.get(), "every made-up frame fails to open");
    assert_eq!(l.rejected().encoding, 0);
    l
}

fn counter() -> Rc<Cell<usize>> {
    Rc::new(Cell::new(0))
}

/// Frames of party 0 never arrive: for the others it is as if it had
/// crashed, which the DKG tolerates; its AVSS is not in Q.
/// Covers: NET-LINK.OMIT.
#[test]
fn a_party_whose_frames_are_all_dropped_is_a_crashed_party() {
    let l = links().with_adversary(attack(|from, to, f| if from == 0 { vec![] } else { vec![(from, to, f)] }));
    let (out, l) = sealed(l, ProximityMode::Exact, 5);
    let out = out.unwrap();
    assert!(!out.agreed_dealers.contains(&1), "Dealer P_1 was never heard");
    assert_eq!(l.rejected().sealing, 0);
}

/// Every frame twice: the second copy is a used counter.
/// Covers: NET-LINK.DUP.
#[test]
fn every_frame_delivered_twice_opens_once() {
    let copies = counter();
    let c = Rc::clone(&copies);
    let l = links().with_adversary(attack(move |from, to, f| {
        c.set(c.get() + 1);
        vec![(from, to, f.clone()), (from, to, f)]
    }));
    survives(l, 6, &copies);
}

/// A changed copy (a bit of the ciphertext, the counter or the instance)
/// arrives next to the real frame: it does not open, the real one does.
/// Covers: NET-LINK.FORGE.
#[test]
fn changed_frames_do_not_open() {
    let forged = counter();
    let c = Rc::clone(&forged);
    let rng = RefCell::new(StdRng::seed_from_u64(1));
    let l = links().with_adversary(attack(move |from, to, f| {
        let mut bad = f.clone();
        let mut rng = rng.borrow_mut();
        let FrameBody::Sealed(s) = &mut bad.body else { unreachable!("only frames between two parties") };
        match rng.gen_range(0..3) {
            0 => {
                let i = rng.gen_range(0..s.ciphertext.len());
                s.ciphertext[i] ^= 1 << rng.gen_range(0..8);
            }
            1 => s.counter ^= 1 << rng.gen_range(0..64),
            _ => bad.instance = Some(bad.instance.map_or(0, |d| (d + 1) % N)),
        }
        c.set(c.get() + 1);
        vec![(from, to, bad), (from, to, f)]
    }));
    survives(l, 7, &forged);
}

/// Copies of the frames of P_1 to P_2 also go to P_3 (redirected) and to
/// P_2 again claiming to come from P_6 (spoofed sender).
/// Covers: NET-LINK.SPOOF.
#[test]
fn redirected_or_spoofed_frames_do_not_open() {
    let made_up = counter();
    let c = Rc::clone(&made_up);
    let l = links().with_adversary(attack(move |from, to, f| {
        if (from, to) != (0, 1) {
            return vec![(from, to, f)];
        }
        c.set(c.get() + 2);
        vec![(0, 2, f.clone()), (5, 1, f.clone()), (0, 1, f)]
    }));
    survives(l, 8, &made_up);
}

/// The frames of P_1 are moved to another AVSS instance (the original is
/// dropped, so the counter is fresh and only the header protects): none
/// opens. For the others P_1 is a crashed party.
/// Covers: NET-LINK.REPLAY, AV-READY.REPLAY.
#[test]
fn frames_moved_to_another_instance_do_not_open() {
    let moved = counter();
    let c = Rc::clone(&moved);
    let l = links().with_adversary(attack(move |from, to, mut f| {
        if from == 0
            && let Some(d) = f.instance
        {
            f.instance = Some((d + 1) % N);
            c.set(c.get() + 1);
        }
        vec![(from, to, f)]
    }));
    // Consensus frames of P_1 (no instance) still go through.
    survives(l, 9, &moved);
}

/// The frames of P_1 to P_2 are kept out of one DKG and delivered in the
/// next one, on the same channels (no ratchet in between, so the keys are
/// the same and the counters were never used by P_2): only the session in
/// the header stops them. Old Ready, Active, Decided or Q messages cannot
/// leak into a new DKG.
/// Covers: NET-LINK.REPLAY, AV-READY.REPLAY, AG-ACTIVE.REPLAY, AG-DECIDED.REPLAY, DKG-Q.REPLAY.
#[test]
fn frames_kept_from_another_session_do_not_open() {
    let kept: Rc<RefCell<Vec<Frame>>> = Rc::default();
    let k = Rc::clone(&kept);
    let l = links().with_adversary(attack(move |from, to, f| {
        if (from, to) == (0, 1) {
            k.borrow_mut().push(f);
            return vec![];
        }
        vec![(from, to, f)]
    }));
    let (first, l) = sealed(l, ProximityMode::Exact, 10);
    first.expect("P_2 does without P_1's frames");
    let replayed = counter();
    replayed.set(kept.borrow().len());
    assert!(kept.borrow().iter().any(|f| f.instance.is_none()), "consensus frames (Active, Decided...) among them");
    let old = Rc::clone(&kept);
    let l = Links::new(l.into_mesh()).with_adversary(attack(move |from, to, f| {
        let mut out: Vec<_> = old.borrow_mut().drain(..).map(|f| (0, 1, f)).collect();
        out.push((from, to, f));
        out
    }));
    survives(l, 11, &replayed);
}

/// Bytes that are not a sealed frame: an unsealed ("local") message that
/// claims to come from another party, or a ciphertext cut short.
/// Covers: NET-LINK.MALF.
#[test]
fn unsealed_or_truncated_frames_do_not_open() {
    let made_up = counter();
    let c = Rc::clone(&made_up);
    let l = links().with_adversary(attack(move |from, to, f| {
        let FrameBody::Sealed(s) = &f.body else { unreachable!() };
        let mut short = s.clone();
        short.ciphertext.truncate(s.ciphertext.len() / 2);
        let local = Frame { instance: f.instance, body: FrameBody::Local(vec![4]) }; // a Ready
        let cut = Frame { instance: f.instance, body: FrameBody::Sealed(short) };
        c.set(c.get() + 2);
        vec![(from, to, local), (from, to, cut), (from, to, f)]
    }));
    survives(l, 12, &made_up);
}

/// Junk frames with random counters: each costs one tag check and leaves
/// nothing behind (only an authentic frame marks its counter as used).
/// Covers: NET-LINK.FLOOD.
#[test]
fn junk_frames_cost_a_tag_check_and_no_memory() {
    let junk = counter();
    let c = Rc::clone(&junk);
    let rng = RefCell::new(StdRng::seed_from_u64(2));
    let l = links().with_adversary(attack(move |from, to, f| {
        let mut out = vec![(from, to, f.clone())];
        if from == 2 {
            let mut rng = rng.borrow_mut();
            for _ in 0..10 {
                let FrameBody::Sealed(mut s) = f.body.clone() else { unreachable!() };
                s.counter = rng.r#gen();
                rng.fill(s.ciphertext.as_mut_slice());
                out.push((from, to, Frame { instance: f.instance, body: FrameBody::Sealed(s) }));
                c.set(c.get() + 1);
            }
        }
        out
    }));
    survives(l, 13, &junk);
}

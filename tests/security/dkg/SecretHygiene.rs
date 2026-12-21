//! Secret hygiene (change 21): the types that hold secrets (private rows,
//! the values of an Echo, the verified pairs, the reconstructed share, the
//! outputs of the runs and the simulator's view) never print a secret value,
//! and they wipe themselves when dropped.

use dkg_avss::F;
use dkg_avss::primitives::field::random_element;
use dkg_avss::primitives::matrix::Matrix;
use dkg_avss::primitives::polynomial::{BivPoly, Poly};
use dkg_avss::protocol::avss::deal::{PrivateMessage, ProximityMode};
use dkg_avss::protocol::avss::getshare::{EchoMessage, GetShareResult, ValidPair};
use dkg_avss::runs::avss::{AvssOutput, run_avss};
use dkg_avss::runs::dkg::{DkgFaultPlan, DkgOutput, ParallelDkgOutput, run_dkg};
use dkg_avss::simulator::{Fifo, NoAdversary, Simulation};
use rand::thread_rng;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::common::SealedSetup::ideal;
use crate::common::{Honest, N, T, ctx};

/// No secret value shows up in `text`. A random field element has about 38
/// decimal digits; tiny values (0, 1...) are skipped, they would match
/// anything ("P_1").
fn shows_none(text: &str, secrets: impl IntoIterator<Item = F>, what: &str) {
    for s in secrets {
        let digits = s.to_string();
        if digits.len() >= 10 {
            assert!(!text.contains(&digits), "{what} prints a secret value: {text}");
        }
    }
}

/// Covers: DKG-KEY.LEAK.
#[test]
fn messages_and_participant_state_print_no_secret() {
    for mode in [ProximityMode::Exact, ProximityMode::Fri] {
        let h = Honest::run(ctx(b"hygiene", mode));
        let row = &h.deal.private[2];
        let row_values = row.a_i.iter().chain(&row.b_i).copied().collect::<Vec<_>>();
        shows_none(&format!("{row:?}"), row_values.clone(), "PrivateMessage");
        let all_rows: Vec<F> = h.deal.private.iter().flat_map(|r| r.a_i.iter().chain(&r.b_i).copied()).collect();
        shows_none(&format!("{:?}", h.deal), all_rows.clone(), "DealResult");
        let echo = h.echo(2, 5);
        shows_none(&format!("{echo:?}"), [echo.a_ij, echo.b_ij], "EchoMessage");
        // A participant holds its row, the buffered Echo and the pairs of V.
        let p = h.with_deal(2);
        shows_none(&format!("{p:?}"), all_rows, "ParticipantState");
        let pair = ValidPair { from_index: 3, a_ji: random_element(&mut thread_rng()), b_ji: echo.b_ij };
        let text = format!("{pair:?}");
        shows_none(&text, [pair.a_ji, pair.b_ji], "ValidPair");
        assert!(text.contains("from_index: 3"), "the public index is still shown: {text}");
    }
}

/// Covers: DKG-KEY.LEAK.
#[test]
fn outputs_and_the_simulator_print_no_secret() {
    let rng = &mut thread_rng();
    let avss = run_avss(rng).unwrap();
    shows_none(&format!("{avss:?}"), avss.shares.iter().copied().chain([avss.secret]), "AvssOutput");
    let dkg = run_dkg(&DkgFaultPlan::default(), ProximityMode::Exact, rng).unwrap();
    let text = format!("{dkg:?}");
    shows_none(&text, dkg.global_shares.iter().copied(), "DkgOutput");
    assert!(text.contains("accepted_dealers"), "public fields are still shown: {text}");
    let par = ideal(ProximityMode::Exact, 3);
    shows_none(&format!("{par:?}"), par.global_shares.iter().flatten().copied(), "ParallelDkgOutput");

    // The simulator keeps every secret and every share to check the run.
    let (mut sched, mut adv) = (Fifo, NoAdversary);
    let mut sim = Simulation::new(N, T, &mut sched, &mut adv).unwrap();
    let secret = random_element(rng);
    sim.start_instance(secret, &ctx(b"sim", ProximityMode::Exact), rng).unwrap();
    sim.run_to_end();
    let shares: Vec<F> = (0..N).filter_map(|p| sim.share(0, p)).collect();
    assert_eq!(shares.len(), N);
    shows_none(&format!("{sim:?}"), shares.into_iter().chain([secret]), "Simulation");
}

/// `zeroize` (what `Drop` calls) leaves nothing behind.
/// Covers: DKG-KEY.LEAK.
#[test]
fn wiping_leaves_no_secret_behind() {
    let h = Honest::run(ctx(b"wipe", ProximityMode::Fri));
    let mut row = h.deal.private[0].clone();
    row.zeroize();
    assert!(row.a_i.is_empty() && row.b_i.is_empty());
    let mut echo = h.echo(0, 1);
    echo.zeroize();
    assert_eq!((echo.a_ij, echo.b_ij), (F::from(0u64), F::from(0u64)));
    let mut pair = ValidPair { from_index: 1, a_ji: F::from(7u64), b_ji: F::from(9u64) };
    pair.zeroize();
    assert_eq!((pair.a_ji, pair.b_ji), (F::from(0u64), F::from(0u64)));
    let mut share = GetShareResult {
        phi_share: Poly::from_coeffs(vec![F::from(5u64), F::from(6u64)]),
        r_share: Poly::from_coeffs(vec![F::from(8u64)]),
    };
    share.zeroize();
    assert!(share.phi_share.is_zero() && share.r_share.is_zero());
    let mut out = run_avss(&mut thread_rng()).unwrap();
    out.zeroize();
    assert!(out.shares.is_empty() && out.secret == F::from(0u64));
    let mut biv = BivPoly::from_coeffs(vec![vec![F::from(3u64); 4]; 4]);
    biv.zeroize();
    assert!(biv.coeffs_x().is_empty());
}

fn wipes_on_drop<T: ZeroizeOnDrop>() {}
fn can_be_wiped<T: Zeroize>() {}

/// Every type that holds a secret wipes itself when dropped (a compile-time
/// check: `ZeroizeOnDrop` is only given together with the `Drop`). The
/// Dealer's polynomials and grids, which are not types of their own, are
/// wiped by `run_deal` (`Zeroizing`).
/// Covers: DKG-KEY.LEAK.
#[test]
fn every_secret_type_wipes_itself_on_drop() {
    wipes_on_drop::<PrivateMessage>();
    wipes_on_drop::<EchoMessage>();
    wipes_on_drop::<ValidPair>();
    wipes_on_drop::<GetShareResult>();
    wipes_on_drop::<AvssOutput>();
    wipes_on_drop::<DkgOutput>();
    wipes_on_drop::<ParallelDkgOutput>();
    can_be_wiped::<Poly>();
    can_be_wiped::<BivPoly>();
    can_be_wiped::<Matrix>();
}

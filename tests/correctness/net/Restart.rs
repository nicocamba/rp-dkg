//! Two DKGs in a row over TCP, with a party that restarts between them
//! (change 25).

use std::net::TcpListener;
use std::thread;
use std::time::Duration;

use crate::common::NetSetup::{N, T, Together, listeners, no_channels, party_in_dkg, public_keys};
use dkg_avss::net::tcp::{self, TcpConfig};
use dkg_avss::primitives::domain::make_evaluation_points;
use dkg_avss::primitives::reed_solomon::rs_is_codeword;

#[test]
fn a_party_that_restarts_between_two_dkgs_has_its_share_in_the_second() {
    let (ls, addrs) = listeners();
    let keys = public_keys(N);
    let together = [Together::new(N), Together::new(N)];
    let handles: Vec<_> = ls
        .into_iter()
        .enumerate()
        .map(|(i, l): (usize, TcpListener)| {
            let (keys, addrs, together) = (keys.clone(), addrs.clone(), together.clone());
            thread::spawn(move || {
                let mut channels = no_channels();
                let mut results = Vec::new();
                for number in [1, 2] {
                    // P_9 restarts: it only keeps its long-term key.
                    if i == 8 {
                        channels = no_channels();
                    }
                    let mut p = party_in_dkg(i, &keys, number, channels);
                    tcp::run(
                        &mut p,
                        l.try_clone().unwrap(),
                        TcpConfig::new(addrs.clone()),
                        // Until every pair has a channel that works: in DKG 2
                        // the parties below P_9 have to notice that it does
                        // not answer.
                        together[number as usize - 1]
                            .done_when(move |p| p.is_done() && (0..N).all(|j| j == i || p.is_confirmed(j))),
                        Duration::from_millis(100),
                        Duration::from_secs(60),
                    )
                    .unwrap();
                    results.push((p.agreed().map(<[usize]>::to_vec), p.global_share(), p.channels_ready()));
                    channels = p.into_channels();
                }
                results
            })
        })
        .collect();
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let xs = make_evaluation_points(N).unwrap();
    for dkg in 0..2 {
        let q = results[0][dkg].0.clone().expect("decided");
        let shares: Vec<_> = results.iter().map(|r| r[dkg].1.expect("every party has its share")).collect();
        assert!(results.iter().all(|r| r[dkg].0.as_ref() == Some(&q)));
        assert!(rs_is_codeword(&xs, &shares, T).unwrap(), "DKG {}: one key", dkg + 1);
    }
    assert_eq!(results[8][1].2, N - 1, "P_9 has a channel with everyone again");
}

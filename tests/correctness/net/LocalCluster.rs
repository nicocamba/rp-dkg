//! The DKG on a real network (change 24): 16 parties, each in its own
//! thread, talking over TCP sockets on 127.0.0.1.

use crate::common::NetSetup::{N, T, listeners, run_cluster};
use dkg_avss::net::Party;
use dkg_avss::primitives::domain::make_evaluation_points;
use dkg_avss::primitives::reed_solomon::rs_is_codeword;

#[test]
fn sixteen_parties_on_localhost_tcp_run_the_dkg() {
    let (ls, addrs) = listeners();
    // The DKG may end before the slowest greetings and Dealers: wait for all.
    let everything = |p: &Party| p.channels_ready() == N - 1 && p.node().finished_order().len() == N;
    let outcomes: Vec<_> =
        run_cluster(ls.into_iter().map(Some).collect(), addrs, everything).into_iter().flatten().collect();
    for (i, o) in outcomes.iter().enumerate() {
        assert_eq!(o.channels, N - 1, "P_{} greeted everyone", i + 1);
        assert_eq!(o.finished, N, "every AVSS finished for P_{}", i + 1);
    }
    let q = outcomes[0].agreed.clone().expect("P_1 decided");
    assert_eq!(q.len(), N - T);
    let xs = make_evaluation_points(N).unwrap();
    let mut shares = Vec::new();
    for (i, o) in outcomes.iter().enumerate() {
        assert_eq!(o.agreed.as_ref(), Some(&q), "P_{} decided another Q", i + 1);
        shares.push(o.share.unwrap_or_else(|| panic!("P_{} has no share", i + 1)));
        // Nobody attacks here: nothing is refused but copies sent again on
        // a new connection.
        let r = o.refused;
        assert_eq!(
            (r.malformed_packet, r.wrong_role, r.tampered, r.malformed_body),
            (0, 0, 0, 0),
            "P_{}: {r:?}",
            i + 1
        );
    }
    assert!(rs_is_codeword(&xs, &shares, T).unwrap(), "the shares are on one degree-t polynomial");
    let sent: u64 = outcomes.iter().map(|o| o.report.bytes_sent).sum();
    let slowest = outcomes.iter().filter_map(|o| o.report.time_to_share).max().unwrap();
    eprintln!("16 parties on TCP: {} KB sent in all, slowest share after {slowest:?}", sent / 1024);
}

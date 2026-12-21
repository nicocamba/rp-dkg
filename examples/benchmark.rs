//! Benchmark: Deal + verification of the Deal by one participant, repeated, in
//! both modes (equivalent to tools/cpp_exporter/benchmark.cpp).
//!   cargo run --release --example benchmark

use std::time::Instant;

use dkg_avss::primitives::field::random_element;
use dkg_avss::primitives::system_parameters::{SYSTEM_PARTICIPANTS as N, SYSTEM_THRESHOLD as T};
use dkg_avss::protocol::avss::deal::{AvssSessionContext, ProximityMode, run_deal};
use dkg_avss::protocol::avss::getshare::ParticipantState;

fn main() {
    let rng = &mut rand::thread_rng();
    let reps = 50;
    for mode in [ProximityMode::Exact, ProximityMode::Fri] {
        let ctx = AvssSessionContext { session_id: b"bench".to_vec(), dealer_index: 0, proximity: mode };
        let (mut deal_ms, mut verify_ms) = (0.0, 0.0);
        for _ in 0..reps {
            let t0 = Instant::now();
            let d = run_deal(random_element(rng), N, T, &ctx, rng).unwrap();
            let t1 = Instant::now();
            let mut p = ParticipantState::new(5, N, T, &ctx).unwrap();
            let r = p.receive_deal(&d.broadcast, &d.private[5]);
            let t2 = Instant::now();
            assert!(p.hon_d() && r.echoes.len() == N - 1);
            deal_ms += (t1 - t0).as_secs_f64() * 1e3;
            verify_ms += (t2 - t1).as_secs_f64() * 1e3;
        }
        println!("{mode}: deal {:.3} ms, verify {:.3} ms", deal_ms / reps as f64, verify_ms / reps as f64);
    }
}

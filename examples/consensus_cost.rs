//! Cost of agreeing on Q (change 17): the parallel DKG with the consensus
//! against the ideal oracle, for n = 16, in sending order and with partial
//! synchrony. Then (change 19) the cost of the retransmission period ρ of
//! the bounded-memory consensus. Run: `cargo run --release --example consensus_cost`.

use dkg_avss::protocol::agreement::Timing;
use dkg_avss::protocol::avss::deal::ProximityMode;
use dkg_avss::runs::dkg::{Agreement, AgreementPolicy, DkgFaultPlan, run_dkg_parallel};
use dkg_avss::simulator::{Fifo, MessageKind, PartialSync, Scheduler};
use rand::SeedableRng;
use rand::rngs::StdRng;

fn main() {
    let consensus = Agreement::Consensus(Timing::default());
    let oracle = Agreement::Oracle(AgreementPolicy::Earliest);
    let runs: Vec<(&str, Agreement, Box<dyn Scheduler>, DkgFaultPlan)> = vec![
        ("oracle, sending order", oracle, Box::new(Fifo), DkgFaultPlan::default()),
        ("consensus, sending order", consensus, Box::new(Fifo), DkgFaultPlan::default()),
        ("consensus, partial synchrony", consensus, Box::new(PartialSync::new(1, 0, 10)), DkgFaultPlan::default()),
        (
            "consensus, 3 silent leaders",
            consensus,
            Box::new(PartialSync::new(1, 0, 10)),
            DkgFaultPlan { consensus_silent: vec![1, 2, 3], ..Default::default() },
        ),
    ];
    let mut rows = Vec::new();
    for (name, agreement, mut s, f) in runs {
        let out = run_dkg_parallel(&f, ProximityMode::Exact, s.as_mut(), agreement, &mut StdRng::seed_from_u64(1))
            .expect("the DKG works");
        let c = out.traffic.consensus();
        let total = MessageKind::ALL.iter().fold((0, 0), |(m, b), &k| {
            let t = out.traffic.get(k);
            (m + t.messages, b + t.bytes)
        });
        rows.push((name, c.messages, c.bytes, total.0, total.1));
    }
    println!();
    println!("{:<30} {:>10} {:>10} {:>12} {:>12}", "run", "cons msgs", "cons bytes", "all msgs", "all bytes");
    for (name, cm, cb, am, ab) in rows {
        println!("{name:<30} {cm:>10} {cb:>10} {am:>12} {ab:>12}");
    }
    rho_sweep();
}

/// Consensus traffic and end time for several ρ (Δ = 10), mean of 10 seeds.
fn rho_sweep() {
    type Scenario = (&'static str, fn(u64) -> PartialSync, DkgFaultPlan);
    let scenarios: Vec<Scenario> = vec![
        ("partial synchrony", |seed| PartialSync::new(seed, 0, 10), DkgFaultPlan::default()),
        (
            "3 silent leaders",
            |seed| PartialSync::new(seed, 0, 10),
            DkgFaultPlan { consensus_silent: vec![1, 2, 3], ..Default::default() },
        ),
        (
            "3 cut off until GST=2000",
            |seed| PartialSync::new(seed, 2_000, 10).with_partition(vec![12, 13, 14]),
            DkgFaultPlan::default(),
        ),
    ];
    let seeds = 1..=10u64;
    println!();
    println!(
        "{:<26} {:>5} {:>10} {:>11} {:>9}",
        "run (mean of 10 seeds)", "rho", "cons msgs", "cons bytes", "end time"
    );
    for (name, scheduler, faults) in &scenarios {
        for rho in [10, 20, 50, 100] {
            let timing = Timing { rho, ..Timing::default() };
            let (mut msgs, mut bytes, mut time) = (0, 0, 0);
            for seed in seeds.clone() {
                let mut s = scheduler(seed);
                let out = run_dkg_parallel(
                    faults,
                    ProximityMode::Exact,
                    &mut s,
                    Agreement::Consensus(timing),
                    &mut StdRng::seed_from_u64(seed),
                )
                .expect("the DKG works");
                let c = out.traffic.consensus();
                msgs += c.messages;
                bytes += c.bytes;
                time += out.end_time as usize;
            }
            let k = seeds.clone().count();
            println!("{name:<26} {rho:>5} {:>10} {:>11} {:>9}", msgs / k, bytes / k, time / k);
        }
    }
}

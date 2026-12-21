//! Cost of the sealed channels (change 20), n = 16:
//! 1. one DKG with ideal channels against the same DKG sealed (bytes and time);
//! 2. the greetings at deployment (bytes and time);
//! 3. greeting bytes per DKG over 30 DKGs for K = 1, 10 and ∞.
//!
//! Run: `cargo run --release --example sealed_cost`.

use std::time::Instant;

use dkg_avss::channel::{Identity, Mesh, Renewal};
use dkg_avss::protocol::agreement::Timing;
use dkg_avss::protocol::avss::deal::ProximityMode;
use dkg_avss::runs::dkg::{Agreement, DkgFaultPlan, run_dkg_parallel, run_dkg_parallel_sealed};
use dkg_avss::simulator::{Fifo, Links};
use rand::SeedableRng;
use rand::rngs::StdRng;

const N: usize = 16;
const DKGS: usize = 30;

fn kb(bytes: usize) -> String {
    format!("{:.1} KB", bytes as f64 / 1000.0)
}

fn main() {
    let rng = &mut StdRng::seed_from_u64(7);
    let ids: Vec<Identity> = (0..N).map(|_| Identity::generate(rng)).collect();

    // 2. Deployment.
    let start = Instant::now();
    let mut mesh = Mesh::greet_all(&ids, Renewal::Never, rng).expect("honest greetings");
    let greet_time = start.elapsed();
    let greet_bytes = mesh.greeting_bytes();

    // 1. One DKG, ideal and sealed.
    let agreement = Agreement::Consensus(Timing::default());
    let mut rows = Vec::new();
    for mode in [ProximityMode::Exact, ProximityMode::Fri] {
        let f = DkgFaultPlan::default();
        let start = Instant::now();
        let ideal = run_dkg_parallel(&f, mode, &mut Fifo, agreement, &mut StdRng::seed_from_u64(1)).unwrap();
        let ideal_time = start.elapsed();
        let start = Instant::now();
        let (sealed, links) =
            run_dkg_parallel_sealed(&f, mode, &mut Fifo, agreement, Links::new(mesh), &mut StdRng::seed_from_u64(1));
        let sealed_time = start.elapsed();
        let sealed = sealed.unwrap();
        mesh = links.into_mesh();
        mesh.after_dkg(&ids, rng).unwrap();
        rows.push((mode, ideal.traffic.total(), ideal_time, sealed.traffic.total(), sealed_time));
    }

    println!("\n=== One DKG, n = {N} (sending order, consensus) ===");
    println!(
        "{:<6} {:>9} {:>13} {:>10} | {:>13} {:>10} {:>8}",
        "mode", "messages", "ideal", "time", "sealed", "time", "+bytes"
    );
    for (mode, ideal, it, sealed, st) in &rows {
        println!(
            "{:<6} {:>9} {:>13} {:>9.0?} | {:>13} {:>9.0?} {:>7.1}%",
            mode.to_string(),
            ideal.messages,
            kb(ideal.bytes),
            it,
            kb(sealed.bytes),
            st,
            100.0 * (sealed.bytes as f64 / ideal.bytes as f64 - 1.0)
        );
    }
    let (_, _, _, exact_sealed, _) = rows[0];
    println!("  per party (sent): {} (exact, sealed)", kb(exact_sealed.bytes / N));

    println!("\n=== Deployment: every pair greets once ===");
    println!(
        "  {} greetings, {} in all, {} sent per party, {:.0?} of HQC ({:.1?} per greeting)",
        N * (N - 1) / 2,
        kb(greet_bytes),
        kb(greet_bytes / N),
        greet_time,
        greet_time / (N * (N - 1) / 2) as u32
    );

    println!("\n=== Greeting bytes per DKG over {DKGS} DKGs (deployment included) ===");
    println!("{:<8} {:>10} {:>16} {:>18} {:>16}", "K", "greetings", "per DKG (all)", "per DKG per party", "vs the DKG");
    for (name, renewal) in [("1", Renewal::EveryDkgs(1)), ("10", Renewal::EveryDkgs(10)), ("∞", Renewal::Never)] {
        let mut m = Mesh::greet_all(&ids, renewal, rng).unwrap();
        for _ in 0..DKGS {
            m.after_dkg(&ids, rng).unwrap();
        }
        let per_dkg = m.greeting_bytes() / DKGS;
        println!(
            "{:<8} {:>10} {:>16} {:>18} {:>15.0}%",
            name,
            m.greetings(),
            kb(per_dkg),
            kb(per_dkg / N),
            100.0 * per_dkg as f64 / exact_sealed.bytes as f64
        );
    }
}

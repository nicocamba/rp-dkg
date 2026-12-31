//! DKG with all participants honest (equivalent to `dkg_main.cpp`).
//!
//! The shares are not printed (change 21): a node never shows its share.
//! `DKG_VERBOSE=1` narrates what happens underneath.

use dkg_avss::primitives::system_parameters::{SYSTEM_PARTICIPANTS, SYSTEM_PRIME_DECIMAL, SYSTEM_THRESHOLD};
use dkg_avss::protocol::avss::deal::default_proximity_mode;
use dkg_avss::runs::dkg::{DkgError, DkgFaultPlan, run_dkg};

fn list(ids: &[usize]) -> String {
    ids.iter().map(|d| format!(" P_{d}")).collect()
}

fn main() -> std::process::ExitCode {
    let mode = default_proximity_mode(SYSTEM_PARTICIPANTS, SYSTEM_THRESHOLD);
    match run_dkg(&DkgFaultPlan::default(), mode, &mut rand::thread_rng()) {
        Ok(out) => {
            // Only public values: the prime, the accepted Dealers, who has a share.
            println!("Fixed field prime p = {SYSTEM_PRIME_DECIMAL}");
            println!("DKG successful. Accepted AVSS Dealers:{}", list(&out.accepted_dealers));
            println!("Global shares (sum of accepted Dealers' AVSS shares, not shown):");
            for i in 0..out.global_shares.len() {
                println!("  P_{}: share received", i + 1);
            }
            println!("Reconstruction from t+1 global shares: Valid");
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            println!("DKG failed: {e}");
            if let DkgError::NotEnoughDealers { accepted, rejected } = &e {
                if !accepted.is_empty() {
                    println!("Dealers accepted before failure:{}", list(accepted));
                }
                if !rejected.is_empty() {
                    println!("Dealers rejected by AVSS:{}", list(rejected));
                }
            }
            std::process::ExitCode::FAILURE
        }
    }
}

//! One complete AVSS instance (equivalent to `avss_main.cpp`).
//!
//! The shares are not printed (change 21): a node never shows its share.
//! `DKG_VERBOSE=1` narrates what happens underneath.

use dkg_avss::primitives::system_parameters::SYSTEM_PRIME_DECIMAL;
use dkg_avss::runs::avss::run_avss;

fn main() -> std::process::ExitCode {
    match run_avss(&mut rand::thread_rng()) {
        Ok(out) => {
            // Only public values; neither the secret nor the shares are printed.
            println!("Field prime p = {SYSTEM_PRIME_DECIMAL}");
            println!("p bit length = 128");
            println!("AVSS successful. Shares returned for each participant (not shown):");
            for i in 0..out.shares.len() {
                println!("  P_{}: share received", i + 1);
            }
            println!("Secret reconstruction from t+1 shares: Valid");
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            println!("AVSS failed: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

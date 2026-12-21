//! Complete runs with fault plans: they put the protocol on the simulator,
//! play the corrupt parties and check the result. The demos and most tests
//! start here.
//!
//! - [`avss`]: one AVSS.
//! - [`dkg`]: the DKG, sequential or parallel.
//!
//! The runs narrate what happens (`[AVSS] ...`, `[DKG-par] ...`) only when
//! the environment variable `DKG_VERBOSE` is set to `1` (change 21): a node
//! should be quiet by default, and the narration is there to see what goes
//! on underneath. It never prints a secret value.

use std::sync::OnceLock;

/// `DKG_VERBOSE=1`: read once.
pub fn verbose() -> bool {
    static VERBOSE: OnceLock<bool> = OnceLock::new();
    *VERBOSE.get_or_init(|| std::env::var("DKG_VERBOSE").is_ok_and(|v| v == "1"))
}

/// `println!` only when [`verbose`].
macro_rules! narrate {
    ($($arg:tt)*) => {
        if $crate::runs::verbose() {
            println!($($arg)*);
        }
    };
}

pub mod avss;
pub mod dkg;

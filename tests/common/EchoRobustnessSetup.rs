//! Setup shared by the tests that came from `tests/avss/EchoRobustness.rs`
//! (they are now split between several files).
#![allow(dead_code)]

use crate::common::*;
use dkg_avss::protocol::avss::deal::{ProximityMode, ProximityProof};
use dkg_avss::protocol::avss::getshare::EchoResult;

pub fn honest() -> Honest {
    // Default mode of the C++ code (AvssSessionContext{}): exact.
    Honest::run(ctx(b"robust", ProximityMode::Exact))
}

pub const VICTIM: usize = 9;

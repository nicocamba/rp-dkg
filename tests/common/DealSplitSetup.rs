//! Setup shared by the tests that came from `tests/avss/DealSplit.rs`
//! (they are now split between several files).
#![allow(dead_code)]

use crate::common::*;
use dkg_avss::protocol::avss::deal::{AvssSessionContext, ProximityMode};

pub const VICTIM: usize = 9;

pub fn both_modes() -> [AvssSessionContext; 2] {
    [ctx(b"split", ProximityMode::Exact), ctx(b"split", ProximityMode::Fri)]
}

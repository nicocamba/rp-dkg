//! Setup shared by the tests that came from `tests/avss/ReadyAndReconstruction.rs`
//! (they are now split between several files).
#![allow(dead_code)]

use crate::common::*;
use dkg_avss::F;
use dkg_avss::primitives::polynomial::Poly;
use dkg_avss::protocol::avss::deal::ProximityMode;
use dkg_avss::protocol::avss::getshare::ParticipantState;

pub fn test_ctx() -> dkg_avss::protocol::avss::deal::AvssSessionContext {
    ctx(b"decode", ProximityMode::Fri)
}

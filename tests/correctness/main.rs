//! Correctness: does the protocol do its job when everybody follows it?
//! Honest runs, arrival orders, thresholds and liveness.
//!
//! Run only this group: `cargo test --test correctness`, or one layer:
//! `cargo test --test correctness avss::`.
#![allow(non_snake_case)]

#[path = "../common/mod.rs"]
mod common;

mod agreement;
mod avss;
mod channel;
mod dkg;
mod net;
mod network;
mod node;
mod primitives;
mod wire;

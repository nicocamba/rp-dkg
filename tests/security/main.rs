//! Security: what happens when someone does not follow the protocol?
//!
//! One folder per layer and one file per entry point (a message type or
//! input an attacker controls). Each test says which cells of the attack
//! matrix it covers with a `/// Covers: <ENTRY>.<MANIPULATION>` line; the
//! matrix itself is in `tests/security/matrix.txt` and in doc 05.
//!
//! Run only this group: `cargo test --test security`, or one layer:
//! `cargo test --test security avss::`.
#![allow(non_snake_case)]

#[path = "../common/mod.rs"]
mod common;

mod Matrix;
mod agreement;
mod avss;
mod broadcast;
mod channel;
mod dkg;
mod net;
mod primitives;
mod wire;

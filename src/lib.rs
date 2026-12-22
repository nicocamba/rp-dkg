//! Asynchronous verifiable secret sharing (AVSS) with hash (Merkle)
//! commitments and a proximity proof (exact check or bivariate FRI
//! [ABN23, Sec. 7.3]), plus a DKG on top.
//!
//! The crate is built in layers; each one only uses the ones above it in
//! this list:
//!
//! | Layer | Folder | What it is |
//! |-------|--------|------------|
//! | 0 | [`primitives`] | Field, polynomials, FFT, Merkle trees, Reed-Solomon, FRI, Fiat-Shamir |
//! | 1 | [`channel`] | Private and authenticated channels between two parties (HQC + Ascon) |
//! | 2 | [`protocol::broadcast`] | Bracha's reliable broadcast |
//! | 3 | [`protocol::avss`] | The AVSS of one Dealer (Deal, GetShare) |
//! | 4 | [`protocol::agreement`] | Partially synchronous consensus without signatures (UAC) |
//! | 5 | [`protocol::dkg`] | The DKG: which Dealers count (Q) and the global share |
//! | 6 | [`wire`] | The bytes on the wire: a strict encoding of every message, and the sealed header |
//! | 7 | [`protocol::node`] | One party: layers 2-5 together, messages in, messages and timers out (sans-IO) |
//! | 8 | [`net`] | One party on a real network: greetings, sealing, TCP transport |
//! | - | [`simulator`] | Network, clock, delivery order and adversary: moves n nodes |
//! | - | [`runs`] | Complete runs with fault plans (the demos and most tests start here) |
//!
//! Rust translation of the C++/NTL project (folder `DKG`): `primitives`
//! mirrors `protocolo_avss/auxiliares`, `protocol::avss` mirrors
//! `protocolo_avss/{deal,getshare}` and `runs` mirrors `avss.*` and `dkg.*`.
//! The rest is new in Rust. The README gives an overview of the design.

pub mod channel;
pub mod error;
pub mod net;
pub mod primitives;
pub mod protocol;
pub mod runs;
pub mod simulator;
pub mod wire;

pub use error::{Error, Result};
pub use primitives::field::F;

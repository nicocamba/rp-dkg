//! The protocol itself, one folder or file per layer. Everything here is a
//! state machine: it receives a message and says what to send. None of it
//! knows about the network, the clock or the adversary (that is the
//! [`simulator`](crate::simulator)).
//!
//! - [`broadcast`]: Bracha's reliable broadcast (the public Deal travels on it).
//! - [`avss`]: the AVSS of one Dealer (Deal and GetShare).
//! - [`agreement`]: consensus on one value without signatures (UAC).
//! - [`dkg`]: which Dealers count (Q), when Q is valid, and the global share.
//! - [`node`]: one party, running all of the above (change 23).

pub mod agreement;
pub mod avss;
pub mod broadcast;
pub mod dkg;
pub mod node;

//! Agreement on one value under partial synchrony, without signatures
//! (change 17): the protocol of Fernández-Pinto, Bravo, Chockler and
//! Gotsman, "Optimal Signature-Free Consensus Made Simple" (OPODIS 2026).
//!
//! - [`adopt_commit`]: Uniform Adopt-Commit (UAC), the vote of one view.
//!   Each party votes; the outputs are `commit(x)` (x is decided) or
//!   `adopt(x)` (x may have been decided: lock on it) or `adopt(⊥)` (nothing
//!   was decided in this view: unlock).
//! - [`consensus`]: the views, the rotating leader, the lock, the timers,
//!   and a termination layer (`Decided`) so that every party can stop.
//!
//! Safety (two honest parties never decide different values) holds whatever
//! the delays. Liveness holds after GST: every honest party decides in the
//! first view with an honest leader. Only authenticated channels are needed
//! ([`channel`](crate::channel)); no signature, no PKI.
//!
//! Requirements: n ≥ 3f + 1. Messages: at most 11 broadcasts per party and
//! view (about 3n² point-to-point messages with an honest leader).

pub mod adopt_commit;
pub mod consensus;

pub use adopt_commit::{AdoptCommit, UacMessage, UacOutput};
pub use consensus::{Consensus, MAX_VIEW, Message, Output, Timer, TimerKind, Timing};

//! Network simulator (change 15): the AVSS runs as state machines that react
//! to messages, and a scheduler chooses the delivery order.
//!
//! - [`network`]: the bag of pending messages and its traffic counters.
//! - [`scheduler`]: who chooses the order (`Fifo`, `Random`, `Reverse`, `Slow`).
//! - [`adversary`]: what the corrupt parties do with what they send.
//! - [`engine`]: the participants of every AVSS instance and the delivery loop.
//! - [`links`]: sealed links (change 20): every message encoded, sealed with
//!   the channel of its pair, and opened by its receiver; the network adversary.
//!
//! Everything runs in one thread: the "concurrency" is the delivery order,
//! so a run with the same seeds is always the same run.

pub mod adversary;
pub mod engine;
pub mod links;
pub mod network;
pub mod scheduler;

pub use adversary::{Adversary, ConsensusFaults, DealerFaults, NoAdversary, PlanAdversary};
pub use engine::{BroadcastMode, InstanceOutcome, PropertyViolation, Simulation};
pub use links::{Frame, FrameBody, Links, Rejections, WireAdversary};
pub use network::{Envelope, KindTraffic, MessageKind, Network, ORACLE, Payload, Pending, TimerEvent, Traffic};
pub use scheduler::{Fifo, PartialSync, Random, Reverse, Scheduler, Slow};

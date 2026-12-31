//! The DKG on a real network (change 24).
//!
//! - [`packet`]: what travels on a connection: the three steps of the
//!   greeting, sealed protocol messages and `Ping`.
//! - [`party`]: one party on a network, bytes in and bytes out: the
//!   [`Node`](crate::protocol::node::Node) plus its own end of every channel,
//!   the greetings and the sealing. No input/output, so every attack on it
//!   can be tested without sockets.
//! - [`tcp`]: a transport on TCP with standard-library threads: framing,
//!   who dials whom, when a connection is trusted, bounded queues.
//!
//! The network is assumed to deliver the messages between honest parties
//! in the end (partial synchrony); how it does so is not the DKG's
//! business, and it is never trusted with secrecy or integrity (doc 02,
//! change 23).

pub mod packet;
pub mod party;
pub mod tcp;

pub use packet::{MAX_GREETING_BYTES, MAX_PACKET_BYTES, Packet, PacketError};
pub use party::{
    ANSWERED_KEPT, Delivery, GreetingStep, Limits, Outgoing, Party, PartyConfig, Refusals, Route, SentRecord,
};
pub use tcp::{RunReport, TcpConfig};

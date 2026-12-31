//! Private and authenticated channels between two parties (change 17).
//!
//! The protocol layers assume that every pair of parties has a channel that
//! nobody else can read (privacy: the private rows of the Deal) and on which
//! nobody can speak for someone else (authentication). This folder builds
//! that channel with HQC (the code-based KEM of the project) and Ascon (the
//! NIST lightweight cipher), without signatures:
//!
//! - [`kem`]: HQC-128 key pairs, encapsulation and decapsulation.
//! - [`handshake`]: the greeting, once per pair: three encapsulations give a
//!   shared key that only the two parties know, proves to each one who the
//!   other is, and keeps old traffic safe if a long-term key is stolen later.
//! - [`session`]: the sealed envelope of every message (Ascon-AEAD128 with a
//!   counter), replay rejection and key ratcheting.
//! - [`pairkey`]: one secret per pair, made at installation from two boxes
//!   (one each way) that only their receiver can open, that tags the first
//!   two steps of the greeting (changes 27 and 28): a forged one is dropped
//!   before any HQC work.
//! - [`mesh`]: the channels of every pair, and when to renew them: ratchet
//!   after each DKG, greet again every K DKGs or after a reboot (change 20).
//!
//! Until change 19 the simulator modelled the channels as ideal. Since
//! change 20 it can seal every message with these channels
//! (`Simulation::with_links`).

pub mod handshake;
pub mod kem;
pub mod mesh;
pub mod pairkey;
pub mod session;

pub use handshake::{Answer, Finish, Hello, Initiator, Responder};
pub use kem::{Identity, PublicKey};
pub use mesh::{Mesh, Renewal};
pub use pairkey::{KeyBox, PairKeys};
pub use session::{SealedMessage, SecureChannel};

use std::fmt;

/// Why a channel operation failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChannelError {
    /// A key or ciphertext with the wrong length or encoding.
    Malformed,
    /// The other side did not prove it holds the expected key (wrong party,
    /// man in the middle or tampered greeting).
    BadConfirmation,
    /// The tag does not match: the message or its header was changed, or it
    /// was sealed with another key.
    Tampered,
    /// This counter was already accepted: a replayed message.
    Replayed,
}

impl fmt::Display for ChannelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ChannelError::Malformed => "malformed key or ciphertext",
            ChannelError::BadConfirmation => "the other party could not prove its identity",
            ChannelError::Tampered => "authentication tag mismatch",
            ChannelError::Replayed => "replayed message",
        })
    }
}

impl std::error::Error for ChannelError {}

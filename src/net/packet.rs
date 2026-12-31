//! One packet between two nodes on a real network (change 24).
//!
//! A packet is either a step of the greeting (in clear: it carries KEM
//! ciphertexts, which are public anyway) or a message sealed with the
//! channel of the pair. The layout is strict, like the rest of the wire
//! format: a tag byte, then fixed sizes; only the ciphertext of a sealed
//! message has a variable length, bounded by [`MAX_PACKET_BYTES`].
//!
//! | Tag | Packet | Content |
//! |-----|--------|---------|
//! | 1 | `Hello` | ephemeral public key, c1, tag (16) |
//! | 2 | `Answer` | c2, c3, confirmation (16), tag (16) |
//! | 3 | `Finish` | confirmation (16) |
//! | 4 | `Sealed` | instance (2, in clear but authenticated), counter (8), ciphertext + tag |
//! | 5 | `Ping` | counter (8), tag (16): an empty sealed message |
//!
//! `Ping` proves on a new connection who is at the other end: only the
//! owner of the channel can seal it.
//!
//! The tag of `Hello` and `Answer` (change 27) is an HMAC with the pair key
//! of the two parties ([`crate::channel::pairkey`]) over everything before
//! it, the session and both indices: the party checks it before any HQC
//! work, so a forged greeting step costs it one MAC.

use crate::channel::kem::{CIPHERTEXT_BYTES, Ciphertext, PUBLIC_KEY_BYTES, PublicKey};
use crate::channel::pairkey::MAC_BYTES;
use crate::channel::session::TAG_BYTES;
use crate::channel::{Answer, Finish, Hello, SealedMessage};
use crate::wire::Header;
use crate::wire::codec::Reader;
use crate::wire::{Body, header::SESSION_BYTES};

/// Largest packet a node reads (1 MiB). A sender that announces more is cut
/// off before anything is allocated. The largest honest message, a public
/// Deal in FRI mode for n = 16, is far below (tests/security/net).
pub const MAX_PACKET_BYTES: usize = 1 << 20;

/// Largest packet of a greeting, the `Answer` with its tag (8 899 bytes):
/// all that a connection may send until it proves whose it is (change 25).
pub const MAX_GREETING_BYTES: usize = 1 + Answer::BYTES + MAC_BYTES;

const TAG_HELLO: u8 = 1;
const TAG_ANSWER: u8 = 2;
const TAG_FINISH: u8 = 3;
const TAG_SEALED: u8 = 4;
const TAG_PING: u8 = 5;

const CONFIRM_BYTES: usize = Finish::BYTES;
const COUNTER_BYTES: usize = 8;

/// What travels on a connection. Hello and Answer carry HQC keys and
/// ciphertexts (6.7 and 8.9 KB): they go in a `Box`, so that a packet takes
/// a few dozen bytes of stack, not 9 KB (small stacks of embedded targets).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Packet {
    /// `mac`: the tag of everything before it ([`Packet::tagged_part`]).
    Hello {
        hello: Box<Hello>,
        mac: [u8; MAC_BYTES],
    },
    Answer {
        answer: Box<Answer>,
        mac: [u8; MAC_BYTES],
    },
    Finish(Finish),
    /// A protocol message sealed with the channel. `instance`: the AVSS
    /// (`None` for the consensus).
    Sealed {
        instance: Option<usize>,
        sealed: SealedMessage,
    },
    /// An empty sealed message that proves who sends it.
    Ping(SealedMessage),
}

/// Why a packet was not read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacketError {
    Empty,
    UnknownTag(u8),
    /// A fixed-size packet with the wrong size.
    WrongLength,
    /// A key or ciphertext that is not valid HQC.
    BadKey,
    /// An instance outside 0..n.
    BadInstance,
    TooLong,
}

impl Packet {
    /// Name of the packet type (statistics, traffic study).
    pub fn kind(&self) -> &'static str {
        match self {
            Packet::Hello { .. } => "Hello",
            Packet::Answer { .. } => "Answer",
            Packet::Finish(_) => "Finish",
            Packet::Sealed { .. } => "Sealed",
            Packet::Ping(_) => "Ping",
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Packet::Hello { hello: h, mac } => {
                out.push(TAG_HELLO);
                out.extend(h.ephemeral.to_bytes());
                out.extend(h.c1.to_bytes());
                out.extend(mac);
            }
            Packet::Answer { answer: a, mac } => {
                out.push(TAG_ANSWER);
                out.extend(a.c2.to_bytes());
                out.extend(a.c3.to_bytes());
                out.extend(a.confirm);
                out.extend(mac);
            }
            Packet::Finish(f) => {
                out.push(TAG_FINISH);
                out.extend(f.confirm);
            }
            Packet::Sealed { instance, sealed } => {
                out.push(TAG_SEALED);
                let h = Header { session: [0; SESSION_BYTES], from: 0, to: 0, instance: *instance };
                out.extend(h.instance_bytes());
                out.extend(sealed.counter.to_le_bytes());
                out.extend(&sealed.ciphertext);
            }
            Packet::Ping(sealed) => {
                out.push(TAG_PING);
                out.extend(sealed.counter.to_le_bytes());
                out.extend(&sealed.ciphertext);
            }
        }
        out
    }

    /// Reads a packet of a system of `n` parties. Nothing is allocated for
    /// a packet longer than [`MAX_PACKET_BYTES`].
    pub fn from_bytes(bytes: &[u8], n: usize) -> Result<Packet, PacketError> {
        if bytes.len() > MAX_PACKET_BYTES {
            return Err(PacketError::TooLong);
        }
        let (&tag, rest) = bytes.split_first().ok_or(PacketError::Empty)?;
        match tag {
            TAG_HELLO => {
                exact(rest, PUBLIC_KEY_BYTES + CIPHERTEXT_BYTES + MAC_BYTES)?;
                let (pk, rest) = rest.split_at(PUBLIC_KEY_BYTES);
                let (c1, mac) = rest.split_at(CIPHERTEXT_BYTES);
                Ok(Packet::Hello {
                    hello: Box::new(Hello {
                        ephemeral: PublicKey::from_bytes(pk).map_err(|_| PacketError::BadKey)?,
                        c1: ciphertext(c1)?,
                    }),
                    mac: mac.try_into().map_err(|_| PacketError::WrongLength)?,
                })
            }
            TAG_ANSWER => {
                exact(rest, 2 * CIPHERTEXT_BYTES + CONFIRM_BYTES + MAC_BYTES)?;
                let (c2, rest) = rest.split_at(CIPHERTEXT_BYTES);
                let (c3, rest) = rest.split_at(CIPHERTEXT_BYTES);
                let (confirm, mac) = rest.split_at(CONFIRM_BYTES);
                Ok(Packet::Answer {
                    answer: Box::new(Answer {
                        c2: ciphertext(c2)?,
                        c3: ciphertext(c3)?,
                        confirm: confirm.try_into().map_err(|_| PacketError::WrongLength)?,
                    }),
                    mac: mac.try_into().map_err(|_| PacketError::WrongLength)?,
                })
            }
            TAG_FINISH => {
                exact(rest, CONFIRM_BYTES)?;
                Ok(Packet::Finish(Finish { confirm: rest.try_into().map_err(|_| PacketError::WrongLength)? }))
            }
            TAG_SEALED => {
                if rest.len() < 2 + COUNTER_BYTES + TAG_BYTES {
                    return Err(PacketError::WrongLength);
                }
                let (inst, rest) = rest.split_at(2);
                let instance =
                    Header::read_instance(&mut Reader::new(inst), n).map_err(|_| PacketError::BadInstance)?;
                Ok(Packet::Sealed { instance, sealed: sealed(rest) })
            }
            TAG_PING => {
                exact(rest, COUNTER_BYTES + TAG_BYTES)?;
                Ok(Packet::Ping(sealed(rest)))
            }
            other => Err(PacketError::UnknownTag(other)),
        }
    }
}

impl Packet {
    /// The part of an encoded `Hello` or `Answer` that its tag covers:
    /// everything but the tag itself (the last [`MAC_BYTES`]).
    pub fn tagged_part(bytes: &[u8]) -> &[u8] {
        &bytes[..bytes.len().saturating_sub(MAC_BYTES)]
    }
}

fn exact(bytes: &[u8], len: usize) -> Result<(), PacketError> {
    if bytes.len() == len { Ok(()) } else { Err(PacketError::WrongLength) }
}

fn ciphertext(bytes: &[u8]) -> Result<Ciphertext, PacketError> {
    Ciphertext::from_bytes(bytes).map_err(|_| PacketError::BadKey)
}

/// Counter (8 bytes, little endian) and the rest; the caller checked the length.
fn sealed(bytes: &[u8]) -> SealedMessage {
    let (counter, ciphertext) = bytes.split_at(COUNTER_BYTES);
    SealedMessage { counter: u64::from_le_bytes(counter.try_into().expect("8 bytes")), ciphertext: ciphertext.to_vec() }
}

/// Name of a protocol message type (traffic study: what an observer could
/// learn from sizes).
pub fn body_kind(body: &Body) -> &'static str {
    use crate::protocol::agreement::{Message, UacMessage};
    match body {
        Body::PublicDeal(_) => "public Deal",
        Body::PrivateRow(_) => "private row",
        Body::Echo(_) => "Echo",
        Body::Ready => "Ready",
        Body::BcEcho(_) => "broadcast Echo",
        Body::BcReady(_) => "broadcast Ready",
        Body::BcRequest(_) => "broadcast request",
        Body::BcReply(_) => "broadcast reply",
        Body::Consensus(m) => match m {
            Message::Propose { .. } => "consensus Propose",
            Message::Uac { msg: UacMessage::Vote(_), .. } => "consensus Vote",
            Message::Uac { msg: UacMessage::Cand(_), .. } => "consensus Cand",
            Message::Uac { msg: UacMessage::Adopt(_), .. } => "consensus Adopt",
            Message::Uac { msg: UacMessage::Commit(_), .. } => "consensus Commit",
            Message::Active { .. } => "consensus Active",
            Message::Decided(_) => "consensus Decided",
        },
    }
}

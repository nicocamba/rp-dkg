//! Sealed links (change 20): what really travels between two parties.
//!
//! With links, every message from i to j is encoded ([`crate::wire`]),
//! sealed with the channel of the pair ([`crate::channel::Mesh`]) and put on
//! the network as a [`Frame`]: the instance in clear (2 bytes), the counter
//! (8) and the ciphertext with its tag (content + 16). The associated data is
//! the [`Header`]: session, sender, receiver and instance. The receiver opens
//! the frame with its end of the channel with the sender and acts only on
//! what it decodes from the bytes.
//!
//! A message to oneself never leaves the party: it is encoded and decoded
//! (the same code path) but not sealed, and costs no bytes.
//!
//! The network adversary ([`WireAdversary`]) sees every frame that leaves a
//! party and decides what arrives instead: the same frame, nothing, several
//! copies, changed bytes, another receiver or another claimed sender.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::channel::{Mesh, SealedMessage};
use crate::wire::header::{INSTANCE_BYTES, SESSION_BYTES};
use crate::wire::{Body, Header, WireParams, decode, encode};

/// What a party puts on the network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    /// The AVSS instance (its Dealer), `None` for the consensus. In clear,
    /// but authenticated: it is part of the header.
    pub instance: Option<usize>,
    pub body: FrameBody,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FrameBody {
    /// Between two parties: sealed with their channel.
    Sealed(SealedMessage),
    /// To oneself: the encoded bytes, never on the network.
    Local(Vec<u8>),
}

impl Frame {
    /// Bytes on the network (0 for a local message).
    pub fn wire_bytes(&self) -> usize {
        match &self.body {
            FrameBody::Sealed(s) => INSTANCE_BYTES + s.wire_bytes(),
            FrameBody::Local(_) => 0,
        }
    }
}

/// The network adversary: sees each frame from `from` to `to` as it leaves
/// and returns what the network delivers instead, as (claimed sender,
/// receiver, frame). It cannot read or seal anything: it has no keys.
pub trait WireAdversary: std::fmt::Debug {
    fn on_frame(&mut self, from: usize, to: usize, frame: Frame) -> Vec<(usize, usize, Frame)>;
}

/// Why a frame was dropped at the receiver.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rejections {
    /// It did not open: wrong key, changed bytes, another header, or a
    /// counter already used.
    pub sealing: usize,
    /// It opened but is not a valid message (only a corrupt sender can
    /// produce these: the channel is authenticated).
    pub encoding: usize,
}

/// The links of a simulation: the mesh of channels and the session.
#[derive(Debug)]
pub struct Links {
    pub(super) mesh: Mesh,
    session: [u8; SESSION_BYTES],
    pub(super) adversary: Option<Box<dyn WireAdversary>>,
    pub(super) rejected: Rejections,
}

/// The first byte of a message no reader accepts: what a corrupt party's
/// unencodable message becomes (the bytes it would send are invalid anyway).
const INVALID: u8 = 0;

impl Links {
    /// The session is set when the first AVSS starts (from its session id).
    pub fn new(mesh: Mesh) -> Self {
        Links { mesh, session: [0; SESSION_BYTES], adversary: None, rejected: Rejections::default() }
    }

    /// The header session of the DKG whose AVSS use `session_id`: the first
    /// 16 bytes of its SHA-256 (the AVSS session id may have any length).
    pub(super) fn start_session(&mut self, session_id: &[u8]) {
        let h: [u8; 32] =
            Sha256::new().chain_update(b"dkg_avss wire session").chain_update(session_id).finalize().into();
        self.session.copy_from_slice(&h[..SESSION_BYTES]);
    }

    /// The network adversary that sees every frame.
    pub fn with_adversary(mut self, adversary: Box<dyn WireAdversary>) -> Self {
        self.adversary = Some(adversary);
        self
    }

    /// Gives the mesh back (to ratchet it after the DKG).
    pub fn into_mesh(self) -> Mesh {
        self.mesh
    }

    pub fn rejected(&self) -> Rejections {
        self.rejected
    }

    fn header(&self, from: usize, to: usize, instance: Option<usize>) -> Header {
        Header { session: self.session, from, to, instance }
    }

    /// Encodes and seals a message. An honest message always encodes; a
    /// corrupt party's message that does not fit the format is sent as
    /// bytes no receiver accepts.
    pub(super) fn seal(
        &mut self,
        from: usize,
        to: usize,
        instance: Option<usize>,
        body: &Body,
        p: &WireParams,
    ) -> Frame {
        // The plaintext may hold a private row: wiped once sealed (change 21).
        let bytes = Zeroizing::new(encode(body, p).unwrap_or_else(|_| vec![INVALID]));
        if from == to {
            return Frame { instance, body: FrameBody::Local(bytes.to_vec()) };
        }
        let aad = self.header(from, to, instance).associated_data();
        let end = self.mesh.end(from, to).expect("every pair has a channel");
        Frame { instance, body: FrameBody::Sealed(end.seal(&aad, &bytes)) }
    }

    /// Opens a frame that claims to come from `from`, and decodes it with
    /// the parameters `p` (they depend on the instance).
    pub(super) fn open(&mut self, from: usize, to: usize, frame: &Frame, p: &WireParams) -> Option<Body> {
        let bytes = Zeroizing::new(match &frame.body {
            FrameBody::Local(bytes) if from == to => bytes.clone(),
            FrameBody::Local(_) => {
                // Unsealed bytes from another party: not authenticated.
                self.rejected.sealing += 1;
                return None;
            }
            FrameBody::Sealed(sealed) => {
                let aad = self.header(from, to, frame.instance).associated_data();
                let opened = self.mesh.end(to, from).and_then(|end| end.open(&aad, sealed).ok());
                match opened {
                    Some(bytes) => bytes,
                    None => {
                        self.rejected.sealing += 1;
                        return None;
                    }
                }
            }
        });
        // The consensus has no instance; everything else has one.
        let body = decode(&bytes, p).ok().filter(|b| matches!(b, Body::Consensus(_)) == frame.instance.is_none());
        if body.is_none() {
            self.rejected.encoding += 1;
        }
        body
    }
}

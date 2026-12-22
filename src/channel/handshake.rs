//! The greeting: two parties agree on a channel key, once per pair.
//!
//! Both know the long-term public key of the other (installed on the
//! ground; only its authenticity matters). The pattern follows the KK
//! pattern of Noise adapted to KEMs (Post-Quantum Noise, Angel et al.,
//! CCS 2022), with no signatures:
//!
//! ```text
//! Initiator I                                         Responder R
//!   ephemeral pair E
//!   (c1, k1) = encaps(R's long-term key)
//!                      Hello { E.public, c1 }   ---->
//!                                                     k1 = decaps(R's private, c1)
//!                                                     (c2, k2) = encaps(I's long-term key)
//!                                                     (c3, k3) = encaps(E.public)
//!                <----  Answer { c2, c3, confirm_R }
//!   k2 = decaps(I's private, c2), k3 = decaps(E, c3)
//!   check confirm_R, erase E
//!                      Finish { confirm_I }      ---->
//!                                                     check confirm_I
//! ```
//!
//! - k1 can only be opened by R: `confirm_R` proves to I that it talks to R.
//! - k2 can only be opened by I: `confirm_I` proves to R that it talks to I.
//! - k3 depends on the ephemeral key, erased after the greeting: if the
//!   long-term keys are stolen later, the old channel keys stay secret
//!   (forward secrecy).
//! - Every key is derived with HKDF-SHA256 from k1, k2, k3 and a hash of the
//!   whole conversation, so pieces of different greetings cannot be mixed.
//!
//! HQC decapsulation never fails: a forged ciphertext opens to an unrelated
//! secret, and the mismatch shows up as a bad confirmation.

use hkdf::Hkdf;
use rand::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};

use super::ChannelError;
use super::kem::{CIPHERTEXT_BYTES, Ciphertext, Identity, PUBLIC_KEY_BYTES, PublicKey, SharedSecret};
use super::session::{KEY_BYTES, SecureChannel};

/// Domain separation of the key derivation.
const PROTOCOL_NAME: &[u8] = b"dkg_avss channel v1: KK, HQC-128, Ascon-AEAD128, HKDF-SHA256";
const CONFIRM_BYTES: usize = 16;

/// First message, from the initiator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hello {
    pub ephemeral: PublicKey,
    pub c1: Ciphertext,
}

/// Second message, from the responder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    pub c2: Ciphertext,
    pub c3: Ciphertext,
    pub confirm: [u8; CONFIRM_BYTES],
}

/// Third message, from the initiator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Finish {
    pub confirm: [u8; CONFIRM_BYTES],
}

impl Hello {
    pub const BYTES: usize = PUBLIC_KEY_BYTES + CIPHERTEXT_BYTES;
}

impl Answer {
    pub const BYTES: usize = 2 * CIPHERTEXT_BYTES + CONFIRM_BYTES;
}

impl Finish {
    pub const BYTES: usize = CONFIRM_BYTES;
}

/// Bytes on the wire of one greeting (both directions).
pub const HANDSHAKE_BYTES: usize = Hello::BYTES + Answer::BYTES + Finish::BYTES;

/// Who is who in a greeting: indices and long-term public keys.
#[derive(Clone, Debug)]
struct Pair {
    initiator: usize,
    responder: usize,
    initiator_key: PublicKey,
    responder_key: PublicKey,
}

/// Keys that come out of the greeting.
struct Derived {
    initiator_to_responder: [u8; KEY_BYTES],
    responder_to_initiator: [u8; KEY_BYTES],
    confirm_responder: [u8; CONFIRM_BYTES],
    confirm_initiator: [u8; CONFIRM_BYTES],
}

impl Pair {
    /// Hash of the whole conversation: who, their keys and every message.
    fn transcript(&self, hello: &Hello, c2: &Ciphertext, c3: &Ciphertext) -> [u8; 32] {
        let mut h = Sha256::new();
        for part in [
            PROTOCOL_NAME,
            &(self.initiator as u64).to_le_bytes(),
            &(self.responder as u64).to_le_bytes(),
            &self.initiator_key.to_bytes(),
            &self.responder_key.to_bytes(),
            &hello.ephemeral.to_bytes(),
            &hello.c1.to_bytes(),
            &c2.to_bytes(),
            &c3.to_bytes(),
        ] {
            h.update((part.len() as u64).to_le_bytes());
            h.update(part);
        }
        h.finalize().into()
    }

    fn derive(&self, transcript: &[u8; 32], k1: &SharedSecret, k2: &SharedSecret, k3: &SharedSecret) -> Derived {
        let mut ikm = [0u8; 96];
        ikm[..32].copy_from_slice(k1);
        ikm[32..64].copy_from_slice(k2);
        ikm[64..].copy_from_slice(k3);
        let hk = Hkdf::<Sha256>::new(Some(transcript), &ikm);
        ikm.fill(0);
        let mut d = Derived {
            initiator_to_responder: [0; KEY_BYTES],
            responder_to_initiator: [0; KEY_BYTES],
            confirm_responder: [0; CONFIRM_BYTES],
            confirm_initiator: [0; CONFIRM_BYTES],
        };
        for (label, out) in [
            (&b"key initiator to responder"[..], &mut d.initiator_to_responder[..]),
            (b"key responder to initiator", &mut d.responder_to_initiator[..]),
            (b"confirm responder", &mut d.confirm_responder[..]),
            (b"confirm initiator", &mut d.confirm_initiator[..]),
        ] {
            hk.expand(label, out).expect("short HKDF output");
        }
        d
    }
}

/// Constant-time comparison (the time does not reveal where they differ).
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The initiator, between `Hello` and the `Answer`. It does not keep a
/// reference to its long-term identity (so a party can store it next to
/// the identity, change 24): `finish` takes the identity again.
pub struct Initiator {
    pair: Pair,
    ephemeral: Identity,
    hello: Hello,
    k1: SharedSecret,
}

// Never print secrets.
impl std::fmt::Debug for Initiator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Initiator")
            .field("initiator", &self.pair.initiator)
            .field("responder", &self.pair.responder)
            .finish()
    }
}

impl std::fmt::Debug for Responder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Responder").field("channel", &self.channel).finish()
    }
}

impl Drop for Initiator {
    fn drop(&mut self) {
        self.k1.fill(0);
    }
}

impl Initiator {
    /// `me`: my long-term pair (index `my_index`); `peer_key`: the long-term
    /// public key of the responder.
    pub fn start<R: RngCore + CryptoRng>(
        me: &Identity,
        my_index: usize,
        peer_index: usize,
        peer_key: &PublicKey,
        rng: &mut R,
    ) -> (Self, Hello) {
        let ephemeral = Identity::generate(rng);
        let (c1, k1) = peer_key.encapsulate(rng);
        let hello = Hello { ephemeral: ephemeral.public_key(), c1 };
        let pair = Pair {
            initiator: my_index,
            responder: peer_index,
            initiator_key: me.public_key(),
            responder_key: peer_key.clone(),
        };
        (Initiator { pair, ephemeral, hello: hello.clone(), k1 }, hello)
    }

    /// Checks the responder's proof and opens the channel. `me` is the
    /// identity given to `start`. A wrong `Answer` leaves the initiator as
    /// it was (change 24): on a real network anyone can send one, and it
    /// must not abort the greeting. The ephemeral key and k1 are erased
    /// when the initiator is dropped.
    pub fn finish(&self, me: &Identity, answer: &Answer) -> Result<(SecureChannel, Finish), ChannelError> {
        let mut k2 = me.decapsulate(&answer.c2);
        let mut k3 = self.ephemeral.decapsulate(&answer.c3);
        let h = self.pair.transcript(&self.hello, &answer.c2, &answer.c3);
        let d = self.pair.derive(&h, &self.k1, &k2, &k3);
        k2.fill(0);
        k3.fill(0);
        if !same(&d.confirm_responder, &answer.confirm) {
            return Err(ChannelError::BadConfirmation);
        }
        let channel = SecureChannel::new(d.initiator_to_responder, d.responder_to_initiator);
        Ok((channel, Finish { confirm: d.confirm_initiator }))
    }
}

/// The responder, between its `Answer` and the `Finish`.
pub struct Responder {
    channel: SecureChannel,
    expected: [u8; CONFIRM_BYTES],
}

impl Responder {
    /// Answers a `Hello` from `peer_index`, whose long-term public key is `peer_key`.
    pub fn answer<R: RngCore + CryptoRng>(
        me: &Identity,
        my_index: usize,
        peer_index: usize,
        peer_key: &PublicKey,
        hello: &Hello,
        rng: &mut R,
    ) -> (Self, Answer) {
        let k1 = me.decapsulate(&hello.c1);
        let (c2, k2) = peer_key.encapsulate(rng);
        let (c3, k3) = hello.ephemeral.encapsulate(rng);
        let pair = Pair {
            initiator: peer_index,
            responder: my_index,
            initiator_key: peer_key.clone(),
            responder_key: me.public_key(),
        };
        let h = pair.transcript(hello, &c2, &c3);
        let d = pair.derive(&h, &k1, &k2, &k3);
        let channel = SecureChannel::new(d.responder_to_initiator, d.initiator_to_responder);
        (Responder { channel, expected: d.confirm_initiator }, Answer { c2, c3, confirm: d.confirm_responder })
    }

    /// Whether `finish` comes from the initiator, without using up the
    /// responder (change 24): a forged `Finish` must not abort the greeting.
    pub fn confirms(&self, finish: &Finish) -> bool {
        same(&self.expected, &finish.confirm)
    }

    /// Checks the initiator's proof: only then is the channel usable.
    pub fn finish(self, finish: &Finish) -> Result<SecureChannel, ChannelError> {
        if same(&self.expected, &finish.confirm) { Ok(self.channel) } else { Err(ChannelError::BadConfirmation) }
    }
}

//! The sealed envelope of every message: Ascon-AEAD128 (NIST SP 800-232).
//!
//! Each direction has its own 128-bit key. A message is sealed with a
//! counter as nonce and a header as associated data:
//!
//! - the ciphertext hides the content (privacy);
//! - the 16-byte tag proves that it was sealed with the key, that is, by the
//!   other party, and that neither the content nor the header changed
//!   (authentication and integrity);
//! - the header (sender, receiver, session, round...) travels in clear but
//!   sealed, so a message cannot be replayed in another context;
//! - the counter never repeats: a repeated counter is a replayed message.
//!
//! The network may reorder messages, so the receiver accepts any counter it
//! has not seen yet (it keeps the gaps, not every counter).
//!
//! 128-bit keys give the same security level as HQC-128 (NIST category 1),
//! so the cipher is not the weak link. After each DKG both sides can call
//! [`SecureChannel::ratchet`]: new key = hash of the old one, and the old one
//! is erased, so a party captured later does not reveal earlier traffic.

use std::collections::BTreeSet;

use ascon_aead::aead::{Aead, KeyInit, Payload};
use ascon_aead::{AsconAead128, AsconAead128Key, AsconAead128Nonce};
use sha2::{Digest, Sha256};

use super::ChannelError;

pub const KEY_BYTES: usize = 16;
pub const TAG_BYTES: usize = 16;
/// Bytes a sealed message adds to its content: the 8-byte counter and the tag.
pub const OVERHEAD_BYTES: usize = 8 + TAG_BYTES;

/// A sealed message: its counter and the ciphertext followed by the tag.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedMessage {
    pub counter: u64,
    pub ciphertext: Vec<u8>,
}

impl SealedMessage {
    pub fn wire_bytes(&self) -> usize {
        8 + self.ciphertext.len()
    }
}

/// Counters already accepted: everything below `floor`, plus `above`.
#[derive(Clone, Debug, Default)]
struct ReplayFilter {
    floor: u64,
    above: BTreeSet<u64>,
}

impl ReplayFilter {
    fn seen(&self, c: u64) -> bool {
        c < self.floor || self.above.contains(&c)
    }

    fn insert(&mut self, c: u64) {
        self.above.insert(c);
        while self.above.remove(&self.floor) {
            self.floor += 1;
        }
    }
}

/// One end of an established channel.
pub struct SecureChannel {
    send_key: [u8; KEY_BYTES],
    recv_key: [u8; KEY_BYTES],
    next_counter: u64,
    received: ReplayFilter,
    epoch: u64,
}

impl std::fmt::Debug for SecureChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the keys.
        f.debug_struct("SecureChannel").field("next_counter", &self.next_counter).field("epoch", &self.epoch).finish()
    }
}

impl Drop for SecureChannel {
    fn drop(&mut self) {
        self.send_key.fill(0);
        self.recv_key.fill(0);
    }
}

fn nonce(counter: u64) -> AsconAead128Nonce {
    let mut n = [0u8; 16];
    n[..8].copy_from_slice(&counter.to_le_bytes());
    n.into()
}

impl SecureChannel {
    pub(super) fn new(send_key: [u8; KEY_BYTES], recv_key: [u8; KEY_BYTES]) -> Self {
        SecureChannel { send_key, recv_key, next_counter: 0, received: ReplayFilter::default(), epoch: 0 }
    }

    /// Seals `content` with `header` as associated data.
    pub fn seal(&mut self, header: &[u8], content: &[u8]) -> SealedMessage {
        let counter = self.next_counter;
        self.next_counter += 1;
        let cipher = AsconAead128::new(&AsconAead128Key::from(self.send_key));
        let ciphertext =
            cipher.encrypt(&nonce(counter), Payload { msg: content, aad: header }).expect("Ascon never fails to seal");
        SealedMessage { counter, ciphertext }
    }

    /// Opens a message sealed by the other end with the same header.
    pub fn open(&mut self, header: &[u8], msg: &SealedMessage) -> Result<Vec<u8>, ChannelError> {
        if self.received.seen(msg.counter) {
            return Err(ChannelError::Replayed);
        }
        let cipher = AsconAead128::new(&AsconAead128Key::from(self.recv_key));
        let content = cipher
            .decrypt(&nonce(msg.counter), Payload { msg: &msg.ciphertext, aad: header })
            .map_err(|_| ChannelError::Tampered)?;
        // Only an authentic message marks its counter as used.
        self.received.insert(msg.counter);
        Ok(content)
    }

    /// New keys = hash of the old ones; the old ones are erased and the
    /// counters start again. Both ends must ratchet at the same point.
    pub fn ratchet(&mut self) {
        for key in [&mut self.send_key, &mut self.recv_key] {
            let next: [u8; 32] =
                Sha256::new().chain_update(b"dkg_avss channel ratchet").chain_update(&key[..]).finalize().into();
            key.copy_from_slice(&next[..KEY_BYTES]);
        }
        self.next_counter = 0;
        self.received = ReplayFilter::default();
        self.epoch += 1;
    }

    /// How many times the keys were ratcheted.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
}

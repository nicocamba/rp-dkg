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
//! has not seen yet (it keeps the gaps, not every counter, and a bounded
//! number of them).
//!
//! 128-bit keys give the same security level as HQC-128 (NIST category 1),
//! so the cipher is not the weak link. After each DKG both sides can call
//! [`SecureChannel::ratchet`]: new key = hash of the old one, and the old one
//! is erased, so a party captured later does not reveal earlier traffic.

use std::collections::BTreeMap;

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

/// Most separate runs of accepted counters that are remembered.
const MAX_RUNS: usize = 1024;

/// Counters already accepted, as runs `first..=last` (change 25). A run
/// takes the same however long it is: only gaps cost memory. An honest peer
/// leaves one per cut of its link; a corrupt one can leave as many as it
/// likes, so beyond [`MAX_RUNS`] the oldest gap is closed: what was missing
/// there is refused as if it had been seen, and a copy is never accepted.
#[derive(Clone, Debug, Default)]
struct ReplayFilter {
    runs: BTreeMap<u64, u64>,
}

impl ReplayFilter {
    fn seen(&self, c: u64) -> bool {
        self.runs.range(..=c).next_back().is_some_and(|(_, &last)| c <= last)
    }

    /// `c` was not seen before.
    fn insert(&mut self, c: u64) {
        let (mut first, mut last) = (c, c);
        if let Some((&f, &l)) = self.runs.range(..c).next_back()
            && l + 1 == c
        {
            first = f;
        }
        if let Some(next) = c.checked_add(1)
            && let Some(l) = self.runs.remove(&next)
        {
            last = l;
        }
        self.runs.insert(first, last);
        if self.runs.len() > MAX_RUNS {
            let (oldest, _) = self.runs.pop_first().expect("more than one run");
            let (_, last) = self.runs.pop_first().expect("more than one run");
            self.runs.insert(oldest, last);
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

    /// Ratchets until the channel is at `epoch` (change 25): a party that
    /// missed some DKGs catches up with the others, who counted them. A
    /// channel already past `epoch` stays as it is: there is no way back.
    pub fn ratchet_to(&mut self, epoch: u64) {
        while self.epoch < epoch {
            self.ratchet();
        }
    }

    /// Separate runs of counters the replay filter remembers (at most 1024).
    pub fn remembered_runs(&self) -> usize {
        self.received.runs.len()
    }

    /// The epoch the keys are at: how many times they were ratcheted, plus
    /// the one they started at.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// A new channel that starts at `epoch` (on a real network, the number
    /// of the DKG in which the pair greeted).
    pub(crate) fn starting_at(mut self, epoch: u64) -> Self {
        self.epoch = epoch;
        self
    }

    /// Reads a message this end sealed itself, to seal it again with
    /// another channel when this one is replaced (change 25).
    pub(crate) fn reopen(&self, header: &[u8], msg: &SealedMessage) -> Option<Vec<u8>> {
        let cipher = AsconAead128::new(&AsconAead128Key::from(self.send_key));
        cipher.decrypt(&nonce(msg.counter), Payload { msg: &msg.ciphertext, aad: header }).ok()
    }
}

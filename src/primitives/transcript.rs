//! Fiat-Shamir transcript (stage 1).
//!
//! Each verifier challenge is replaced by a hash of EVERYTHING before it:
//! the public statement and all the previous prover messages.
//!
//! 32-byte state chained with SHA-256:
//!   absorb:    S <- H(0x02 || S || 'A' || len(label) || label || len(data) || data)
//!   squeeze:   out = H(0x03 || S || len(label) || label)
//!              S <- H(0x02 || S || 'C' || len(label) || label || 32 || out)
//! The lengths (8 bytes, big-endian) make the encoding injective. The
//! prefixes 0x02/0x03 separate these hashes from Merkle leaves (0x00) and
//! nodes (0x01). The encoding is EXACTLY that of the C++ code (the vector
//! tests check it byte for byte).

use std::num::NonZeroUsize;

use sha2::{Digest as _, Sha256};

use super::field::{F, from_le_bytes_mod_order, to_bytes_le};
use super::merkle::{Commitment, Digest};

const STATE_PREFIX: u8 = 0x02;
const OUTPUT_PREFIX: u8 = 0x03;
const OP_INIT: u8 = b'I';
const OP_ABSORB: u8 = b'A';
const OP_CHALLENGE: u8 = b'C';

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transcript {
    state: Digest,
}

fn put_labeled(h: &mut Sha256, label: &str) {
    h.update((label.len() as u64).to_be_bytes());
    h.update(label.as_bytes());
}

impl Transcript {
    pub fn new(protocol_label: &str) -> Self {
        let mut tr = Transcript { state: [0u8; 32] };
        tr.update(OP_INIT, protocol_label, &[]);
        tr
    }

    fn update(&mut self, op: u8, label: &str, data: &[u8]) {
        let mut h = Sha256::new();
        h.update([STATE_PREFIX]);
        h.update(self.state);
        h.update([op]);
        put_labeled(&mut h, label);
        h.update((data.len() as u64).to_be_bytes());
        h.update(data);
        self.state = h.finalize().into();
    }

    pub fn state(&self) -> &Digest {
        &self.state
    }

    pub fn absorb_bytes(&mut self, label: &str, data: &[u8]) {
        self.update(OP_ABSORB, label, data);
    }

    pub fn absorb_u64(&mut self, label: &str, value: u64) {
        self.absorb_bytes(label, &value.to_be_bytes());
    }

    /// Non-negative integer given in little-endian, with the minimal number of
    /// bytes (what `absorb_zz` did with `NumBytes` and `BytesFromZZ`).
    pub fn absorb_uint_le(&mut self, label: &str, le_bytes: &[u8]) {
        let len = le_bytes.iter().rposition(|&b| b != 0).map_or(0, |k| k + 1);
        self.absorb_bytes(label, &le_bytes[..len]);
    }

    /// Fixed-length encoding: 16 bytes, little-endian.
    pub fn absorb_field(&mut self, label: &str, value: &F) {
        self.absorb_bytes(label, &to_bytes_le(value));
    }

    pub fn absorb_fields(&mut self, label: &str, values: &[F]) {
        self.absorb_u64(&format!("{label}.len"), values.len() as u64);
        for v in values {
            self.absorb_field(label, v);
        }
    }

    pub fn absorb_commitment(&mut self, label: &str, c: &Commitment) {
        self.absorb_bytes(label, &c.0);
    }

    pub fn absorb_commitments(&mut self, label: &str, cs: &[Commitment]) {
        self.absorb_u64(&format!("{label}.len"), cs.len() as u64);
        for c in cs {
            self.absorb_commitment(label, c);
        }
    }

    /// 32 pseudo-random bytes bound to everything absorbed; the challenge is
    /// absorbed back, so the following ones depend on it.
    pub fn challenge_bytes(&mut self, label: &str) -> Digest {
        let mut h = Sha256::new();
        h.update([OUTPUT_PREFIX]);
        h.update(self.state);
        put_labeled(&mut h, label);
        let out: Digest = h.finalize().into();
        self.update(OP_CHALLENGE, label, &out);
        out
    }

    /// Element of F_p: 256 bits (little-endian) reduced modulo p.
    /// Distance to uniform <= p / 2^256 < 2^-128.
    pub fn challenge_field(&mut self, label: &str) -> F {
        from_le_bytes_mod_order(&self.challenge_bytes(label))
    }

    /// Uniform index in [0, bound) by rejection sampling over 64-bit big-endian
    /// blocks (without the bias of "x mod bound").
    ///
    /// In C++ `bound == 0` threw an exception at run time; here the type
    /// `NonZeroUsize` makes that case impossible to even write.
    pub fn challenge_index(&mut self, label: &str, bound: NonZeroUsize) -> usize {
        let b = bound.get() as u64;
        // rem = 2^64 mod b; accept v < 2^64 - rem (an exact multiple of b).
        let rem = (u64::MAX % b + 1) % b;
        let accept_below = 0u64.wrapping_sub(rem);
        loop {
            let h = self.challenge_bytes(label);
            for chunk in h.as_chunks::<8>().0 {
                let v = u64::from_be_bytes(*chunk);
                if rem == 0 || v < accept_below {
                    return (v % b) as usize;
                }
            }
        }
    }
}

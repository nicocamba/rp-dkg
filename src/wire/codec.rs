//! Reading and writing bytes: the building blocks of the message encoding.
//!
//! Everything has a fixed size or a small, bounded count, so a reader never
//! allocates more than the bytes it was given justify. A reader fails on the
//! first thing that does not fit and never panics.

use std::fmt;

use crate::primitives::field::{F, FIELD_BYTES, to_bytes_le};
use crate::primitives::merkle::{Commitment, Digest, HASH_SIZE, MerklePath};
use ark_ff::{BigInt, PrimeField};

/// Why some bytes are not a valid message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    /// The bytes end before the message does.
    Truncated,
    /// Bytes left after the message.
    TrailingBytes,
    /// An unknown message type or variant.
    UnknownTag(u8),
    /// A field element written as a number >= p (it has another, canonical, encoding).
    NonCanonicalField,
    /// A count, length or index above what the parameters allow.
    OutOfRange,
    /// Indices that must grow strictly do not.
    NotIncreasing,
    /// Bits that must be zero are not.
    NonZeroPadding,
    /// The message does not exist in this mode (for example a FRI proof in exact mode).
    WrongMode,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match self {
            WireError::Truncated => "the bytes end before the message",
            WireError::TrailingBytes => "bytes left after the message",
            WireError::UnknownTag(_) => "unknown message type",
            WireError::NonCanonicalField => "field element >= p",
            WireError::OutOfRange => "count, length or index out of range",
            WireError::NotIncreasing => "indices not strictly increasing",
            WireError::NonZeroPadding => "padding bits not zero",
            WireError::WrongMode => "message of the other proximity mode",
        };
        f.write_str(what)
    }
}

impl std::error::Error for WireError {}

pub type WireResult<T> = Result<T, WireError>;

/// Writes into a growing buffer.
#[derive(Debug, Default)]
pub struct Writer {
    bytes: Vec<u8>,
}

impl Writer {
    pub fn new() -> Self {
        Writer::default()
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    pub fn u8(&mut self, x: u8) {
        self.bytes.push(x);
    }

    pub fn u16(&mut self, x: u16) {
        self.bytes.extend_from_slice(&x.to_le_bytes());
    }

    pub fn u32(&mut self, x: u32) {
        self.bytes.extend_from_slice(&x.to_le_bytes());
    }

    pub fn field(&mut self, x: &F) {
        self.bytes.extend_from_slice(&to_bytes_le(x));
    }

    pub fn fields(&mut self, xs: &[F]) {
        xs.iter().for_each(|x| self.field(x));
    }

    pub fn digest(&mut self, d: &Digest) {
        self.bytes.extend_from_slice(d);
    }

    pub fn commitments(&mut self, cs: &[Commitment]) {
        cs.iter().for_each(|c| self.digest(&c.0));
    }

    /// A path whose length the reader knows (no length byte).
    pub fn path(&mut self, p: &MerklePath) {
        p.siblings.iter().for_each(|s| self.digest(s));
    }
}

/// Reads from a slice, front to back.
#[derive(Debug)]
pub struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Reader { rest: bytes }
    }

    /// Fails if anything is left: one message, one encoding.
    pub fn finish(self) -> WireResult<()> {
        if self.rest.is_empty() { Ok(()) } else { Err(WireError::TrailingBytes) }
    }

    pub fn take(&mut self, k: usize) -> WireResult<&'a [u8]> {
        if self.rest.len() < k {
            return Err(WireError::Truncated);
        }
        let (head, tail) = self.rest.split_at(k);
        self.rest = tail;
        Ok(head)
    }

    /// Fails unless at least `k` more bytes are there: checked before
    /// allocating room for `k` bytes' worth of items.
    pub fn expect(&self, k: usize) -> WireResult<()> {
        if self.rest.len() < k { Err(WireError::Truncated) } else { Ok(()) }
    }

    pub fn u8(&mut self) -> WireResult<u8> {
        Ok(self.take(1)?[0])
    }

    pub fn u16(&mut self) -> WireResult<u16> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().expect("2 bytes")))
    }

    pub fn u32(&mut self) -> WireResult<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().expect("4 bytes")))
    }

    /// A field element, rejected unless it is below p.
    pub fn field(&mut self) -> WireResult<F> {
        let b = self.take(FIELD_BYTES)?;
        let lo = u64::from_le_bytes(b[..8].try_into().expect("8 bytes"));
        let hi = u64::from_le_bytes(b[8..].try_into().expect("8 bytes"));
        F::from_bigint(BigInt::new([lo, hi])).ok_or(WireError::NonCanonicalField)
    }

    pub fn fields(&mut self, k: usize) -> WireResult<Vec<F>> {
        self.expect(k.checked_mul(FIELD_BYTES).ok_or(WireError::OutOfRange)?)?;
        (0..k).map(|_| self.field()).collect()
    }

    pub fn digest(&mut self) -> WireResult<Digest> {
        Ok(self.take(HASH_SIZE)?.try_into().expect("32 bytes"))
    }

    pub fn commitments(&mut self, k: usize) -> WireResult<Vec<Commitment>> {
        self.expect(k.checked_mul(HASH_SIZE).ok_or(WireError::OutOfRange)?)?;
        (0..k).map(|_| self.digest().map(Commitment)).collect()
    }

    /// A path of exactly `depth` siblings.
    pub fn path(&mut self, depth: usize) -> WireResult<MerklePath> {
        self.expect(depth.checked_mul(HASH_SIZE).ok_or(WireError::OutOfRange)?)?;
        let siblings = (0..depth).map(|_| self.digest()).collect::<WireResult<_>>()?;
        Ok(MerklePath { siblings })
    }
}

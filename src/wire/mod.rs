//! The bytes on the wire (change 20): every message the parties exchange,
//! written and read in one strict format.
//!
//! Until change 19 the simulator passed Rust structures from party to party.
//! A channel only seals bytes, so before encrypting every message needs an
//! encoding, and its reader is an entry point of its own: the bytes come from
//! anyone. The format is written by hand (no serialization library):
//!
//! - **Fixed sizes.** The length of every list follows from (n, t, mode): a
//!   row has n values, a Merkle path has ⌈log2 n⌉ siblings, ψ has (t+1)²
//!   coefficients. Nothing on the wire says "a list of 4 billion elements
//!   follows". Only the FRI proof has counts (the openings), bounded by the
//!   number of queries.
//! - **One encoding per message.** Field elements must be below p, the
//!   Dealer set is a bitmap with zero padding, the FRI openings come in
//!   increasing order, and nothing may follow the message. Two different
//!   byte strings never decode to the same message.
//! - **Check before allocating.** A reader verifies that the bytes are there
//!   before it builds a list.
//!
//! Layout: one tag byte, then the content ([`Body`]). Who sends it, to whom,
//! in which session and for which Dealer is in the sealed header
//! ([`header`], change 20).
//!
//! - [`codec`]: reading and writing numbers, field elements and digests.
//! - [`header`]: the header every sealed message carries.

pub mod codec;
pub mod header;

use std::rc::Rc;

use crate::primitives::field::F;
use crate::primitives::fri_bivariate::{FriLayer0Opening, FriLayerOpening, FriProof};
use crate::primitives::merkle::{Digest, merkle_depth};
use crate::primitives::polynomial::BivPoly;
use crate::protocol::agreement::{MAX_VIEW, Message as ConsensusMessage, UacMessage};
use crate::protocol::avss::deal::{
    BroadcastMessage, PrivateMessage, ProximityMode, ProximityProof, avss_fri_query_count,
};
use crate::protocol::avss::getshare::EchoMessage;
use crate::protocol::dkg::{DealerSet, dealer_set_bytes};

pub use codec::{Reader, WireError, WireResult, Writer};
pub use header::Header;

/// What a receiver must know to read a message: the system parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WireParams {
    pub n: usize,
    pub t: usize,
    pub mode: ProximityMode,
}

/// Largest number of parties: indices travel in 16 bits, and 2^16 - 1
/// marks "no instance" in the header.
pub const MAX_PARTIES: usize = u16::MAX as usize - 1;

impl WireParams {
    /// Parameters the format can hold: 2 <= n <= MAX_PARTIES and t < n.
    /// Checked by `encode` and `decode` before anything else, so no size
    /// computed from them can overflow.
    fn check(&self) -> WireResult<()> {
        if self.n < 2 || self.n > MAX_PARTIES || self.t >= self.n {
            return Err(WireError::OutOfRange);
        }
        Ok(())
    }

    /// Siblings of a path in a row tree (n leaves).
    fn row_depth(&self) -> usize {
        merkle_depth(self.n)
    }

    /// Rounds of the FRI: log2(t + 1).
    fn fri_rounds(&self) -> WireResult<usize> {
        let k = self.t + 1;
        if !k.is_power_of_two() || k < 2 || k > self.n || !self.n.is_power_of_two() {
            return Err(WireError::WrongMode);
        }
        Ok(k.trailing_zeros() as usize)
    }
}

/// Everything a party sends to another one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    PublicDeal(Rc<BroadcastMessage>),
    PrivateRow(PrivateMessage),
    Echo(EchoMessage),
    Ready,
    BcEcho(Digest),
    BcReady(Digest),
    BcRequest(Digest),
    BcReply(Rc<BroadcastMessage>),
    Consensus(ConsensusMessage<DealerSet>),
}

const TAG_PUBLIC_DEAL: u8 = 1;
const TAG_PRIVATE_ROW: u8 = 2;
const TAG_ECHO: u8 = 3;
const TAG_READY: u8 = 4;
const TAG_BC_ECHO: u8 = 5;
const TAG_BC_READY: u8 = 6;
const TAG_BC_REQUEST: u8 = 7;
const TAG_BC_REPLY: u8 = 8;
const TAG_CONSENSUS: u8 = 9;

// Consensus messages: one more byte for the variant.
const C_PROPOSE: u8 = 0;
const C_VOTE: u8 = 1;
const C_CAND: u8 = 2;
const C_CAND_NONE: u8 = 3;
const C_ADOPT: u8 = 4;
const C_ADOPT_NONE: u8 = 5;
const C_COMMIT: u8 = 6;
const C_ACTIVE: u8 = 7;
const C_DECIDED: u8 = 8;

/// Writes a message. Fails only for what no honest party sends and the
/// format cannot hold: a list of the wrong length, a view above
/// [`MAX_VIEW`], a Dealer index >= n, a proof of the other mode.
pub fn encode(body: &Body, p: &WireParams) -> WireResult<Vec<u8>> {
    p.check()?;
    let mut w = Writer::new();
    match body {
        Body::PublicDeal(b) => {
            w.u8(TAG_PUBLIC_DEAL);
            write_public_deal(&mut w, b, p)?;
        }
        Body::BcReply(b) => {
            w.u8(TAG_BC_REPLY);
            write_public_deal(&mut w, b, p)?;
        }
        Body::PrivateRow(row) => {
            w.u8(TAG_PRIVATE_ROW);
            exact_len(row.a_i.len(), p.n)?;
            exact_len(row.b_i.len(), p.n)?;
            w.fields(&row.a_i);
            w.fields(&row.b_i);
        }
        Body::Echo(e) => {
            w.u8(TAG_ECHO);
            w.field(&e.a_ij);
            w.field(&e.b_ij);
            exact_len(e.path_phi.siblings.len(), p.row_depth())?;
            exact_len(e.path_r.siblings.len(), p.row_depth())?;
            w.path(&e.path_phi);
            w.path(&e.path_r);
            match (&e.path_psi, p.mode) {
                (None, ProximityMode::Exact) => {}
                (Some(path), ProximityMode::Fri) => {
                    exact_len(path.siblings.len(), p.row_depth())?;
                    w.path(path);
                }
                _ => return Err(WireError::WrongMode),
            }
        }
        Body::Ready => w.u8(TAG_READY),
        Body::BcEcho(h) => {
            w.u8(TAG_BC_ECHO);
            w.digest(h);
        }
        Body::BcReady(h) => {
            w.u8(TAG_BC_READY);
            w.digest(h);
        }
        Body::BcRequest(h) => {
            w.u8(TAG_BC_REQUEST);
            w.digest(h);
        }
        Body::Consensus(m) => {
            w.u8(TAG_CONSENSUS);
            write_consensus(&mut w, m, p)?;
        }
    }
    Ok(w.into_bytes())
}

/// Reads a message: all of `bytes`, and nothing else.
pub fn decode(bytes: &[u8], p: &WireParams) -> WireResult<Body> {
    p.check()?;
    let mut r = Reader::new(bytes);
    let body = match r.u8()? {
        TAG_PUBLIC_DEAL => Body::PublicDeal(Rc::new(read_public_deal(&mut r, p)?)),
        TAG_BC_REPLY => Body::BcReply(Rc::new(read_public_deal(&mut r, p)?)),
        TAG_PRIVATE_ROW => Body::PrivateRow(PrivateMessage { a_i: r.fields(p.n)?, b_i: r.fields(p.n)? }),
        TAG_ECHO => {
            let a_ij = r.field()?;
            let b_ij = r.field()?;
            let path_phi = r.path(p.row_depth())?;
            let path_r = r.path(p.row_depth())?;
            let path_psi = match p.mode {
                ProximityMode::Exact => None,
                ProximityMode::Fri => Some(r.path(p.row_depth())?),
            };
            Body::Echo(EchoMessage { a_ij, b_ij, path_phi, path_r, path_psi })
        }
        TAG_READY => Body::Ready,
        TAG_BC_ECHO => Body::BcEcho(r.digest()?),
        TAG_BC_READY => Body::BcReady(r.digest()?),
        TAG_BC_REQUEST => Body::BcRequest(r.digest()?),
        TAG_CONSENSUS => Body::Consensus(read_consensus(&mut r, p)?),
        tag => return Err(WireError::UnknownTag(tag)),
    };
    r.finish()?;
    Ok(body)
}

fn exact_len(got: usize, want: usize) -> WireResult<()> {
    if got == want { Ok(()) } else { Err(WireError::OutOfRange) }
}

// ----- public part of the Deal -----

fn write_public_deal(w: &mut Writer, b: &BroadcastMessage, p: &WireParams) -> WireResult<()> {
    exact_len(b.c_phi_y.len(), p.n)?;
    exact_len(b.c_r_y.len(), p.n)?;
    w.commitments(&b.c_phi_y);
    w.commitments(&b.c_r_y);
    match (&b.proof, p.mode) {
        (ProximityProof::Exact { psi }, ProximityMode::Exact) => {
            let rows = psi.coeffs_x();
            exact_len(rows.len(), p.t + 1)?;
            for row in rows {
                exact_len(row.len(), p.t + 1)?;
                w.fields(row);
            }
        }
        (ProximityProof::Fri { c_psi_y, pi }, ProximityMode::Fri) => {
            exact_len(c_psi_y.len(), p.n)?;
            w.commitments(c_psi_y);
            write_fri(w, pi, p)?;
        }
        _ => return Err(WireError::WrongMode),
    }
    Ok(())
}

fn read_public_deal(r: &mut Reader, p: &WireParams) -> WireResult<BroadcastMessage> {
    let c_phi_y = r.commitments(p.n)?;
    let c_r_y = r.commitments(p.n)?;
    let proof = match p.mode {
        ProximityMode::Exact => {
            let k = p.t + 1;
            let rows = (0..k).map(|_| r.fields(k)).collect::<WireResult<Vec<_>>>()?;
            ProximityProof::Exact { psi: BivPoly::from_coeffs(rows) }
        }
        ProximityMode::Fri => {
            let c_psi_y = r.commitments(p.n)?;
            ProximityProof::Fri { c_psi_y, pi: read_fri(r, p)? }
        }
    };
    Ok(BroadcastMessage { c_phi_y, c_r_y, proof })
}

// ----- FRI proof -----
//
// Layer i has fibers indexed by key = fa · h + fb, with h = (n >> i) / 2.
// Layer 0 opens 4 values with 4 paths in the row trees (depth ⌈log2 n⌉);
// layer i >= 1 opens 4 values with one path in its own tree of h² fibers.
// Each layer: a 16-bit count (at most the number of queries and at most h²),
// then the openings in strictly increasing key order (32-bit keys < h²).

fn fri_layer_half(p: &WireParams, i: usize) -> usize {
    (p.n >> i) / 2
}

fn write_fri(w: &mut Writer, pi: &FriProof, p: &WireParams) -> WireResult<()> {
    let r = p.fri_rounds()?;
    let queries = avss_fri_query_count(p.n, p.t).map_err(|_| WireError::WrongMode)?;
    exact_len(pi.layer_roots.len(), r - 1)?;
    exact_len(pi.layers.len(), r - 1)?;
    w.commitments(&pi.layer_roots);
    w.field(&pi.final_value);
    let write_count = |w: &mut Writer, k: usize, h: usize| -> WireResult<()> {
        if k > queries.min(h * h) {
            return Err(WireError::OutOfRange);
        }
        w.u16(u16::try_from(k).map_err(|_| WireError::OutOfRange)?);
        Ok(())
    };
    let write_key = |w: &mut Writer, key: usize, h: usize| -> WireResult<()> {
        if key >= h * h {
            return Err(WireError::OutOfRange);
        }
        w.u32(u32::try_from(key).map_err(|_| WireError::OutOfRange)?);
        Ok(())
    };
    let h0 = fri_layer_half(p, 0);
    write_count(w, pi.layer0.len(), h0)?;
    for (&key, op) in &pi.layer0 {
        write_key(w, key, h0)?;
        w.fields(&op.values);
        for path in &op.paths {
            exact_len(path.siblings.len(), p.row_depth())?;
            w.path(path);
        }
    }
    for (i, layer) in pi.layers.iter().enumerate() {
        let h = fri_layer_half(p, i + 1);
        write_count(w, layer.len(), h)?;
        for (&key, op) in layer {
            write_key(w, key, h)?;
            w.fields(&op.values);
            exact_len(op.path.siblings.len(), merkle_depth(h * h))?;
            w.path(&op.path);
        }
    }
    Ok(())
}

fn read_fri(r: &mut Reader, p: &WireParams) -> WireResult<FriProof> {
    let rounds = p.fri_rounds()?;
    let queries = avss_fri_query_count(p.n, p.t).map_err(|_| WireError::WrongMode)?;
    let layer_roots = r.commitments(rounds - 1)?;
    let final_value = r.field()?;
    let read_count = |r: &mut Reader, h: usize| -> WireResult<usize> {
        let k = r.u16()? as usize;
        if k > queries.min(h * h) { Err(WireError::OutOfRange) } else { Ok(k) }
    };
    // Keys strictly increasing and below h².
    let read_key = |r: &mut Reader, h: usize, last: &mut Option<usize>| -> WireResult<usize> {
        let key = r.u32()? as usize;
        if key >= h * h {
            return Err(WireError::OutOfRange);
        }
        if last.is_some_and(|l| key <= l) {
            return Err(WireError::NotIncreasing);
        }
        *last = Some(key);
        Ok(key)
    };
    let read_values = |r: &mut Reader| -> WireResult<[F; 4]> { Ok([r.field()?, r.field()?, r.field()?, r.field()?]) };
    let h0 = fri_layer_half(p, 0);
    let mut layer0 = std::collections::BTreeMap::new();
    let mut last = None;
    for _ in 0..read_count(r, h0)? {
        let key = read_key(r, h0, &mut last)?;
        let values = read_values(r)?;
        let d = p.row_depth();
        let paths = [r.path(d)?, r.path(d)?, r.path(d)?, r.path(d)?];
        layer0.insert(key, FriLayer0Opening { values, paths });
    }
    let mut layers = Vec::with_capacity(rounds - 1);
    for i in 1..rounds {
        let h = fri_layer_half(p, i);
        let mut layer = std::collections::BTreeMap::new();
        let mut last = None;
        for _ in 0..read_count(r, h)? {
            let key = read_key(r, h, &mut last)?;
            let values = read_values(r)?;
            let path = r.path(merkle_depth(h * h))?;
            layer.insert(key, FriLayerOpening { values, path });
        }
        layers.push(layer);
    }
    Ok(FriProof { layer_roots, final_value, layer0, layers })
}

// ----- consensus -----
//
// Variant byte, then a 32-bit view (except Decided), then the value:
// the Dealer set as a bitmap of n bits (party i = bit i % 8 of byte i / 8,
// unused bits zero). ⊥ has its own variant and no value.

fn write_view(w: &mut Writer, view: u64) -> WireResult<()> {
    if view > MAX_VIEW {
        return Err(WireError::OutOfRange);
    }
    w.u32(view as u32);
    Ok(())
}

fn write_set(w: &mut Writer, q: &DealerSet, p: &WireParams) -> WireResult<()> {
    let mut bits = vec![0u8; dealer_set_bytes(p.n)];
    for &d in q {
        if d >= p.n || bits[d / 8] & (1 << (d % 8)) != 0 {
            return Err(WireError::OutOfRange);
        }
        bits[d / 8] |= 1 << (d % 8);
    }
    bits.iter().for_each(|&b| w.u8(b));
    Ok(())
}

fn read_set(r: &mut Reader, p: &WireParams) -> WireResult<DealerSet> {
    let bits = r.take(dealer_set_bytes(p.n))?;
    if !p.n.is_multiple_of(8) && bits[p.n / 8] >> (p.n % 8) != 0 {
        return Err(WireError::NonZeroPadding);
    }
    Ok((0..p.n).filter(|&d| bits[d / 8] & (1 << (d % 8)) != 0).collect())
}

fn write_consensus(w: &mut Writer, m: &ConsensusMessage<DealerSet>, p: &WireParams) -> WireResult<()> {
    match m {
        ConsensusMessage::Propose { view, value } => {
            w.u8(C_PROPOSE);
            write_view(w, *view)?;
            write_set(w, value, p)?;
        }
        ConsensusMessage::Uac { view, msg } => {
            let (variant, value) = match msg {
                UacMessage::Vote(q) => (C_VOTE, Some(q)),
                UacMessage::Cand(Some(q)) => (C_CAND, Some(q)),
                UacMessage::Cand(None) => (C_CAND_NONE, None),
                UacMessage::Adopt(Some(q)) => (C_ADOPT, Some(q)),
                UacMessage::Adopt(None) => (C_ADOPT_NONE, None),
                UacMessage::Commit(q) => (C_COMMIT, Some(q)),
            };
            w.u8(variant);
            write_view(w, *view)?;
            if let Some(q) = value {
                write_set(w, q, p)?;
            }
        }
        ConsensusMessage::Active { view } => {
            w.u8(C_ACTIVE);
            write_view(w, *view)?;
        }
        ConsensusMessage::Decided(q) => {
            w.u8(C_DECIDED);
            write_set(w, q, p)?;
        }
    }
    Ok(())
}

fn read_consensus(r: &mut Reader, p: &WireParams) -> WireResult<ConsensusMessage<DealerSet>> {
    let variant = r.u8()?;
    if variant == C_DECIDED {
        return Ok(ConsensusMessage::Decided(read_set(r, p)?));
    }
    if variant > C_DECIDED {
        return Err(WireError::UnknownTag(variant));
    }
    let view = r.u32()? as u64;
    let uac = |msg| Ok(ConsensusMessage::Uac { view, msg });
    match variant {
        C_PROPOSE => Ok(ConsensusMessage::Propose { view, value: read_set(r, p)? }),
        C_VOTE => uac(UacMessage::Vote(read_set(r, p)?)),
        C_CAND => uac(UacMessage::Cand(Some(read_set(r, p)?))),
        C_CAND_NONE => uac(UacMessage::Cand(None)),
        C_ADOPT => uac(UacMessage::Adopt(Some(read_set(r, p)?))),
        C_ADOPT_NONE => uac(UacMessage::Adopt(None)),
        C_COMMIT => uac(UacMessage::Commit(read_set(r, p)?)),
        _ => Ok(ConsensusMessage::Active { view }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params() -> WireParams {
        WireParams { n: 16, t: 3, mode: ProximityMode::Exact }
    }

    #[test]
    fn dealer_sets_are_bitmaps() {
        let p = params();
        let q: DealerSet = vec![0, 3, 8, 15];
        let bytes = encode(&Body::Consensus(ConsensusMessage::Decided(q.clone())), &p).unwrap();
        assert_eq!(bytes, vec![TAG_CONSENSUS, C_DECIDED, 0b0000_1001, 0b1000_0001]);
        assert_eq!(decode(&bytes, &p).unwrap(), Body::Consensus(ConsensusMessage::Decided(q)));
        // A repeated or out-of-range Dealer cannot be written.
        for bad in [vec![1, 1], vec![16]] {
            let m = Body::Consensus(ConsensusMessage::Decided(bad));
            assert_eq!(encode(&m, &p), Err(WireError::OutOfRange));
        }
    }

    #[test]
    fn padding_bits_must_be_zero() {
        let p = WireParams { n: 13, ..params() };
        let ok = [TAG_CONSENSUS, C_DECIDED, 0xff, 0b0001_1111];
        assert!(decode(&ok, &p).is_ok());
        let bad = [TAG_CONSENSUS, C_DECIDED, 0xff, 0b0011_1111];
        assert_eq!(decode(&bad, &p), Err(WireError::NonZeroPadding));
    }

    #[test]
    fn field_elements_must_be_below_p() {
        let mut bytes = vec![TAG_PRIVATE_ROW];
        bytes.extend(std::iter::repeat_n(0u8, 2 * 16 * 16));
        assert!(decode(&bytes, &params()).is_ok());
        bytes[1..17].copy_from_slice(&[0xff; 16]);
        assert_eq!(decode(&bytes, &params()), Err(WireError::NonCanonicalField));
    }
}

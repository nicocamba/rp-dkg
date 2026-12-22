//! The header of a sealed message (change 20): which session, who to whom,
//! and which Dealer's AVSS the message belongs to.
//!
//! The header is the associated data of Ascon: it is not encrypted but it
//! is authenticated, so changing any field makes the message fail to open.
//! Only the instance travels: the receiver knows the session, knows itself,
//! and knows the sender from the channel the message came through (only the
//! sender has that channel's key). So a message cannot be replayed in
//! another session, sent on to another party, or moved to another Dealer's
//! AVSS: the bytes would not open there.

use super::codec::{Reader, WireError, WireResult, Writer};

/// Bytes of the session identifier.
pub const SESSION_BYTES: usize = 16;
/// Bytes of the header that travel: the instance.
pub const INSTANCE_BYTES: usize = 2;
/// The instance of a message that is not part of one AVSS (consensus).
const NO_INSTANCE: u16 = u16::MAX;
/// First byte of the associated data, so it can never be mistaken for
/// something else hashed or sealed with the same key.
const HEADER_PREFIX: u8 = 0x10;

/// The header session of a DKG whose AVSS use `session_id`: the first 16
/// bytes of its SHA-256 (the AVSS session id may have any length). The
/// simulator's links and a party on a real network compute it the same way.
pub fn session_of(session_id: &[u8]) -> [u8; SESSION_BYTES] {
    use sha2::{Digest, Sha256};
    let h: [u8; 32] = Sha256::new().chain_update(b"dkg_avss wire session").chain_update(session_id).finalize().into();
    let mut s = [0u8; SESSION_BYTES];
    s.copy_from_slice(&h[..SESSION_BYTES]);
    s
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub session: [u8; SESSION_BYTES],
    pub from: usize,
    pub to: usize,
    /// The Dealer whose AVSS the message belongs to; `None` for the consensus.
    pub instance: Option<usize>,
}

impl Header {
    /// The associated data of Ascon: every field.
    pub fn associated_data(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(HEADER_PREFIX);
        self.session.iter().for_each(|&b| w.u8(b));
        // Party indices fit in 16 bits (n <= MAX_PARTIES, see `WireParams`).
        w.u16(self.from as u16);
        w.u16(self.to as u16);
        w.u16(self.instance_field());
        w.into_bytes()
    }

    fn instance_field(&self) -> u16 {
        self.instance.map_or(NO_INSTANCE, |d| d as u16)
    }

    /// What travels in clear in front of the sealed message.
    pub fn instance_bytes(&self) -> [u8; INSTANCE_BYTES] {
        self.instance_field().to_le_bytes()
    }

    /// The instance read from the wire, for a system of `n` parties.
    pub fn read_instance(r: &mut Reader, n: usize) -> WireResult<Option<usize>> {
        match r.u16()? {
            NO_INSTANCE => Ok(None),
            d if (d as usize) < n => Ok(Some(d as usize)),
            _ => Err(WireError::OutOfRange),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_field_changes_the_associated_data() {
        let h = Header { session: [7; SESSION_BYTES], from: 1, to: 2, instance: Some(3) };
        let base = h.associated_data();
        let variants = [
            Header { session: [8; SESSION_BYTES], ..h },
            Header { from: 2, to: 1, ..h },
            Header { to: 3, ..h },
            Header { instance: Some(4), ..h },
            Header { instance: None, ..h },
        ];
        for v in variants {
            assert_ne!(v.associated_data(), base, "{v:?}");
        }
    }

    #[test]
    fn instances_out_of_range_are_rejected() {
        let read = |bytes: [u8; 2]| Header::read_instance(&mut Reader::new(&bytes), 16);
        assert_eq!(read(3u16.to_le_bytes()), Ok(Some(3)));
        assert_eq!(read(u16::MAX.to_le_bytes()), Ok(None));
        assert_eq!(read(16u16.to_le_bytes()), Err(WireError::OutOfRange));
    }
}

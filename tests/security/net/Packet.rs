//! Entry point NET-PKT: the bytes of one packet, before anything else reads them.

use crate::common::HandshakeSetup::greet;
use dkg_avss::channel::{Identity, Initiator, Responder};
use dkg_avss::net::tcp::read_frame;
use dkg_avss::net::{MAX_PACKET_BYTES, Packet, PacketError};
use rand::{Rng, thread_rng};

const N: usize = 16;

/// One packet of each type, with real content.
fn samples() -> Vec<Packet> {
    let rng = &mut thread_rng();
    let (a, b) = (Identity::generate(rng), Identity::generate(rng));
    let (init, hello) = Initiator::start(&a, 0, 1, &b.public_key(), rng);
    let (_, answer) = Responder::answer(&b, 1, 0, &a.public_key(), &hello, rng);
    let (_, finish) = init.finish(&a, &answer).unwrap();
    let (mut ca, _) = greet(&a, &b);
    vec![
        Packet::Hello { hello: Box::new(hello), mac: [3; 16] },
        Packet::Answer { answer: Box::new(answer), mac: [4; 16] },
        Packet::Finish(finish),
        Packet::Sealed { instance: Some(3), sealed: ca.seal(b"h", b"message") },
        Packet::Sealed { instance: None, sealed: ca.seal(b"h", b"consensus") },
        Packet::Ping(ca.seal(b"h", b"")),
    ]
}

/// Covers: NET-PKT.MALF.
#[test]
fn every_packet_reads_back_and_any_cut_or_extension_is_refused() {
    for p in samples() {
        let bytes = p.to_bytes();
        assert_eq!(Packet::from_bytes(&bytes, N), Ok(p.clone()), "{} reads back", p.kind());
        // A cut packet is refused (a sealed one may be cut in its ciphertext:
        // then it is still a packet, and the channel refuses it: NET-LINK.MALF).
        for len in 0..bytes.len() {
            let r = Packet::from_bytes(&bytes[..len], N);
            if !matches!(p, Packet::Sealed { .. }) || len < 1 + 2 + 8 + 16 {
                assert!(r.is_err(), "{} cut to {len} bytes", p.kind());
            }
        }
        if !matches!(p, Packet::Sealed { .. }) {
            let mut longer = bytes.clone();
            longer.push(0);
            assert_eq!(Packet::from_bytes(&longer, N), Err(PacketError::WrongLength), "{} + 1 byte", p.kind());
        }
    }
}

/// Covers: NET-PKT.MALF.
#[test]
fn unknown_types_instances_out_of_range_and_random_bytes_are_refused() {
    assert_eq!(Packet::from_bytes(&[], N), Err(PacketError::Empty));
    for tag in [0u8, 6, 0x7f, 0xff] {
        assert_eq!(Packet::from_bytes(&[tag; 64], N), Err(PacketError::UnknownTag(tag)));
    }
    // A sealed packet for instance 16 when n = 16.
    let mut sealed = vec![4u8, 0, 16];
    sealed.extend([0u8; 8 + 16]);
    assert_eq!(Packet::from_bytes(&sealed, N), Err(PacketError::BadInstance));
    // Random bytes of every length up to 20 000: refused or read, never a panic.
    let rng = &mut thread_rng();
    for _ in 0..3000 {
        let len = rng.gen_range(0..20_000);
        let bytes: Vec<u8> = (0..len).map(|_| rng.r#gen()).collect();
        let _ = Packet::from_bytes(&bytes, N);
    }
}

/// Covers: NET-PKT.FLOOD.
#[test]
fn a_huge_length_is_refused_before_anything_is_allocated() {
    // A frame that announces 4 GiB and sends nothing more: refused at once,
    // nothing allocated (if it were, this test would run out of memory).
    let mut announce = std::io::Cursor::new(u32::MAX.to_be_bytes().to_vec());
    assert!(read_frame(&mut announce, MAX_PACKET_BYTES).is_err());
    let mut zero = std::io::Cursor::new(0u32.to_be_bytes().to_vec());
    assert!(read_frame(&mut zero, MAX_PACKET_BYTES).is_err());
    // The packet reader has the same bound.
    let big = vec![4u8; MAX_PACKET_BYTES + 1];
    assert_eq!(Packet::from_bytes(&big, N), Err(PacketError::TooLong));
    // A frame of exactly the bound is read.
    let mut ok = (MAX_PACKET_BYTES as u32).to_be_bytes().to_vec();
    ok.extend(vec![0u8; MAX_PACKET_BYTES]);
    assert_eq!(read_frame(&mut std::io::Cursor::new(ok), MAX_PACKET_BYTES).unwrap().len(), MAX_PACKET_BYTES);
}

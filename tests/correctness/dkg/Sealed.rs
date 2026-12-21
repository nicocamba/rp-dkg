//! The DKG on sealed links (change 20): every message encoded, sealed with
//! the channel of its pair, opened and decoded by its receiver.

use dkg_avss::protocol::avss::deal::ProximityMode;
use dkg_avss::simulator::{MessageKind, Rejections};

use crate::common::ParallelDkgSetup::N;
use crate::common::SealedSetup::{ideal, links, sealed};
use crate::common::WireSetup::MODES;

/// Sealing changes nothing the protocol sees: with the same seeds the
/// sealed run makes the same deliveries and decides the same Q, and every
/// party ends with the same global share.
#[test]
fn sealing_is_transparent_to_the_protocol() {
    let mut l = links();
    for mode in MODES {
        let (out, back) = sealed(l, mode, 1);
        l = back;
        let out = out.unwrap_or_else(|e| panic!("{mode}: {e}"));
        let reference = ideal(mode, 1);
        assert_eq!(out.agreed_dealers, reference.agreed_dealers, "{mode}");
        assert_eq!(out.global_shares, reference.global_shares, "{mode}");
        assert_eq!(out.deliveries, reference.deliveries, "{mode}");
        assert_eq!(l.rejected(), Rejections::default(), "{mode}: an honest run rejects nothing");
    }
}

/// On the wire a sealed message costs its encoding plus 26 bytes (2 of
/// instance, 8 of counter, 16 of tag); a message to oneself costs nothing.
#[test]
fn a_sealed_message_costs_its_encoding_plus_26_bytes() {
    let (out, _) = sealed(links(), ProximityMode::Exact, 2);
    let traffic = out.unwrap().traffic.clone();
    for (kind, encoded) in [(MessageKind::Ready, 1), (MessageKind::BcEcho, 33), (MessageKind::BcReady, 33)] {
        let k = traffic.get(kind);
        let local = k.messages / N; // every one of these goes to all n parties
        assert_eq!(k.bytes, (k.messages - local) * (encoded + 26), "{}", kind.name());
    }
}

/// Two DKGs in a row on the same channels, ratcheted in between.
#[test]
fn two_dkgs_in_a_row_with_a_ratchet_in_between() {
    let (ids, mesh) = crate::common::SealedSetup::deploy(dkg_avss::channel::Renewal::Never);
    let (first, links) = sealed(dkg_avss::simulator::Links::new(mesh), ProximityMode::Exact, 3);
    first.expect("first DKG");
    let mut mesh = links.into_mesh();
    assert!(!mesh.after_dkg(&ids, &mut rand::thread_rng()).unwrap(), "K = ∞: no new greeting");
    let (second, links) = sealed(dkg_avss::simulator::Links::new(mesh), ProximityMode::Exact, 4);
    second.expect("second DKG");
    assert_eq!(links.rejected(), Rejections::default());
}

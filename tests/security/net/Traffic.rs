//! What an observer of the network learns from the traffic (NET-SCHED.LEAK):
//! measured and documented (decision of change 24), no padding yet.

use std::collections::{BTreeMap, BTreeSet};

use crate::common::NetSetup::{N, Wire, config, identity_seed, pair_keys};
use dkg_avss::channel::Identity;
use dkg_avss::net::Party;
use dkg_avss::protocol::avss::deal::ProximityMode;

/// The sizes on the wire of every kind of message in one DKG.
fn sizes(salt: u8) -> BTreeMap<&'static str, (usize, BTreeSet<usize>)> {
    let mut w = Wire::start_with(|i, keys| {
        Party::new(
            config(i, ProximityMode::Exact),
            Identity::from_seed(&identity_seed(i)),
            keys.to_vec(),
            pair_keys(i),
            [salt ^ i as u8; 32],
        )
        .unwrap()
    });
    w.run();
    w.check_key();
    let mut m: BTreeMap<&'static str, (usize, BTreeSet<usize>)> = BTreeMap::new();
    for p in &w.parties {
        for (r, count) in p.sent_log() {
            let e = m.entry(r.kind).or_default();
            e.0 += count;
            e.1.insert(r.bytes);
        }
    }
    m
}

/// Covers: NET-SCHED.LEAK.
#[test]
fn sizes_reveal_the_message_type_and_nothing_else() {
    let (a, b) = (sizes(1), sizes(2));
    eprintln!("kind | sent in one DKG (n = {N}) | sizes on the wire (bytes)");
    for (kind, (count, set)) in &a {
        eprintln!("{kind} | {count} | {set:?}");
    }
    for (kind, (_, set)) in &a {
        if kind.starts_with("consensus") {
            // Sizes follow the public Dealer sets and views, not the secrets.
            continue;
        }
        // One size per kind, the same with other secrets: an observer can tell
        // the type of a message from its size, but the size does not depend on
        // any secret value.
        assert_eq!(set.len(), 1, "{kind}: one size");
        if let Some((_, other)) = b.get(kind) {
            assert_eq!(set, other, "{kind}: the same size with other secrets");
        }
    }
    // The type gives away the step of the protocol: a private row is the
    // only kind of its size, so an observer sees who has dealt to whom.
    let row = a["private row"].1.first().copied().unwrap();
    assert!(a.iter().filter(|(k, (_, s))| **k != "private row" && s.contains(&row)).count() == 0);
}

//! Setup of the real-network tests (change 24): identities, parties and a
//! local cluster on 127.0.0.1.
#![allow(dead_code)]

use std::cell::Cell;
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::Duration;

use dkg_avss::F;
use dkg_avss::channel::pairkey::install_all;
use dkg_avss::channel::{Identity, PairKeys, PublicKey, SecureChannel};
use dkg_avss::net::tcp::{self, RunReport, TcpConfig};
use dkg_avss::net::{Limits, Party, PartyConfig, Refusals};
use dkg_avss::protocol::agreement::Timing;
use dkg_avss::protocol::avss::deal::ProximityMode;
use dkg_avss::protocol::node::BroadcastMode;

pub const N: usize = 16;
pub const T: usize = 3;
/// On localhost a message takes well under a millisecond, but a computer busy
/// with other tests may take tens to run a thread: Δ = 50 ms. A good run does
/// not wait for Δ. ρ = 5Δ, the default, so that nothing is sent twice in it.
pub const TIMING: Timing = Timing { delta: 50, validity_slack: 300, rho: 250 };

/// The 32-byte seed of party i's long-term identity (tests only).
pub fn identity_seed(i: usize) -> [u8; 32] {
    let mut s = [0x5au8; 32];
    s[0] = i as u8;
    s
}

pub fn public_keys(n: usize) -> Vec<PublicKey> {
    (0..n).map(|i| Identity::from_seed(&identity_seed(i)).public_key()).collect()
}

/// The pair keys of party i of the test cluster (change 27): every box is
/// sealed and opened once per test binary, as an installation would.
pub fn pair_keys(i: usize) -> PairKeys {
    use rand::SeedableRng;
    static ALL: OnceLock<Vec<PairKeys>> = OnceLock::new();
    ALL.get_or_init(|| {
        let ids: Vec<Identity> = (0..N).map(|k| Identity::from_seed(&identity_seed(k))).collect();
        install_all(&ids, &mut rand::rngs::StdRng::seed_from_u64(26))
    })[i]
        .clone()
}

pub fn config(me: usize, mode: ProximityMode) -> PartyConfig {
    PartyConfig {
        me,
        n: N,
        t: T,
        mode,
        broadcast: BroadcastMode::Bracha,
        timing: TIMING,
        session_id: b"net test session".to_vec(),
        number: 1,
        limits: Limits::default(),
    }
}

pub fn party(me: usize, keys: &[PublicKey]) -> Party {
    Party::new(
        config(me, ProximityMode::Exact),
        Identity::from_seed(&identity_seed(me)),
        keys.to_vec(),
        pair_keys(me),
        [me as u8 + 1; 32],
    )
    .expect("valid party")
}

/// The party `me` in DKG `number` of the mission (its own session), with
/// the channels it kept from before.
pub fn party_in_dkg(me: usize, keys: &[PublicKey], number: u64, channels: Channels) -> Party {
    let mut cfg = config(me, ProximityMode::Exact);
    cfg.session_id = format!("net test session {number}").into_bytes();
    cfg.number = number;
    let seed = [me as u8 + 1 + 16 * number as u8; 32];
    Party::new(cfg, Identity::from_seed(&identity_seed(me)), keys.to_vec(), pair_keys(me), seed)
        .expect("valid party")
        .with_channels(channels)
}

/// The channels of one party (index = peer).
pub type Channels = Vec<Option<SecureChannel>>;

/// The channels of a party that has just started: none.
pub fn no_channels() -> Channels {
    (0..N).map(|_| None).collect()
}

/// What one party of a cluster ends with.
pub struct Outcome {
    pub agreed: Option<Vec<usize>>,
    pub share: Option<F>,
    pub report: RunReport,
    pub refused: Refusals,
    pub channels: usize,
    pub finished: usize,
}

/// The parties of a test cluster stay until all of them have finished. (A
/// real node cannot know that; it stays for `linger`. In a test on a busy
/// computer a party may start seconds after the others have finished.)
#[derive(Clone)]
pub struct Together {
    missing: Arc<AtomicUsize>,
}

impl Together {
    pub fn new(parties: usize) -> Self {
        Together { missing: Arc::new(AtomicUsize::new(parties)) }
    }

    /// The `done` of one party: `finished` holds for it, and for the others too.
    pub fn done_when<P: Fn(&Party) -> bool>(&self, finished: P) -> impl Fn(&Party) -> bool + use<P> {
        let (missing, counted) = (Arc::clone(&self.missing), Cell::new(false));
        move |p| {
            if !counted.get() && finished(p) {
                counted.set(true);
                missing.fetch_sub(1, Ordering::SeqCst);
            }
            missing.load(Ordering::SeqCst) == 0
        }
    }
}

/// Runs the parties `honest` of an n = 16 cluster on 127.0.0.1, each in its
/// own thread. `listeners` gives every party its socket (the test may keep
/// some to play a corrupt party itself). They stay until every one of them
/// has its share and `finished` holds for it.
pub fn run_cluster(
    listeners: Vec<Option<TcpListener>>,
    addrs: Vec<SocketAddr>,
    finished: fn(&Party) -> bool,
) -> Vec<Option<Outcome>> {
    let keys = public_keys(N);
    let all = Together::new(listeners.iter().flatten().count());
    let handles: Vec<_> = listeners
        .into_iter()
        .enumerate()
        .map(|(i, l)| {
            let (keys, addrs, all) = (keys.clone(), addrs.clone(), all.clone());
            l.map(|l| {
                thread::spawn(move || {
                    let mut p = party(i, &keys);
                    let report = tcp::run(
                        &mut p,
                        l,
                        TcpConfig::new(addrs),
                        all.done_when(move |p| p.is_done() && finished(p)),
                        Duration::from_millis(100),
                        Duration::from_secs(60),
                    )
                    .expect("run");
                    Outcome {
                        agreed: p.agreed().map(<[usize]>::to_vec),
                        share: p.global_share(),
                        report,
                        refused: p.refused(),
                        channels: p.channels_ready(),
                        finished: p.node().finished_order().len(),
                    }
                })
            })
        })
        .collect();
    handles.into_iter().map(|h| h.map(|h| h.join().expect("party thread"))).collect()
}

/// n listeners on free ports of 127.0.0.1.
pub fn listeners() -> (Vec<TcpListener>, Vec<SocketAddr>) {
    let ls: Vec<TcpListener> = (0..N).map(|_| TcpListener::bind("127.0.0.1:0").expect("bind")).collect();
    let addrs = ls.iter().map(|l| l.local_addr().expect("address")).collect();
    (ls, addrs)
}

/// A packet in flight on the in-memory wire.
#[derive(Clone, Debug)]
pub struct InFlight {
    pub from: usize,
    pub to: usize,
    pub bytes: Vec<u8>,
}

impl InFlight {
    /// The packet type (first byte): 1 Hello, 2 Answer, 3 Finish, 4 Sealed, 5 Ping.
    pub fn tag(&self) -> u8 {
        self.bytes[0]
    }
}

pub const HELLO: u8 = 1;
pub const ANSWER: u8 = 2;
pub const FINISH: u8 = 3;
pub const SEALED: u8 = 4;
pub const PING: u8 = 5;

/// n parties joined by an in-memory wire: what a real network does, without
/// sockets, so that a test can drop, copy, reorder or inject any packet.
/// Time only moves when nothing is in flight.
pub struct Wire {
    pub parties: Vec<Party>,
    pub queue: std::collections::VecDeque<InFlight>,
    pub now: u64,
    ticks: u32,
}

impl Wire {
    /// All parties created and started (each greets the higher indices and deals).
    pub fn start() -> Wire {
        Wire::start_with(party)
    }

    pub fn start_with(make: impl Fn(usize, &[PublicKey]) -> Party) -> Wire {
        let keys = public_keys(N);
        Wire::start_parties((0..N).map(|i| make(i, &keys)).collect())
    }

    pub fn start_parties(parties: Vec<Party>) -> Wire {
        let mut w = Wire { parties, queue: Default::default(), now: 0, ticks: 0 };
        for i in 0..N {
            let out = w.parties[i].start(0).expect("start");
            w.push(i, out);
        }
        w
    }

    pub fn push(&mut self, from: usize, out: Vec<dkg_avss::net::Outgoing>) {
        for o in out {
            self.queue.push_back(InFlight { from, to: o.to, bytes: o.bytes });
        }
    }

    /// The end of the DKG: the channels every party keeps for the next one.
    pub fn into_channels(self) -> Vec<Channels> {
        self.parties.into_iter().map(Party::into_channels).collect()
    }

    /// Hands one packet to its receiver.
    pub fn deliver(&mut self, p: InFlight) -> dkg_avss::net::Delivery {
        let d = self.parties[p.to].on_packet(p.from, &p.bytes, self.now);
        self.push(p.to, d.out.clone());
        d
    }

    /// Nothing in flight: moves time to the next deadline and polls. `false`
    /// if nobody has anything left to do. Fails after a minute of virtual
    /// time: far more than any DKG needs, and a test must not hang.
    pub fn tick(&mut self) -> bool {
        let Some(at) = self.parties.iter().filter_map(Party::next_deadline).min() else { return false };
        self.now = self.now.max(at);
        self.ticks += 1;
        assert!(
            self.now < 60_000 && self.ticks < 100_000,
            "still waiting after a minute, or a deadline nobody acts on"
        );
        for i in 0..N {
            let out = self.parties[i].poll(self.now);
            self.push(i, out);
        }
        true
    }

    /// Runs until every party has its share, passing every packet through
    /// `network` first (it returns the packets to deliver: none, the same,
    /// copies...). Panics after `max_steps`.
    pub fn run_with(&mut self, mut network: impl FnMut(&mut Wire, InFlight) -> Vec<InFlight>) {
        let mut steps = 0;
        while !self.parties.iter().all(Party::is_done) {
            steps += 1;
            assert!(steps < 2_000_000, "the DKG did not end");
            match self.queue.pop_front() {
                Some(p) => {
                    for q in network(self, p) {
                        self.deliver(q);
                    }
                }
                None => assert!(self.tick(), "nothing left to do and the DKG did not end"),
            }
        }
    }

    pub fn run(&mut self) {
        self.run_with(|_, p| vec![p]);
    }

    /// Every party has the same Q and the shares are on one polynomial of
    /// degree t. Returns Q.
    pub fn check_key(&self) -> Vec<usize> {
        use dkg_avss::primitives::domain::make_evaluation_points;
        use dkg_avss::primitives::reed_solomon::rs_is_codeword;
        let q = self.parties[0].agreed().expect("decided").to_vec();
        let mut shares = Vec::new();
        for p in &self.parties {
            assert_eq!(p.agreed(), Some(&q[..]), "P_{} decided another Q", p.index() + 1);
            shares.push(p.global_share().expect("share"));
        }
        let xs = make_evaluation_points(N).unwrap();
        assert!(rs_is_codeword(&xs, &shares, T).unwrap(), "shares on one polynomial");
        q
    }

    pub fn refused(&self, i: usize) -> Refusals {
        self.parties[i].refused()
    }
}

/// An identity that is nobody's in the cluster (the attacker's own key).
pub fn stranger() -> Identity {
    Identity::from_seed(&[0xee; 32])
}

/// A `Hello` for party `to` that claims to come from `from`, made with the
/// stranger's key. `pair`: the pair key it is tagged with (a stolen one, or
/// the one of a corrupt `from`); without it the tag is junk. For the DKG of
/// [`config`].
pub fn hello_as(from: usize, to: usize, pair: Option<&PairKeys>) -> (dkg_avss::channel::Initiator, Vec<u8>) {
    use dkg_avss::net::Packet;
    let keys = public_keys(N);
    let (init, hello) = dkg_avss::channel::Initiator::start(&stranger(), from, to, &keys[to], &mut rand::thread_rng());
    let mut bytes = Packet::Hello { hello: Box::new(hello), mac: [0xa5; 16] }.to_bytes();
    if let Some(pair) = pair {
        greeting_step(from, to, &[]).sign(pair, &mut bytes);
    }
    (init, bytes)
}

/// The context of a greeting step in the DKG of [`config`].
pub fn greeting_step(from: usize, to: usize, answers: &[u8]) -> dkg_avss::net::GreetingStep<'_> {
    let cfg = config(to, ProximityMode::Exact);
    dkg_avss::net::GreetingStep {
        session: dkg_avss::wire::header::session_of(&cfg.session_id),
        number: cfg.number,
        from,
        to,
        answers,
    }
}

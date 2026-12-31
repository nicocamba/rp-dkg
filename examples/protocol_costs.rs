//! What the whole DKG costs (change 28, doc 06), in three parts:
//!
//! 1. **Compute per sub-protocol**, without a network: n nodes driven by a
//!    queue, the time of every step added to the sub-protocol it belongs to
//!    (the Deal, its verification, Echo, Ready, Bracha, the consensus).
//! 2. **The whole party** (greeting, sealing, DKG) over a network model.
//!    Every node is one processor: its compute is measured, not guessed.
//!    Every link adds a one-way delay (plus up to 10 % jitter, in order like
//!    TCP) and every node's uplink a bandwidth. From no network at all to
//!    an intercontinental one; a first DKG (greeting included) and a second
//!    one on the channels of the first.
//! 3. **Memory**: the peak private memory of this process before and after
//!    the parties run a DKG, divided by n (Windows only; it asks PowerShell).
//!
//! Run: `cargo run --release --example protocol_costs -- [n] [exact|fri] [nodes|network|memory] [runs] [networks]`.
//! On a processor with fast and slow cores, pin it to one fast core, for
//! example `cmd /c start /b /wait /affinity 4 target\release\examples\protocol_costs.exe`.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, VecDeque};
use std::time::Instant;

use dkg_avss::channel::pairkey::install_all;
use dkg_avss::channel::{Identity, PairKeys, PublicKey};
use dkg_avss::net::{Limits, Party, PartyConfig};
use dkg_avss::primitives::field::random_element;
use dkg_avss::protocol::agreement::{Timer, Timing};
use dkg_avss::protocol::avss::deal::{AvssSessionContext, ProximityMode, run_deal};
use dkg_avss::protocol::avss::getshare::ParticipantState;
use dkg_avss::protocol::dkg::global_share;
use dkg_avss::protocol::node::{Action, BroadcastMode, Node, Reaction};
use dkg_avss::wire::Body;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

const MS: u64 = 1_000_000; // virtual time in nanoseconds

// ------------------------------------------------------------------ part 1

const SUBS: [&str; 9] = [
    "Deal (dealer)",
    "Bracha Send",
    "private row check",
    "AVSS Echo",
    "AVSS Ready",
    "Bracha Echo/Ready",
    "consensus",
    "global share",
    "  of which Deal check",
];

fn sub_of(body: &Body) -> usize {
    match body {
        Body::PublicDeal(_) => 1,
        Body::PrivateRow(_) => 2,
        Body::Echo(_) => 3,
        Body::Ready => 4,
        Body::BcEcho(_) | Body::BcReady(_) | Body::BcRequest(_) | Body::BcReply(_) => 5,
        Body::Consensus(_) => 6,
    }
}

type Message = (usize, usize, Option<usize>, Body);

fn carry(p: usize, r: Reaction, messages: &mut VecDeque<Message>, timers: &mut Vec<(u64, usize, Timer)>, now: u64) {
    for a in r.actions {
        match a {
            Action::Send { to, instance, body } => messages.push_back((p, to, instance, body)),
            Action::SetTimer { timer, after } => timers.push((now + after, p, timer)),
        }
    }
}

/// Compute of every sub-protocol, summed over all nodes (ms), and its steps.
/// The node checks a public Deal in the Bracha step that delivers it: that
/// check is inside the Bracha Echo/Ready line, and is also timed apart (on
/// a fresh participant per Deal, after one untimed check) to show its part.
fn node_costs(n: usize, t: usize, mode: ProximityMode, seed: u64) -> [(f64, usize); 9] {
    let timing = Timing { delta: 10, validity_slack: 60, rho: 50 };
    let mut rng = StdRng::seed_from_u64(seed);
    let mut nodes: Vec<Node> = (0..n)
        .map(|i| Node::new(i, n, t).with_broadcast(BroadcastMode::Bracha).with_consensus(timing).unwrap())
        .collect();
    let mut cost = [(0.0f64, 0usize); 9];
    let mut publics = Vec::new();
    let mut messages: VecDeque<Message> = VecDeque::new();
    let mut timers: Vec<(u64, usize, Timer)> = Vec::new();
    let mut now = 0u64;
    for dealer in 0..n {
        let ctx = AvssSessionContext { session_id: b"costs".to_vec(), dealer_index: dealer, proximity: mode };
        nodes.iter_mut().for_each(|node| node.open_instance(&ctx).unwrap());
        let c = Instant::now();
        let deal = run_deal(random_element(&mut rng), n, t, &ctx, &mut rng).unwrap();
        let public = deal.broadcast.clone();
        let r = nodes[dealer].send_deal(deal);
        cost[0].0 += c.elapsed().as_secs_f64() * 1e3;
        publics.push((ctx, public));
        cost[0].1 += 1;
        carry(dealer, r, &mut messages, &mut timers, now);
    }
    while nodes.iter().any(|node| node.agreed().is_none() || (0..n).any(|d| node.share(d).is_none())) {
        if let Some((from, to, instance, body)) = messages.pop_front() {
            let k = sub_of(&body);
            let c = Instant::now();
            let r = nodes[to].receive(from, instance, body);
            cost[k].0 += c.elapsed().as_secs_f64() * 1e3;
            cost[k].1 += 1;
            carry(to, r, &mut messages, &mut timers, now);
            continue;
        }
        let Some(k) = (0..timers.len()).min_by_key(|&k| timers[k].0) else { break };
        let (at, p, timer) = timers.swap_remove(k);
        now = now.max(at);
        let c = Instant::now();
        let r = nodes[p].on_timer(timer);
        cost[6].0 += c.elapsed().as_secs_f64() * 1e3;
        carry(p, r, &mut messages, &mut timers, now);
    }
    for node in &nodes {
        let c = Instant::now();
        let s = global_share(node.agreed().unwrap(), |d| node.share(d));
        cost[7].0 += c.elapsed().as_secs_f64() * 1e3;
        cost[7].1 += 1;
        assert!(s.is_some());
    }
    for (ctx, public) in &publics {
        let receiver = (ctx.dealer_index + 1) % n;
        ParticipantState::new(receiver, n, t, ctx).unwrap().receive_public_deal(public);
        let mut part = ParticipantState::new(receiver, n, t, ctx).unwrap();
        let c = Instant::now();
        part.receive_public_deal(public);
        let ms = c.elapsed().as_secs_f64() * 1e3 * (n - 1) as f64;
        assert!(part.deal_verified());
        cost[8].0 += ms;
        cost[8].1 += n - 1;
    }
    cost
}

// ------------------------------------------------------------------ part 2

#[derive(Clone, Copy)]
struct Net {
    name: &'static str,
    one_way_ms: f64,
    /// Uplink of every node, Mbit/s; 0 = no limit.
    mbit: f64,
}

const NETS: [Net; 5] = [
    Net { name: "no network (compute only)", one_way_ms: 0.0, mbit: 0.0 },
    Net { name: "LAN, same room (0.25 ms, 1 Gbit/s)", one_way_ms: 0.25, mbit: 1000.0 },
    Net { name: "same country (10 ms, 100 Mbit/s)", one_way_ms: 10.0, mbit: 100.0 },
    Net { name: "same continent (25 ms, 100 Mbit/s)", one_way_ms: 25.0, mbit: 100.0 },
    Net { name: "intercontinental (75 ms, 100 Mbit/s)", one_way_ms: 75.0, mbit: 100.0 },
];

enum Ev {
    Deliver { from: usize, to: usize, bytes: Vec<u8> },
    Wake(usize),
}

/// CPU of a party, by what it was doing: 0 start (its Hellos and its
/// Deal), 1 Hello, 2 Answer, 3 Finish received, 4 sealed DKG messages,
/// 5 Pings, 6 timers.
const KINDS: usize = 7;
const PHASES: usize = 6;
const KIND_NAMES: [&str; KINDS] = ["start", "Hello in", "Answer in", "Finish in", "sealed in", "Ping in", "timers"];

struct Sim {
    net: Net,
    parties: Vec<Party>,
    busy: Vec<u64>,
    uplink: Vec<u64>,
    last: Vec<Vec<u64>>,
    wake: Vec<Option<u64>>,
    events: BinaryHeap<Reverse<(u64, u64)>>,
    pending: HashMap<u64, Ev>,
    seq: u64,
    rng: StdRng,
    cpu: Vec<[f64; KINDS]>,
    count: Vec<[usize; KINDS]>,
    sent: Vec<(usize, usize)>,
    /// Bytes of the packets under way, now and at most.
    in_flight: (usize, usize),
    /// Per party, when it first had: every channel confirmed, every Deal
    /// (public part delivered by Bracha, private row checked), n - t AVSS
    /// finished, all n finished, Q decided, its global share.
    phase: Vec<[Option<u64>; PHASES]>,
}

impl Sim {
    fn new(net: Net, parties: Vec<Party>, seed: u64) -> Self {
        let n = parties.len();
        Sim {
            net,
            parties,
            busy: vec![0; n],
            uplink: vec![0; n],
            last: vec![vec![0; n]; n],
            wake: vec![None; n],
            events: BinaryHeap::new(),
            pending: HashMap::new(),
            seq: 0,
            rng: StdRng::seed_from_u64(seed),
            cpu: vec![[0.0; KINDS]; n],
            count: vec![[0; KINDS]; n],
            sent: vec![(0, 0); n],
            in_flight: (0, 0),
            phase: vec![[None; PHASES]; n],
        }
    }

    fn push(&mut self, at: u64, ev: Ev) {
        self.seq += 1;
        self.events.push(Reverse((at, self.seq)));
        self.pending.insert(self.seq, ev);
    }

    /// Party `p` works at `t` (or when it is free): its compute is measured,
    /// and what it sends leaves when it is done, one packet after the other
    /// on its uplink.
    fn step(&mut self, p: usize, t: u64, kind: usize, f: impl FnOnce(&mut Party, u64) -> Vec<(usize, Vec<u8>)>) {
        let start = t.max(self.busy[p]);
        let c = Instant::now();
        let out = f(&mut self.parties[p], start);
        let spent = c.elapsed();
        self.cpu[p][kind] += spent.as_secs_f64() * 1e3;
        self.count[p][kind] += 1;
        let done = start + spent.as_nanos() as u64;
        self.busy[p] = done;
        for (to, bytes) in out {
            let size = bytes.len() + 4; // TCP framing: a 4-byte length
            self.sent[p].0 += 1;
            self.sent[p].1 += size;
            let depart = done.max(self.uplink[p]);
            let wire = if self.net.mbit > 0.0 { (size as f64 * 8.0 / self.net.mbit * 1e3) as u64 } else { 0 };
            self.uplink[p] = depart + wire;
            let delay = self.net.one_way_ms * (1.0 + 0.1 * self.rng.r#gen::<f64>());
            let arrive = (depart + wire + (delay * MS as f64) as u64).max(self.last[p][to]);
            self.last[p][to] = arrive;
            self.in_flight.0 += bytes.len();
            self.in_flight.1 = self.in_flight.1.max(self.in_flight.0);
            self.push(arrive, Ev::Deliver { from: p, to, bytes });
        }
        let party = &self.parties[p];
        let n = self.parties.len();
        let node = party.node();
        let t = party.config().t;
        let reached = [
            (0..n).all(|j| j == p || party.is_confirmed(j)),
            (0..n).all(|d| node.participant(d).is_some_and(|s| s.hon_d())),
            node.finished_order().len() >= n - t,
            node.finished_order().len() == n,
            party.agreed().is_some(),
            party.is_done(),
        ];
        for (k, r) in reached.into_iter().enumerate() {
            if r && self.phase[p][k].is_none() {
                self.phase[p][k] = Some(done);
            }
        }
        if let Some(d) = party.next_deadline() {
            let at = d.max(done + 1);
            if self.wake[p].is_none_or(|w| at < w) {
                self.wake[p] = Some(at);
                self.push(at, Ev::Wake(p));
            }
        }
    }

    fn run(&mut self) {
        let n = self.parties.len();
        for p in 0..n {
            self.step(p, 0, 0, |party, now| party.start(now).unwrap().into_iter().map(|o| (o.to, o.bytes)).collect());
        }
        while let Some(Reverse((at, seq))) = self.events.pop() {
            if self.phase.iter().all(|ph| ph[5].is_some()) || at > 300_000 * MS {
                break;
            }
            match self.pending.remove(&seq).unwrap() {
                Ev::Deliver { from, to, bytes } => {
                    self.in_flight.0 -= bytes.len();
                    // The first byte of a packet says what it is (net/packet.rs).
                    let kind = match bytes[0] {
                        1..=3 => bytes[0] as usize,
                        4 => 4,
                        _ => 5,
                    };
                    self.step(to, at, kind, |party, now| {
                        party.on_packet(from, &bytes, now).out.into_iter().map(|o| (o.to, o.bytes)).collect()
                    });
                }
                Ev::Wake(p) => {
                    if self.wake[p] != Some(at) {
                        continue;
                    }
                    self.wake[p] = None;
                    self.step(p, at, 6, |party, now| party.poll(now).into_iter().map(|o| (o.to, o.bytes)).collect());
                }
            }
        }
    }
}

fn seed_of(i: usize) -> [u8; 32] {
    let mut s = [0x28u8; 32];
    s[..8].copy_from_slice(&(i as u64).to_le_bytes());
    s
}

struct Setup {
    n: usize,
    t: usize,
    mode: ProximityMode,
    keys: Vec<PublicKey>,
    pairs: Vec<PairKeys>,
}

impl Setup {
    fn new(n: usize, t: usize, mode: ProximityMode) -> Self {
        let ids: Vec<Identity> = (0..n).map(|i| Identity::from_seed(&seed_of(i))).collect();
        let pairs = install_all(&ids, &mut StdRng::seed_from_u64(28));
        Setup { n, t, mode, keys: ids.iter().map(Identity::public_key).collect(), pairs }
    }

    fn parties(&self, net: Net, number: u64) -> Vec<Party> {
        // Δ bounds a message delay: twice the one-way delay, 10 ms at least.
        let delta = ((2.0 * net.one_way_ms + 5.0).max(10.0) * MS as f64) as u64;
        (0..self.n)
            .map(|me| {
                let cfg = PartyConfig {
                    me,
                    n: self.n,
                    t: self.t,
                    mode: self.mode,
                    broadcast: BroadcastMode::Bracha,
                    timing: Timing { delta, validity_slack: 6 * delta, rho: 5 * delta },
                    session_id: format!("costs-{number}").into_bytes(),
                    number,
                    // dkg_node's defaults, longer on slow links: a Hello is
                    // resent only once its answer is clearly late.
                    limits: Limits {
                        hello_interval: (500 * MS).max(10 * delta),
                        pending_responders: 2,
                        handshake_retry: (1000 * MS).max(20 * delta),
                        resend_interval: (1000 * MS).max(20 * delta),
                    },
                };
                let mut r = [0u8; 32];
                r[0] = me as u8;
                r[1] = number as u8;
                Party::new(cfg, Identity::from_seed(&seed_of(me)), self.keys.clone(), self.pairs[me].clone(), r)
                    .unwrap()
            })
            .collect()
    }
}

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(f64::total_cmp);
    v[v.len() / 2]
}

/// What one run gives: times (ms), CPU per node (ms), traffic per node.
#[derive(Clone, Default)]
struct Metrics {
    /// When the last party reached each phase (ms).
    phases: [f64; PHASES],
    cpu_median: f64,
    cpu_max: f64,
    kinds: [f64; KINDS],
    counts: [f64; KINDS],
    kb: f64,
    packets: f64,
}

fn metrics(sim: &Sim) -> Metrics {
    let n = sim.parties.len() as f64;
    assert!(sim.phase.iter().all(|ph| ph[5].is_some()), "every party has its share");
    let q: Vec<_> = sim.parties.iter().map(|p| p.agreed().map(<[usize]>::to_vec)).collect();
    assert!(q.iter().all(|x| *x == q[0]), "one Q");
    let last = |k: usize| sim.phase.iter().map(|ph| ph[k].unwrap_or(0) as f64 / MS as f64).fold(0.0, f64::max);
    let cpu: Vec<f64> = sim.cpu.iter().map(|c| c.iter().sum()).collect();
    let mut m = Metrics {
        phases: std::array::from_fn(last),
        cpu_median: median(cpu.clone()),
        cpu_max: cpu.iter().cloned().fold(0.0, f64::max),
        kb: median(sim.sent.iter().map(|s| s.1 as f64 / 1024.0).collect()),
        packets: median(sim.sent.iter().map(|s| s.0 as f64).collect()),
        ..Metrics::default()
    };
    for k in 0..KINDS {
        m.kinds[k] = sim.cpu.iter().map(|c| c[k]).sum::<f64>() / n;
        m.counts[k] = sim.count.iter().map(|c| c[k] as f64).sum::<f64>() / n;
    }
    m
}

/// The median of every metric over the runs.
fn med(runs: &[Metrics]) -> Metrics {
    let f = |g: &dyn Fn(&Metrics) -> f64| median(runs.iter().map(g).collect());
    let mut m = Metrics {
        phases: std::array::from_fn(|k| f(&|m| m.phases[k])),
        cpu_median: f(&|m| m.cpu_median),
        cpu_max: f(&|m| m.cpu_max),
        kb: f(&|m| m.kb),
        packets: f(&|m| m.packets),
        ..Metrics::default()
    };
    for k in 0..KINDS {
        m.kinds[k] = f(&|m| m.kinds[k]);
        m.counts[k] = f(&|m| m.counts[k]);
    }
    m
}

fn print(label: &str, m: &Metrics) {
    let p = m.phases;
    println!(
        "  {label}: the last party has its channels at {:.1} ms, every Deal {:.1}, n-t AVSS {:.1}, \
         all AVSS {:.1}, Q {:.1}, its share {:.1} ms",
        p[0], p[1], p[2], p[3], p[4], p[5]
    );
    println!(
        "      CPU per node median {:.1} ms (slowest node {:.1}); sent per node {:.0} KB in {:.0} packets",
        m.cpu_median, m.cpu_max, m.kb, m.packets
    );
    let parts: Vec<String> = (0..KINDS)
        .filter(|&k| m.counts[k] > 0.0)
        .map(|k| format!("{} {:.2} ms/{:.0}", KIND_NAMES[k], m.kinds[k], m.counts[k]))
        .collect();
    println!("      per node, CPU ms/steps: {}", parts.join(", "));
}

fn network(setup: &Setup, reps: u64, nets: usize) {
    // A first run to warm up caches and the allocator: not counted.
    let mut warm = Sim::new(NETS[0], setup.parties(NETS[0], 1), 0);
    warm.run();
    for net in NETS.into_iter().take(nets) {
        println!("{}  ({reps} runs, medians)", net.name);
        let (mut first, mut second) = (Vec::new(), Vec::new());
        for rep in 0..reps {
            let mut a = Sim::new(net, setup.parties(net, 1), rep);
            a.run();
            first.push(metrics(&a));
            let channels: Vec<_> = std::mem::take(&mut a.parties).into_iter().map(Party::into_channels).collect();
            let parties: Vec<Party> =
                setup.parties(net, 2).into_iter().zip(channels).map(|(p, c)| p.with_channels(c)).collect();
            let mut b = Sim::new(net, parties, rep + 100);
            b.run();
            second.push(metrics(&b));
        }
        print("DKG 1 (greeting + DKG)", &med(&first));
        print("DKG 2 (channels of DKG 1)", &med(&second));
    }
}

// ------------------------------------------------------------------ part 3

/// Peak private memory of this process so far (Windows, through PowerShell).
fn peak_private_bytes() -> Option<u64> {
    let out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-Command", &format!("(Get-Process -Id {}).PeakPagedMemorySize64", std::process::id())])
        .output()
        .ok()?;
    String::from_utf8_lossy(&out.stdout).trim().parse().ok()
}

fn memory(setup: &Setup) {
    let before = peak_private_bytes();
    let net = NETS[0];
    let mut first = Sim::new(net, setup.parties(net, 1), 0);
    first.run();
    let after = peak_private_bytes();
    let (Some(b), Some(a)) = (before, after) else {
        println!("memory: not available on this system");
        return;
    };
    let flight = first.in_flight.1 as u64;
    println!(
        "memory: process peak {:.1} MB before the parties, {:.1} MB after a DKG with greeting, \
         of which at most {:.1} MB were packets under way: about {:.0} KB per party (n = {})",
        b as f64 / 1e6,
        a as f64 / 1e6,
        flight as f64 / 1e6,
        a.saturating_sub(b).saturating_sub(flight) as f64 / setup.n as f64 / 1024.0,
        setup.n
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let n: usize = args.get(1).and_then(|a| a.parse().ok()).unwrap_or(16);
    let mode = match args.get(2).map(String::as_str) {
        Some("fri") => ProximityMode::Fri,
        _ => ProximityMode::Exact,
    };
    let part = args.get(3).map(String::as_str).unwrap_or("all");
    let reps: u64 = args.get(4).and_then(|a| a.parse().ok()).unwrap_or(3);
    let nets: usize = args.get(5).and_then(|a| a.parse().ok()).unwrap_or(NETS.len());
    let t = (n - 1) / 4;
    println!("n = {n}, t = {t}, mode {mode}");
    if part == "all" || part == "nodes" {
        let runs = 5;
        let mut sum = [(0.0, 0usize); 9];
        node_costs(n, t, mode, 99); // warm-up, not counted
        for seed in 0..runs {
            for (k, (ms, count)) in node_costs(n, t, mode, seed).into_iter().enumerate() {
                sum[k].0 += ms / runs as f64;
                sum[k].1 = count;
            }
        }
        let total: f64 = sum[..8].iter().map(|s| s.0).sum();
        println!("compute of the DKG without channels, mean of {runs} runs (all nodes together / per node):");
        for (k, name) in SUBS.iter().enumerate() {
            println!(
                "  {name:<20} {:>9.2} ms / {:>7.3} ms per node  ({} steps)",
                sum[k].0,
                sum[k].0 / n as f64,
                sum[k].1
            );
        }
        println!("  {:<20} {:>9.2} ms / {:>7.3} ms per node", "total", total, total / n as f64);
    }
    let setup = Setup::new(n, t, mode);
    if part == "all" || part == "network" {
        network(&setup, reps, nets);
    }
    if part == "memory" {
        memory(&setup);
    }
}

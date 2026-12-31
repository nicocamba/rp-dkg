//! The TCP transport (change 24): moves the packets of one [`Party`] with
//! threads of the standard library and nothing else.
//!
//! - **One boss.** The calling thread owns the party and is the only one
//!   that touches it: it takes events (a packet, a new connection, a closed
//!   one) from one queue, one at a time, and wakes up for the timers.
//! - **One reader and one writer per connection.** A reader that waits on a
//!   silent peer blocks nobody else. A writer has a bounded queue: a peer
//!   that does not read (a Byzantine one, or a dead link) fills it, and the
//!   connection is closed instead of the queue growing; the messages are
//!   sent again on the next connection ([`Party::resend`]).
//! - **One packet in flight per connection** (change 25). A reader hands
//!   over one packet and reads the next only when the boss has handled it
//!   and says how long the next may be: [`MAX_GREETING_BYTES`] until the
//!   connection proves whose it is, `max_packet` after that. A sender that
//!   goes faster than the party is stopped by TCP itself, so the packets
//!   waiting for the boss never take more than one per connection. The
//!   listener hands over its connections one at a time too.
//! - **Who dials.** The party with the lower index dials the higher one, so
//!   each pair has one connection. The dialer starts with a preamble
//!   (`DKG1` and its index). The index is only a claim: a connection is
//!   used for protocol messages after a packet on it proves who is at the
//!   other end ([`Delivery::authentic`]). Until then it can only carry a
//!   greeting, and an incoming connection that proves nothing within
//!   `auth_timeout` is closed.
//! - **Who may knock** (change 27). An incoming connection from an address
//!   that is not installed for any party with a lower index (the only ones
//!   that dial this party) is closed at once (finding N13). The dialer
//!   sends its preamble and a first packet that proves something: a tagged
//!   `Hello`, or a `Ping` or sealed message that opens
//!   ([`Delivery::vouched`]). Anything else closes the connection. A
//!   connection that has not sent its first packet yet is *waiting*: at
//!   most `max_waiting_per_ip` per address and `max_pending_total` in all;
//!   when there is no room, the oldest waiting one of that address (or of
//!   the address with most waiting ones) is closed. An honest
//!   dialer's first packet arrives with the connection, so it is checked in
//!   a few events, while connections held open without a proof are pushed
//!   out (finding N14). At most `max_pending_per_peer` vouched but
//!   unfinished connections per peer: a newer one replaces the oldest.
//! - **Framing.** Every packet goes with its length (4 bytes, big endian).
//!   A length of 0 or above the limit of the connection closes it before
//!   anything is allocated.
//!
//! Time for the party is counted in `time_unit` (1 ms by default) since
//! the start.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, SyncSender, TrySendError};
use std::thread;
use std::time::{Duration, Instant};

use super::packet::{MAX_GREETING_BYTES, MAX_PACKET_BYTES};
use super::party::{Delivery, Outgoing, Party, Route};

/// The first bytes of a dialed connection.
pub const PREAMBLE_MAGIC: &[u8; 4] = b"DKG1";

/// Settings of the transport.
#[derive(Clone, Debug)]
pub struct TcpConfig {
    /// Where every party listens (index = party).
    pub addrs: Vec<SocketAddr>,
    pub time_unit: Duration,
    pub max_packet: usize,
    /// Connections whose first packet vouched for a peer but that have not
    /// proved it yet (a greeting under way), per peer (change 27).
    pub max_pending_per_peer: usize,
    /// Incoming connections that have not sent their first packet yet, in
    /// all and per source address (change 27). When full, the oldest goes.
    pub max_pending_total: usize,
    pub max_waiting_per_ip: usize,
    /// Time for a connection to prove who it is.
    pub auth_timeout: Duration,
    /// Time for a new connection to send its preamble.
    pub preamble_timeout: Duration,
    /// Packets waiting to be written on one connection.
    pub write_queue: usize,
    /// Pause between two attempts to dial a peer.
    pub redial_after: Duration,
    /// Refuse a connection from an IP address not installed for any party
    /// that dials this one (change 27), and one that claims party j from
    /// another address than j's. A filter, not an authentication (an on-path
    /// attacker can use any address): it keeps strangers and corrupt
    /// participants away from the connection slots of the others. If an
    /// installed address is unspecified (0.0.0.0), nothing can be filtered.
    pub check_source_ip: bool,
}

impl TcpConfig {
    pub fn new(addrs: Vec<SocketAddr>) -> Self {
        let n = addrs.len();
        TcpConfig {
            addrs,
            time_unit: Duration::from_millis(1),
            max_packet: MAX_PACKET_BYTES,
            max_pending_per_peer: 2,
            max_pending_total: 2 * n,
            max_waiting_per_ip: 8,
            auth_timeout: Duration::from_secs(10),
            preamble_timeout: Duration::from_secs(5),
            // More than everything a party keeps for one peer in a DKG.
            write_queue: 4096.max(16 * n),
            redial_after: Duration::from_millis(100),
            check_source_ip: true,
        }
    }
}

/// What happened during a run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RunReport {
    pub elapsed: Duration,
    /// Until the party had its share.
    pub time_to_share: Option<Duration>,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub packets_sent: u64,
    pub packets_received: u64,
    pub connections_accepted: u64,
    /// Refused at once: bad preamble, wrong index, an address of nobody, a
    /// first packet that proves nothing.
    pub connections_refused: u64,
    /// Of those, from an address installed for no party that dials this one.
    pub refused_address: u64,
    /// Of those, whose first packet vouched for nobody (change 27).
    pub refused_first_packet: u64,
    /// Waiting connections closed to make room for a newer one (change 27).
    pub evicted: u64,
    /// Most connections open at once (each has a reader and a writer thread).
    pub peak_connections: usize,
    /// Closed because they proved nothing in time, sent a bad length, or
    /// did not read what we wrote.
    pub connections_dropped: u64,
    /// Packets not sent because the receiver had no authenticated connection
    /// (they go out again with `resend`).
    pub deferred: u64,
    /// The most bytes that were waiting for the party at one moment.
    pub peak_queued_bytes: usize,
    /// The most accepted connections that were waiting for the party.
    pub peak_queued_connections: usize,
}

/// What came from the network and the boss has not handled yet (bytes of
/// packets, or connections), and the most there has been.
#[derive(Default)]
struct Queued {
    now: AtomicUsize,
    peak: AtomicUsize,
}

impl Queued {
    fn add(&self, amount: usize) {
        let now = self.now.fetch_add(amount, Ordering::SeqCst) + amount;
        self.peak.fetch_max(now, Ordering::SeqCst);
    }

    fn remove(&self, amount: usize) {
        self.now.fetch_sub(amount, Ordering::SeqCst);
    }
}

enum Event {
    Incoming(TcpStream),
    Claim(u64, Option<usize>),
    Dialed(usize, TcpStream),
    DialFailed(usize),
    Packet(u64, Vec<u8>),
    Closed(u64),
}

struct Conn {
    /// The party it claims to come from (`None` until its preamble).
    peer: Option<usize>,
    /// Accepted (not dialed), and the address it comes from.
    incoming: bool,
    ip: Option<IpAddr>,
    /// Its first packet vouched for `peer` (change 27).
    vouched: bool,
    authenticated: bool,
    opened: Instant,
    writer: SyncSender<Vec<u8>>,
    /// Lets the reader read one more packet, of at most this many bytes.
    /// Dropped with the connection, which ends the reader.
    credit: SyncSender<usize>,
    stream: TcpStream,
}

/// Writes one packet with its length, in one write: two would go out as two
/// TCP segments (with `nodelay`), with 40 bytes of headers each.
pub fn write_frame(w: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    let mut frame = Vec::with_capacity(4 + bytes.len());
    frame.extend((bytes.len() as u32).to_be_bytes());
    frame.extend(bytes);
    w.write_all(&frame)
}

/// Reads one packet. A length of 0 or above `max` is an error, and nothing
/// is allocated for it.
pub fn read_frame(r: &mut impl Read, max: usize) -> io::Result<Vec<u8>> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 || len > max {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "packet length out of range"));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

/// The preamble of a dialed connection: magic and the dialer's index.
pub fn preamble(me: usize) -> [u8; 6] {
    let mut p = [0u8; 6];
    p[..4].copy_from_slice(PREAMBLE_MAGIC);
    p[4..].copy_from_slice(&(me as u16).to_be_bytes());
    p
}

fn read_preamble(r: &mut impl Read) -> io::Result<usize> {
    let mut p = [0u8; 6];
    r.read_exact(&mut p)?;
    if &p[..4] != PREAMBLE_MAGIC {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad preamble"));
    }
    Ok(u16::from_be_bytes([p[4], p[5]]) as usize)
}

struct Transport<'p> {
    party: &'p mut Party,
    cfg: TcpConfig,
    events: Sender<Event>,
    conns: HashMap<u64, Conn>,
    next_id: u64,
    /// The authenticated connection of each peer.
    active: Vec<Option<u64>>,
    /// The connection this party dialed to each higher peer.
    dialed: Vec<Option<u64>>,
    dialing: Vec<bool>,
    last_dial: Vec<Option<Instant>>,
    start: Instant,
    report: RunReport,
    queued: Arc<Queued>,
    accepted: Arc<Queued>,
    /// Lets the listener hand over one more connection.
    accept_next: SyncSender<()>,
    stop: Arc<AtomicBool>,
}

/// Runs `party` on TCP until `done(party)` holds and `linger` has passed
/// (so that the others get what they still need from it), or until
/// `deadline`. `listener` is bound to `cfg.addrs[party.index()]`.
pub fn run(
    party: &mut Party,
    listener: TcpListener,
    cfg: TcpConfig,
    done: impl Fn(&Party) -> bool,
    linger: Duration,
    deadline: Duration,
) -> crate::Result<RunReport> {
    let n = cfg.addrs.len();
    if n != party.config().n {
        return Err(crate::Error::InvalidArgument("one address per party"));
    }
    let (tx, rx) = mpsc::channel();
    let stop = Arc::new(AtomicBool::new(false));
    let (accept_next, may_accept) = mpsc::sync_channel(1);
    let _ = accept_next.try_send(());
    let accepted = Arc::new(Queued::default());
    spawn_listener(listener, tx.clone(), may_accept, Arc::clone(&accepted), Arc::clone(&stop))
        .map_err(|_| crate::Error::InvalidArgument("the listener cannot be used"))?;
    let mut t = Transport {
        party,
        cfg,
        events: tx,
        conns: HashMap::new(),
        next_id: 0,
        active: vec![None; n],
        dialed: vec![None; n],
        dialing: vec![false; n],
        last_dial: vec![None; n],
        start: Instant::now(),
        report: RunReport::default(),
        queued: Arc::default(),
        accepted,
        accept_next,
        stop,
    };
    let first = t.party.start(t.now())?;
    t.route_all(first);
    let mut done_at: Option<Instant> = None;
    loop {
        t.housekeeping();
        let wait = t.wait_time();
        match rx.recv_timeout(wait) {
            Ok(event) => t.handle(event),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        let due = t.party.poll(t.now());
        t.route_all(due);
        if done(t.party) && done_at.is_none() {
            done_at = Some(Instant::now());
            t.report.time_to_share = Some(t.start.elapsed());
        }
        if done_at.is_some_and(|at| at.elapsed() >= linger) || t.start.elapsed() >= deadline {
            break;
        }
    }
    t.shutdown();
    t.report.elapsed = t.start.elapsed();
    t.report.peak_queued_bytes = t.queued.peak.load(Ordering::SeqCst);
    t.report.peak_queued_connections = t.accepted.peak.load(Ordering::SeqCst);
    Ok(t.report)
}

fn spawn_listener(
    listener: TcpListener,
    tx: Sender<Event>,
    may_accept: Receiver<()>,
    accepted: Arc<Queued>,
    stop: Arc<AtomicBool>,
) -> io::Result<()> {
    listener.set_nonblocking(true)?;
    thread::spawn(move || {
        // One connection at a time: the others wait in the system's backlog.
        let mut allowed = false;
        while !stop.load(Ordering::Relaxed) {
            if !allowed && may_accept.recv().is_err() {
                return;
            }
            allowed = true;
            match listener.accept() {
                Ok((stream, _)) => {
                    allowed = false;
                    accepted.add(1);
                    if tx.send(Event::Incoming(stream)).is_err() {
                        return;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(2)),
                Err(_) => thread::sleep(Duration::from_millis(2)),
            }
        }
    });
    Ok(())
}

impl Transport<'_> {
    fn now(&self) -> u64 {
        (self.start.elapsed().as_nanos() / self.cfg.time_unit.as_nanos().max(1)) as u64
    }

    fn wait_time(&self) -> Duration {
        let housekeeping = Duration::from_millis(20);
        match self.party.next_deadline() {
            Some(at) => {
                let now = self.now();
                let units = at.saturating_sub(now) as u32;
                (self.cfg.time_unit * units).min(housekeeping)
            }
            None => housekeeping,
        }
    }

    /// Dials the peers that have no connection, and closes the connections
    /// that proved nothing in time.
    fn housekeeping(&mut self) {
        let me = self.party.index();
        for j in me + 1..self.cfg.addrs.len() {
            let recent = self.last_dial[j].is_some_and(|at| at.elapsed() < self.cfg.redial_after);
            if self.dialed[j].is_none() && !self.dialing[j] && !recent {
                self.dialing[j] = true;
                self.last_dial[j] = Some(Instant::now());
                let (addr, tx) = (self.cfg.addrs[j], self.events.clone());
                thread::spawn(move || {
                    let event = match TcpStream::connect_timeout(&addr, Duration::from_secs(1)) {
                        Ok(s) => Event::Dialed(j, s),
                        Err(_) => Event::DialFailed(j),
                    };
                    let _ = tx.send(event);
                });
            }
        }
        let timeout = self.cfg.auth_timeout;
        let stale: Vec<u64> = self
            .conns
            .iter()
            .filter(|(_, c)| !c.authenticated && c.opened.elapsed() > timeout)
            .map(|(&id, _)| id)
            .collect();
        for id in stale {
            self.report.connections_dropped += 1;
            self.close(id);
        }
    }

    fn handle(&mut self, event: Event) {
        match event {
            Event::Incoming(stream) => {
                self.report.connections_accepted += 1;
                self.accepted.remove(1);
                let _ = self.accept_next.try_send(());
                let ip = stream.peer_addr().ok().map(|a| a.ip().to_canonical());
                // Only the parties with a lower index dial this one (change 27).
                if !self.may_dial_me(ip) {
                    self.report.connections_refused += 1;
                    self.report.refused_address += 1;
                    let _ = stream.shutdown(Shutdown::Both);
                    return;
                }
                // Room among the connections that have shown nothing yet: the
                // oldest waiting one goes, not the newcomer (change 27).
                if self.waiting(|c| c.ip == ip) >= self.cfg.max_waiting_per_ip {
                    self.evict_oldest(|c| c.ip == ip);
                }
                if self.waiting(|_| true) >= self.cfg.max_pending_total {
                    // Full: the address that holds most waiting connections
                    // gives up its oldest, so a few addresses that flood
                    // never push out those of the others.
                    let mut count: HashMap<Option<IpAddr>, usize> = HashMap::new();
                    for c in self.conns.values().filter(|c| c.incoming && !c.authenticated && !c.vouched) {
                        *count.entry(c.ip).or_default() += 1;
                    }
                    let most = count.values().copied().max().unwrap_or(0);
                    self.evict_oldest(|c| count.get(&c.ip) == Some(&most));
                }
                let id = self.open(stream, None);
                if let Some(c) = self.conns.get_mut(&id) {
                    c.ip = ip;
                }
            }
            Event::Claim(id, claim) => {
                let me = self.party.index();
                let from_ip = self.conns.get(&id).and_then(|c| c.ip);
                let ok = claim.filter(|&j| j < me).filter(|&j| {
                    let installed = self.cfg.addrs[j].ip().to_canonical();
                    !self.cfg.check_source_ip || installed.is_unspecified() || from_ip == Some(installed)
                });
                // The reader goes on to the first packet by itself: it decides
                // whether the connection stays ([`Transport::packet`]).
                match (ok, self.conns.get_mut(&id)) {
                    (Some(j), Some(c)) => c.peer = Some(j),
                    // Already closed (pushed out while it said nothing).
                    (_, None) => {}
                    (None, Some(_)) => {
                        self.report.connections_refused += 1;
                        self.close(id);
                    }
                }
            }
            Event::Dialed(j, stream) => {
                self.dialing[j] = false;
                if self.dialed[j].is_some() {
                    let _ = stream.shutdown(Shutdown::Both);
                    return;
                }
                let id = self.open(stream, Some(j));
                self.dialed[j] = Some(id);
                // Greet if a greeting is under way (no channel yet, or the peer
                // did not answer on it), and prove who we are (channel). The
                // Hello goes first (change 27): the first packet must vouch for
                // us, and a Ping on a channel the peer lost would not.
                if let Some(hello) = self.party.pending_hello(j) {
                    self.write(id, hello);
                }
                if let Some(ping) = self.party.ping(j) {
                    self.write(id, ping);
                }
            }
            Event::DialFailed(j) => self.dialing[j] = false,
            Event::Packet(id, bytes) => {
                self.queued.remove(bytes.len());
                self.packet(id, bytes);
                self.read_next(id);
            }
            Event::Closed(id) => self.close(id),
        }
    }

    /// Incoming connections that match `which` and have not vouched for
    /// anybody yet (most have not sent their first packet).
    fn waiting(&self, which: impl Fn(&Conn) -> bool) -> usize {
        self.conns.values().filter(|c| c.incoming && !c.authenticated && !c.vouched && which(c)).count()
    }

    /// Closes the oldest waiting connection that matches `which`.
    fn evict_oldest(&mut self, which: impl Fn(&Conn) -> bool) {
        let oldest = self
            .conns
            .iter()
            .filter(|(_, c)| c.incoming && !c.authenticated && !c.vouched && which(c))
            .min_by_key(|(id, c)| (c.opened, **id))
            .map(|(&id, _)| id);
        if let Some(id) = oldest {
            self.report.evicted += 1;
            self.close(id);
        }
    }

    /// Whether a connection from `ip` may be a party that dials this one:
    /// one with a lower index, at its installed address (change 27).
    fn may_dial_me(&self, ip: Option<IpAddr>) -> bool {
        if !self.cfg.check_source_ip {
            return true;
        }
        let me = self.party.index();
        let mut installed = self.cfg.addrs[..me].iter().map(|a| a.ip().to_canonical());
        installed.any(|x| x.is_unspecified() || Some(x) == ip)
    }

    /// Lets the reader of a connection read one more packet. How long it
    /// may be depends on whether the connection has proved whose it is.
    fn read_next(&self, id: u64) {
        if let Some(c) = self.conns.get(&id) {
            let max = if c.authenticated { self.cfg.max_packet } else { MAX_GREETING_BYTES.min(self.cfg.max_packet) };
            // There is room: the reader has used up the one before.
            let _ = c.credit.try_send(max);
        }
    }

    /// Registers a connection and starts its reader and writer.
    fn open(&mut self, stream: TcpStream, dialed_to: Option<usize>) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        let (wtx, wrx) = mpsc::sync_channel::<Vec<u8>>(self.cfg.write_queue);
        let (credit, credits) = mpsc::sync_channel::<usize>(1);
        let me = self.party.index();
        // On Windows an accepted socket inherits the non-blocking mode of
        // the listener; the reader and the writer need blocking calls.
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_nodelay(true);
        if let (Ok(r), Ok(w)) = (stream.try_clone(), stream.try_clone()) {
            spawn_reader(
                id,
                r,
                dialed_to.is_none().then_some(MAX_GREETING_BYTES.min(self.cfg.max_packet)),
                self.cfg.preamble_timeout,
                credits,
                Arc::clone(&self.queued),
                self.events.clone(),
            );
            spawn_writer(id, w, dialed_to.map(|_| preamble(me)), wrx, self.events.clone());
        }
        self.conns.insert(
            id,
            Conn {
                peer: dialed_to,
                incoming: dialed_to.is_none(),
                ip: None,
                vouched: false,
                authenticated: false,
                opened: Instant::now(),
                writer: wtx,
                credit,
                stream,
            },
        );
        self.report.peak_connections = self.report.peak_connections.max(self.conns.len());
        // An incoming connection says who it is and sends its first packet
        // before it gets a credit.
        if dialed_to.is_some() {
            self.read_next(id);
        }
        id
    }

    fn close(&mut self, id: u64) {
        let Some(c) = self.conns.remove(&id) else { return };
        let _ = c.stream.shutdown(Shutdown::Both);
        if let Some(j) = c.peer {
            if self.active[j] == Some(id) {
                self.active[j] = None;
            }
            if self.dialed[j] == Some(id) {
                self.dialed[j] = None;
            }
        }
    }

    fn write(&mut self, id: u64, bytes: Vec<u8>) {
        let Some(c) = self.conns.get(&id) else { return };
        let len = bytes.len() as u64 + 4;
        match c.writer.try_send(bytes) {
            Ok(()) => {
                self.report.bytes_sent += len;
                self.report.packets_sent += 1;
            }
            // A peer that does not read: cut it off rather than pile up memory.
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                self.report.connections_dropped += 1;
                self.close(id);
            }
        }
    }

    fn packet(&mut self, id: u64, bytes: Vec<u8>) {
        let Some(peer) = self.conns.get(&id).and_then(|c| c.peer) else {
            // No valid claim yet: nothing can come before the preamble.
            return;
        };
        self.report.bytes_received += bytes.len() as u64 + 4;
        self.report.packets_received += 1;
        let now = self.now();
        let first = self.conns.get(&id).is_some_and(|c| c.incoming && !c.authenticated && !c.vouched);
        let Delivery { authentic, vouched, out } = self.party.on_packet(peer, &bytes, now);
        if first {
            if !vouched {
                // A new connection that proves nothing with its first packet
                // (change 27): a forged Hello, junk, a Ping nobody can open.
                self.report.connections_refused += 1;
                self.report.refused_first_packet += 1;
                self.close(id);
                return;
            }
            if let Some(c) = self.conns.get_mut(&id) {
                c.vouched = true;
            }
            // At most `max_pending_per_peer` unfinished vouched connections
            // per peer (a copy of a tagged Hello is vouched too). The oldest
            // go, by when they were accepted: the readers of two connections
            // may deliver their first packets in any order, so it may be
            // this one. An authentic one is no unfinished greeting.
            if !authentic {
                let mut pending: Vec<(Instant, u64)> = self
                    .conns
                    .iter()
                    .filter(|(_, c)| c.incoming && c.vouched && !c.authenticated && c.peer == Some(peer))
                    .map(|(&k, c)| (c.opened, k))
                    .collect();
                pending.sort();
                while pending.len() > self.cfg.max_pending_per_peer.max(1) {
                    let (_, k) = pending.remove(0);
                    self.report.evicted += 1;
                    self.close(k);
                }
                if !self.conns.contains_key(&id) {
                    self.route_all(out.into_iter().filter(|o| o.route != Route::Reply).collect());
                    return;
                }
            }
        }
        // Of two authentic connections of the peer, the one accepted last is
        // kept, whichever reader delivered first: an older one that proves
        // itself later is stale (the peer has moved on to the newer one).
        let age = |k: u64| self.conns.get(&k).map(|c| (c.opened, k));
        let stale = authentic && self.active[peer].is_some_and(|cur| cur != id && age(cur) > age(id));
        if stale {
            self.close(id);
            self.route_all(out.into_iter().filter(|o| o.route != Route::Reply).collect());
            return;
        }
        let newly = authentic && self.active[peer] != Some(id);
        if newly {
            // This connection is the peer's from now on.
            if let Some(old) = self.active[peer].replace(id) {
                self.close(old);
            }
            if let Some(c) = self.conns.get_mut(&id) {
                c.authenticated = true;
            }
        }
        for o in out {
            match o.route {
                Route::Reply => self.write(id, o.bytes),
                // Everything sealed for the peer goes out below, with resend.
                Route::Active if newly && o.to == peer => {}
                _ => self.route(o),
            }
        }
        if newly {
            if let Some(ping) = self.party.ping(peer) {
                self.write(id, ping);
            }
            for b in self.party.resend_on_new_connection(peer, now) {
                self.write(id, b);
            }
        }
    }

    fn route_all(&mut self, out: Vec<Outgoing>) {
        for o in out {
            self.route(o);
        }
    }

    fn route(&mut self, o: Outgoing) {
        let target = match o.route {
            Route::Active | Route::Reply => self.active[o.to],
            Route::Dialed => self.dialed[o.to],
        };
        match target {
            Some(id) => self.write(id, o.bytes),
            None => self.report.deferred += 1,
        }
    }

    fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let ids: Vec<u64> = self.conns.keys().copied().collect();
        for id in ids {
            self.close(id);
        }
    }
}

/// `incoming`: for an accepted connection, the most its first packet may
/// measure. It reads the preamble and then the first packet without
/// waiting for a credit (change 27): that packet decides whether the
/// connection stays, and it should be checked as soon as it arrives.
fn spawn_reader(
    id: u64,
    mut r: TcpStream,
    incoming: Option<usize>,
    preamble_timeout: Duration,
    credits: Receiver<usize>,
    queued: Arc<Queued>,
    tx: Sender<Event>,
) {
    thread::spawn(move || {
        if let Some(first_max) = incoming {
            let _ = r.set_read_timeout(Some(preamble_timeout));
            let claim = read_preamble(&mut r).ok();
            let failed = claim.is_none();
            if tx.send(Event::Claim(id, claim)).is_err() || failed {
                return;
            }
            match read_frame(&mut r, first_max) {
                Ok(bytes) => {
                    queued.add(bytes.len());
                    if tx.send(Event::Packet(id, bytes)).is_err() {
                        return;
                    }
                }
                Err(_) => {
                    let _ = tx.send(Event::Closed(id));
                    return;
                }
            }
            let _ = r.set_read_timeout(None);
        }
        // One packet per credit; no more credits when the boss closes it.
        for max in credits {
            match read_frame(&mut r, max) {
                Ok(bytes) => {
                    queued.add(bytes.len());
                    if tx.send(Event::Packet(id, bytes)).is_err() {
                        return;
                    }
                }
                Err(_) => {
                    let _ = tx.send(Event::Closed(id));
                    return;
                }
            }
        }
    });
}

fn spawn_writer(id: u64, mut w: TcpStream, preamble: Option<[u8; 6]>, rx: Receiver<Vec<u8>>, tx: Sender<Event>) {
    thread::spawn(move || {
        if let Some(p) = preamble
            && w.write_all(&p).is_err()
        {
            let _ = tx.send(Event::Closed(id));
            return;
        }
        for bytes in rx {
            if write_frame(&mut w, &bytes).is_err() {
                let _ = tx.send(Event::Closed(id));
                return;
            }
        }
    });
}

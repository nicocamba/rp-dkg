//! Entry point NET-CONN: TCP connections to a running node (real sockets
//! on 127.0.0.1). The node under attack is P_2 (index 1), so that a claim
//! of being P_1 (index 0) is a valid one, as an impostor would make it.

use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::common::NetSetup::{
    Channels, N, Outcome, T, Together, Wire, hello_as, listeners, no_channels, pair_keys, party, party_in_dkg,
    public_keys, run_cluster,
};
use dkg_avss::net::tcp::{self, RunReport, TcpConfig, preamble, read_frame, write_frame};
use dkg_avss::net::{MAX_GREETING_BYTES, MAX_PACKET_BYTES, Packet, Party};

/// P_2 running alone (nobody else is up), until the test stops it. Its
/// timeouts are long (a minute) so that only what the test checks closes a
/// connection; `edit` may change them, or the address installed for P_1.
struct Lone {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    /// Packets the node has read and refused as no packet at all.
    junk_read: Arc<AtomicUsize>,
    handle: thread::JoinHandle<RunReport>,
}

impl Lone {
    fn stop(self) -> RunReport {
        self.stop.store(true, Ordering::Relaxed);
        self.handle.join().unwrap()
    }

    /// Waits until the node has handled `count` junk packets.
    fn wait_junk(&self, count: usize) {
        let start = Instant::now();
        while self.junk_read.load(Ordering::Relaxed) < count {
            assert!(start.elapsed() < PATIENCE, "the node stopped reading");
            thread::sleep(Duration::from_millis(5));
        }
    }
}

/// How long a test waits for something that has to happen. It ends as soon
/// as it does; a busy computer may take seconds to run a new thread.
const PATIENCE: Duration = Duration::from_secs(30);
/// How long it looks for something that must not happen.
const WINDOW: Duration = Duration::from_millis(500);

fn lone_node(edit: impl FnOnce(&mut TcpConfig)) -> Lone {
    slow_node(Duration::ZERO, edit)
}

/// The same node on a slow computer: it takes `pause` more per event.
fn slow_node(pause: Duration, edit: impl FnOnce(&mut TcpConfig)) -> Lone {
    node_as(1, pause, edit)
}

/// Party `me` running alone.
fn node_as(me: usize, pause: Duration, edit: impl FnOnce(&mut TcpConfig)) -> Lone {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    // Everyone else at addresses where nobody listens.
    let mut addrs: Vec<SocketAddr> = (0..N).map(|_| "127.0.0.1:9".parse().unwrap()).collect();
    addrs[me] = addr;
    let mut cfg = TcpConfig::new(addrs);
    cfg.auth_timeout = Duration::from_secs(60);
    cfg.preamble_timeout = Duration::from_secs(60);
    edit(&mut cfg);
    let keys = public_keys(N);
    let stop = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&stop);
    let junk_read = Arc::new(AtomicUsize::new(0));
    let junk = Arc::clone(&junk_read);
    let (up_tx, up) = std::sync::mpsc::channel();
    let handle = thread::spawn(move || {
        let mut p = party(me, &keys);
        let done = move |p: &Party| {
            junk.store(p.refused().malformed_packet, Ordering::Relaxed);
            let _ = up_tx.send(());
            thread::sleep(pause);
            flag.load(Ordering::Relaxed)
        };
        tcp::run(&mut p, listener, cfg, done, Duration::ZERO, Duration::from_secs(60)).unwrap()
    });
    // The times of the test count from when the node is running: on a busy
    // computer its start (15 greetings) may take seconds.
    up.recv().unwrap();
    Lone { addr, stop, junk_read, handle }
}

/// A connection that claims to be P_`claim + 1`.
fn connect_as(addr: SocketAddr, claim: usize) -> TcpStream {
    let mut s = TcpStream::connect(addr).unwrap();
    s.write_all(&preamble(claim)).unwrap();
    s
}

/// A connection from the local address `from` (127.0.0.2, say: an address
/// installed for nobody), which the standard library cannot choose.
fn connect_from(from: &str, addr: SocketAddr) -> std::io::Result<TcpStream> {
    use socket2::{Domain, Socket, Type};
    let s = Socket::new(Domain::IPV4, Type::STREAM, None)?;
    s.bind(&format!("{from}:0").parse::<SocketAddr>().unwrap().into())?;
    s.connect(&addr.into())?;
    Ok(s.into())
}

/// How many of `conns` the node closes, all watched at once: it waits until
/// `expected` are closed, and then a little more in case there are others.
fn closed(conns: &[&TcpStream], expected: usize) -> usize {
    for c in conns {
        c.set_nonblocking(true).unwrap();
    }
    let mut shut = vec![false; conns.len()];
    let mut end = Instant::now() + if expected == 0 { WINDOW } else { PATIENCE };
    let mut reached = expected == 0;
    while Instant::now() < end {
        for (k, c) in conns.iter().enumerate() {
            if !shut[k] {
                // Large reads: what the node sent (an Answer) does not hide the end.
                let mut b = [0u8; 1 << 16];
                shut[k] = match (&mut &**c).read(&mut b) {
                    Ok(0) => true,
                    Ok(_) => false,
                    Err(e) => e.kind() != ErrorKind::WouldBlock,
                };
            }
        }
        if !reached && shut.iter().filter(|&&x| x).count() >= expected {
            reached = true;
            end = Instant::now() + WINDOW;
        }
        thread::sleep(Duration::from_millis(10));
    }
    shut.iter().filter(|&&x| x).count()
}

/// A corrupt participant: the test itself is P_1, with its true key, and
/// greets the node at `addr` (P_2). Gives its party and the proven connection.
fn corrupt_p1(addr: SocketAddr) -> (Party, TcpStream) {
    let mut p1 = party(0, &public_keys(N));
    let first = p1.start(0).unwrap();
    let hello = first.into_iter().find(|o| o.to == 1).unwrap();
    let mut s = connect_as(addr, 0);
    s.set_read_timeout(Some(PATIENCE)).unwrap();
    write_frame(&mut s, &hello.bytes).unwrap();
    while !p1.is_confirmed(1) {
        let b = read_frame(&mut s, 1 << 20).unwrap();
        for o in p1.on_packet(1, &b, 0).out.into_iter().filter(|o| o.to == 1) {
            write_frame(&mut s, &o.bytes).unwrap();
        }
    }
    (p1, s)
}

/// Writes `frame` again and again, reading nothing, until the connection is
/// closed. Returns how many went out (TCP pushes back when nobody reads).
fn blast(mut s: TcpStream, frame: Vec<u8>) -> thread::JoinHandle<usize> {
    thread::spawn(move || {
        let mut sent = 0;
        while write_frame(&mut s, &frame).is_ok() {
            sent += 1;
        }
        sent
    })
}

/// A Hello of a stranger claiming P_1: no valid tag.
fn forged_hello() -> Vec<u8> {
    hello_as(0, 1, None).1
}

/// A Hello tagged with the pair key of P_1 and P_2 (stolen), made with
/// another key than P_1's: P_2 answers it, nobody can finish it.
fn tagged_hello() -> Vec<u8> {
    hello_as(0, 1, Some(&pair_keys(0))).1
}

/// Covers: NET-CONN.OMIT.
#[test]
fn a_connection_that_proves_nothing_is_closed() {
    // It says who it is and nothing else: closed after the authentication time.
    let node = lone_node(|cfg| cfg.auth_timeout = Duration::from_millis(600));
    let silent = connect_as(node.addr, 0);
    let start = Instant::now();
    assert_eq!(closed(&[&silent], 1), 1);
    assert!(start.elapsed() >= Duration::from_millis(600), "not before");
    assert_eq!(node.stop().connections_dropped, 1);
    // No preamble at all: closed after the preamble time.
    let node = lone_node(|cfg| cfg.preamble_timeout = Duration::from_millis(300));
    let mute = TcpStream::connect(node.addr).unwrap();
    assert_eq!(closed(&[&mute], 1), 1);
    assert_eq!(node.stop().connections_refused, 1);
}

/// Covers: NET-CONN.ORDER.
#[test]
fn the_oldest_unfinished_greeting_goes_whichever_hello_comes_first() {
    // Three connections of P_1, accepted in this order, whose tagged Hellos
    // come in the reverse order: the readers of two connections may deliver
    // in any order. The one accepted first goes, not the last one heard.
    let node = lone_node(|_| {});
    let mut conns: Vec<TcpStream> = (0..3)
        .map(|_| {
            let s = connect_as(node.addr, 0);
            thread::sleep(Duration::from_millis(100));
            s
        })
        .collect();
    for s in conns.iter_mut().rev() {
        write_frame(s, &tagged_hello()).unwrap();
        thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(closed(&[&conns[0]], 1), 1, "the one accepted first is closed");
    assert_eq!(closed(&[&conns[1], &conns[2]], 0), 0, "the two accepted last stay");
    let report = node.stop();
    assert_eq!((report.evicted, report.connections_refused), (1, 0));
}

/// Covers: NET-CONN.ORDER.
#[test]
fn an_older_connection_that_proves_itself_later_does_not_replace_the_newer() {
    // P_1 has two connections open; the newer proves itself first, then the
    // older does: the older is stale and closed, the newer stays P_1's.
    let node = lone_node(|_| {});
    let (mut p1, s) = corrupt_p1(node.addr);
    drop(s);
    let mut old = connect_as(node.addr, 0);
    thread::sleep(Duration::from_millis(100));
    let mut new = connect_as(node.addr, 0);
    thread::sleep(Duration::from_millis(100));
    write_frame(&mut new, &p1.ping(1).unwrap()).unwrap();
    new.set_read_timeout(Some(PATIENCE)).unwrap();
    read_frame(&mut new, 1 << 20).expect("P_2 answers the newer connection");
    write_frame(&mut old, &p1.ping(1).unwrap()).unwrap();
    assert_eq!(closed(&[&old], 1), 1, "the older connection is closed");
    assert_eq!(closed(&[&new], 0), 0, "the newer one stays");
    node.stop();
}

/// Covers: NET-CONN.DUP.
#[test]
fn only_two_unfinished_greetings_per_party_and_the_newest_stays() {
    // Three connections of P_1 whose Hellos carry a valid tag (a corrupt P_1
    // or a stolen pair key), none finished: the oldest is closed.
    let node = lone_node(|_| {});
    let conns: Vec<TcpStream> = (0..3)
        .map(|_| {
            let mut s = connect_as(node.addr, 0);
            write_frame(&mut s, &tagged_hello()).unwrap();
            thread::sleep(Duration::from_millis(100));
            s
        })
        .collect();
    assert_eq!(closed(&[&conns[0]], 1), 1, "the oldest is closed");
    assert_eq!(closed(&[&conns[1], &conns[2]], 0), 0, "the two newest stay");
    let report = node.stop();
    assert_eq!((report.evicted, report.connections_refused), (1, 0), "{report:?}");
}

/// Covers: NET-CONN.FORGE, NET-CONN.SPOOF.
#[test]
fn a_first_packet_that_proves_nothing_closes_the_connection() {
    // Change 27: a new connection must vouch for the party it claims with
    // its first packet. A Hello without the pair key, junk, a Ping or a
    // sealed message nobody can open: closed at once, before any HQC work.
    let node = lone_node(|_| {});
    let mut w = Wire::start();
    w.run();
    let ping = w.parties[0].ping(1).unwrap();
    let sealed = w.parties[0].seal_raw(1, Some(0), &[7; 40]).unwrap();
    let firsts = [forged_hello(), vec![0xee; 300], ping, sealed];
    let conns: Vec<TcpStream> = firsts
        .iter()
        .map(|f| {
            let mut s = connect_as(node.addr, 0);
            write_frame(&mut s, f).unwrap();
            s
        })
        .collect();
    assert_eq!(closed(&conns.iter().collect::<Vec<_>>(), 4), 4);
    let report = node.stop();
    assert_eq!((report.refused_first_packet, report.connections_refused), (4, 4), "{report:?}");
}

/// Covers: NET-CONN.FORGE.
#[test]
fn a_bad_preamble_or_an_impossible_claim_is_refused() {
    let node = lone_node(|_| {});
    let mut bad_magic = TcpStream::connect(node.addr).unwrap();
    bad_magic.write_all(b"HTTP/1").unwrap();
    // P_6 cannot dial P_2 (the lower index dials), P_2 is not a peer of
    // itself, and there is no P_1000.
    let claims: Vec<TcpStream> = [5, 1, 999].iter().map(|&c| connect_as(node.addr, c)).collect();
    let mut all = vec![&bad_magic];
    all.extend(claims.iter());
    assert_eq!(closed(&all, 4), 4);
    assert_eq!(node.stop().connections_refused, 4);
}

/// Covers: NET-CONN.SPOOF.
#[test]
fn a_connection_claiming_a_party_gets_no_protocol_message() {
    let node = lone_node(|_| {});
    let mut s = connect_as(node.addr, 0);
    write_frame(&mut s, &tagged_hello()).unwrap();
    s.set_read_timeout(Some(PATIENCE)).unwrap();
    // With a stolen pair key it gets an Answer (the node cannot know yet
    // whose key made the Hello), and nothing sealed.
    let first = read_frame(&mut s, 1 << 20).unwrap();
    assert_eq!(first[0], 2, "an Answer");
    write_frame(&mut s, &Packet::Finish(dkg_avss::channel::Finish { confirm: [1; 16] }).to_bytes()).unwrap();
    s.set_read_timeout(Some(WINDOW)).unwrap();
    if let Ok(b) = read_frame(&mut s, 1 << 20) {
        panic!("the impostor received a packet of type {}", b[0]);
    }
    node.stop();
}

/// Covers: NET-CONN.SPOOF.
#[test]
fn a_claim_from_another_address_than_the_installed_one_is_refused() {
    // P_1 is installed at 127.0.0.2; a claim of P_1 from 127.0.0.1 is refused
    // at once, before any HQC work. Since change 27 already when it
    // connects: 127.0.0.1 is the address of no party that dials P_2.
    let node = lone_node(|cfg| cfg.addrs[0] = "127.0.0.2:9".parse().unwrap());
    let s = connect_as(node.addr, 0);
    assert_eq!(closed(&[&s], 1), 1);
    let report = node.stop();
    assert_eq!((report.connections_refused, report.refused_address), (1, 1), "{report:?}");
}

/// Covers: NET-CONN.SPOOF.
#[test]
fn only_the_addresses_of_the_parties_that_dial_may_connect() {
    // P_2 is dialed only by P_1 (installed at 127.0.0.1). A connection from
    // 127.0.0.2 is closed as it comes, with no thread and no slot. If an
    // installed address is unspecified (0.0.0.0) the filter cannot work.
    let node = lone_node(|_| {});
    let mut strangers = Vec::new();
    for _ in 0..5 {
        strangers.push(connect_from("127.0.0.2", node.addr).expect("Windows and Linux route all of 127/8"));
    }
    assert_eq!(closed(&strangers.iter().collect::<Vec<_>>(), 5), 5);
    let report = node.stop();
    assert_eq!((report.refused_address, report.connections_refused), (5, 5), "{report:?}");
    let open = lone_node(|cfg| cfg.addrs[0] = "0.0.0.0:9".parse().unwrap());
    let s = connect_from("127.0.0.2", open.addr).unwrap();
    assert_eq!(closed(&[&s], 0), 0, "unspecified: no filter (doc 05, N17)");
    assert_eq!(open.stop().refused_address, 0);
}

/// Covers: NET-CONN.SPOOF.
#[test]
fn an_ipv4_party_reaching_an_ipv6_socket_is_still_recognised() {
    // A node that listens on IPv6 sees an IPv4 peer as ::ffff:a.b.c.d; the
    // filter compares canonical addresses, so P_1 installed at 127.0.0.1
    // still gets in. (Checked on the address itself: the test cannot build
    // a dual-stack socket portably.)
    let mapped: std::net::IpAddr = "::ffff:127.0.0.1".parse().unwrap();
    assert_eq!(mapped.to_canonical(), "127.0.0.1".parse::<std::net::IpAddr>().unwrap());
}

/// Covers: NET-CONN.MALF.
#[test]
fn a_frame_length_out_of_range_closes_the_connection() {
    let node = lone_node(|_| {});
    let mut zero = connect_as(node.addr, 0);
    zero.write_all(&0u32.to_be_bytes()).unwrap();
    let mut huge = connect_as(node.addr, 0);
    huge.write_all(&u32::MAX.to_be_bytes()).unwrap();
    assert_eq!(closed(&[&zero, &huge], 2), 2, "0 and 4 GiB: closed, nothing allocated");
    // The node is still there: a new connection still gets its Answer.
    let mut s = connect_as(node.addr, 0);
    write_frame(&mut s, &tagged_hello()).unwrap();
    s.set_read_timeout(Some(PATIENCE)).unwrap();
    assert_eq!(read_frame(&mut s, 1 << 20).unwrap()[0], 2);
    node.stop();
}

/// Covers: NET-CONN.FLOOD.
#[test]
fn connections_beyond_the_limit_push_out_the_oldest() {
    // Change 27: at most 8 connections per address may wait for their first
    // packet; each new one closes the oldest of its address (the one that
    // had most time to send it), so the newest, an honest dial, gets in.
    let node = lone_node(|_| {});
    let per_ip = TcpConfig::new(vec![node.addr; N]).max_waiting_per_ip;
    let total = 2 * N + 4;
    let conns: Vec<TcpStream> = (0..total).map(|_| TcpStream::connect(node.addr).unwrap()).collect();
    let refs: Vec<&TcpStream> = conns.iter().collect();
    assert_eq!(closed(&refs, total - per_ip), total - per_ip);
    assert_eq!(closed(&refs[total - per_ip..], 0), 0, "the newest stay");
    let report = node.stop();
    assert_eq!((report.evicted, report.connections_refused), ((total - per_ip) as u64, 0), "{report:?}");
}

/// Covers: NET-CONN.FLOOD.
#[test]
fn a_flood_from_one_address_does_not_push_out_a_connection_from_another() {
    // P_3 is dialed by P_1 (127.0.0.1) and P_2 (127.0.0.2). With room for 10
    // waiting connections (and no limit per address), a flood from P_2's
    // address fills it; P_1's connection, which has waited longer than all
    // of them, is not the one pushed out: the address with most gives up.
    let node = node_as(2, Duration::ZERO, |c| {
        c.addrs[1] = "127.0.0.2:9".parse().unwrap();
        c.max_pending_total = 10;
        c.max_waiting_per_ip = 100;
    });
    let honest = connect_as(node.addr, 0);
    thread::sleep(Duration::from_millis(200));
    let flood: Vec<TcpStream> = (0..50).map(|_| connect_from("127.0.0.2", node.addr).unwrap()).collect();
    assert_eq!(closed(&flood.iter().collect::<Vec<_>>(), 41), 41);
    assert_eq!(closed(&[&honest], 0), 0, "P_1's connection stays");
    let report = node.stop();
    assert_eq!((report.evicted, report.refused_address), (41, 0), "{report:?}");
}

/// Covers: NET-CONN.FLOOD.
#[test]
fn a_burst_of_connections_waits_outside_the_node() {
    // 60 connections at once on a node that takes 5 ms per event: it takes
    // them one at a time, the rest stays in the system's queue.
    let node = slow_node(Duration::from_millis(5), |_| {});
    let per_ip = TcpConfig::new(vec![node.addr; N]).max_waiting_per_ip;
    let conns: Vec<TcpStream> = (0..60).map(|_| TcpStream::connect(node.addr).unwrap()).collect();
    assert_eq!(closed(&conns.iter().collect::<Vec<_>>(), 60 - per_ip), 60 - per_ip);
    let report = node.stop();
    assert_eq!((report.connections_accepted, report.peak_queued_connections), (60, 1), "{report:?}");
}

/// Covers: NET-CONN.FLOOD.
#[test]
fn strangers_that_never_stop_sending_do_not_fill_the_memory() {
    // A node that takes 5 ms per event, and strangers that send packets of
    // 8 KB as fast as they can. The first one of each connection is junk:
    // the connection is closed after it (change 27). Waiting for it, at
    // most one packet per connection; the rest stays with the strangers.
    let node = slow_node(Duration::from_millis(5), |_| {});
    let mut sent = 0;
    for round in 1..=20 {
        let conns: Vec<_> = (0..2).map(|_| connect_as(node.addr, 0)).collect();
        let blasts: Vec<_> = conns.into_iter().map(|c| blast(c, vec![0xee; 8000])).collect();
        node.wait_junk(2 * round);
        sent += blasts.into_iter().map(|b| b.join().unwrap()).sum::<usize>();
    }
    let report = node.stop();
    assert!(sent >= 40);
    assert_eq!(report.refused_first_packet, 40, "{report:?}");
    assert!(report.peak_queued_bytes >= 8000 && report.peak_queued_bytes <= 2 * 8000, "{report:?}");
}

/// Covers: NET-CONN.FLOOD.
#[test]
fn a_corrupt_participant_that_never_stops_sending_does_not_fill_the_memory() {
    // The same from a participant with a proven connection, which may send
    // up to 1 MiB per packet.
    let node = slow_node(Duration::from_millis(5), |_| {});
    let (_, s) = corrupt_p1(node.addr);
    let sending = blast(s, vec![0xee; MAX_PACKET_BYTES]);
    node.wait_junk(20);
    let report = node.stop();
    assert!(sending.join().unwrap() >= 20);
    assert!(report.peak_queued_bytes >= MAX_PACKET_BYTES, "a proven connection may send large packets");
    assert!(report.peak_queued_bytes <= MAX_PACKET_BYTES + MAX_GREETING_BYTES, "{report:?}");
}

/// Covers: NET-CONN.MALF.
#[test]
fn an_unproven_connection_cannot_send_more_than_a_greeting() {
    let node = lone_node(|_| {});
    let announce = |len: usize| {
        let mut s = connect_as(node.addr, 0);
        s.write_all(&(len as u32).to_be_bytes()).unwrap();
        s
    };
    let (fits, too_long) = (announce(MAX_GREETING_BYTES), announce(MAX_GREETING_BYTES + 1));
    assert_eq!(closed(&[&too_long], 1), 1, "closed on its length alone");
    assert_eq!(closed(&[&fits], 0), 0, "an Answer fits");
    node.stop();
}

/// Covers: NET-CONN.FLOOD.
#[test]
fn the_dkg_ends_while_a_corrupt_participant_floods() {
    // P_1 is corrupt: it greets P_2 and then only floods it.
    let (ls, addrs) = listeners();
    let target = addrs[1];
    let ls = ls.into_iter().enumerate().map(|(i, l)| (i != 0).then_some(l)).collect();
    let flood = thread::spawn(move || {
        let (_, s) = corrupt_p1(target);
        blast(s, vec![0xee; MAX_PACKET_BYTES]).join().unwrap()
    });
    let hit = |p: &Party| p.index() != 1 || p.refused().malformed_packet > 0;
    let out = run_cluster(ls, addrs, hit);
    let q = out[1].as_ref().unwrap().agreed.clone().expect("P_2 decided");
    for (i, o) in out.iter().enumerate().skip(1) {
        let o = o.as_ref().unwrap();
        assert_eq!(o.agreed.as_ref(), Some(&q), "P_{}", i + 1);
        assert!(o.share.is_some(), "P_{} has its share", i + 1);
    }
    let p2 = out[1].as_ref().unwrap();
    assert!(p2.refused.malformed_packet > 0, "the flood reached P_2");
    // One packet per connection: 1 MiB from P_1, protocol messages from the rest.
    assert!(p2.report.peak_queued_bytes < 2 * MAX_PACKET_BYTES, "{:?}", p2.report);
    assert!(flood.join().unwrap() > 0);
}

/// A proxy for the connection of P_1 to P_2 that cuts the first connection
/// after `cut_after` bytes from P_1. Returns its address and how many
/// connections went through it.
fn cutting_proxy(target: SocketAddr, cut_after: usize) -> (SocketAddr, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let c = Arc::clone(&count);
    thread::spawn(move || {
        for client in l.incoming().flatten() {
            let first = c.fetch_add(1, Ordering::SeqCst) == 0;
            let Ok(server) = TcpStream::connect(target) else { continue };
            let (mut c_in, mut s_out) = (client.try_clone().unwrap(), server.try_clone().unwrap());
            let (mut s_in, mut c_out) = (server, client);
            thread::spawn(move || {
                let (mut buf, mut total) = ([0u8; 4096], 0);
                while let Ok(k) = c_in.read(&mut buf) {
                    if k == 0 || s_out.write_all(&buf[..k]).is_err() {
                        break;
                    }
                    total += k;
                    if first && total >= cut_after {
                        break;
                    }
                }
                let _ = c_in.shutdown(Shutdown::Both);
                let _ = s_out.shutdown(Shutdown::Both);
            });
            thread::spawn(move || {
                let _ = std::io::copy(&mut s_in, &mut c_out);
                let _ = c_out.shutdown(Shutdown::Both);
            });
        }
    });
    (addr, count)
}

/// Covers: NET-CONN.ORDER.
#[test]
fn a_cut_connection_is_resumed_and_the_dkg_ends() {
    let listeners: Vec<TcpListener> = (0..N).map(|_| TcpListener::bind("127.0.0.1:0").unwrap()).collect();
    let addrs: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
    // P_1 reaches P_2 through the proxy, which cuts the first connection
    // in the middle of the DKG (after the greeting and a few messages).
    let (proxy, through) = cutting_proxy(addrs[1], 9000);
    let keys = public_keys(N);
    let all = Together::new(N);
    let handles: Vec<_> = listeners
        .into_iter()
        .enumerate()
        .map(|(i, l)| {
            let (keys, mut addrs, all) = (keys.clone(), addrs.clone(), all.clone());
            let through = Arc::clone(&through);
            if i == 0 {
                addrs[1] = proxy;
            }
            thread::spawn(move || {
                let mut p = party(i, &keys);
                let report = tcp::run(
                    &mut p,
                    l,
                    TcpConfig::new(addrs), // P_1 also until it has dialed again.
                    all.done_when(move |p| p.is_done() && (i != 0 || through.load(Ordering::SeqCst) >= 2)),
                    Duration::ZERO,
                    Duration::from_secs(60),
                )
                .unwrap();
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
        .collect();
    let out: Vec<Outcome> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert!(through.load(Ordering::SeqCst) >= 2, "P_1 dialed P_2 again after the cut");
    let q = out[0].agreed.clone().expect("decided");
    let xs = dkg_avss::primitives::domain::make_evaluation_points(N).unwrap();
    let shares: Vec<_> = out.iter().map(|o| o.share.expect("every party has its share")).collect();
    assert!(out.iter().all(|o| o.agreed.as_ref() == Some(&q)));
    assert!(dkg_avss::primitives::reed_solomon::rs_is_codeword(&xs, &shares, T).unwrap());
    // What was sent again on the new connection is dropped as copies, not as forgeries.
    assert_eq!(out[1].refused.tampered, 0);
}

/// One DKG of the 16 parties on TCP, each with the channels it kept; they
/// stay until every one has its share and has confirmed a channel with
/// every other (or a minute has passed). Gives what each kept, its share,
/// whether it confirmed every channel, and its report.
type TcpOutcome = (Channels, Option<dkg_avss::F>, bool, RunReport);
fn dkg_on_tcp(number: u64, channels: Vec<Channels>) -> Vec<TcpOutcome> {
    let (ls, addrs) = listeners();
    let keys = public_keys(N);
    let all = Together::new(N);
    let handles: Vec<_> = ls
        .into_iter()
        .zip(channels)
        .enumerate()
        .map(|(i, (l, c))| {
            let (keys, addrs, all) = (keys.clone(), addrs.clone(), all.clone());
            thread::spawn(move || {
                let mut p = party_in_dkg(i, &keys, number, c);
                let ready = move |p: &Party| p.is_done() && (0..N).all(|j| j == i || p.is_confirmed(j));
                let report = tcp::run(
                    &mut p,
                    l,
                    TcpConfig::new(addrs),
                    all.done_when(ready),
                    Duration::from_millis(100),
                    Duration::from_secs(60),
                )
                .unwrap();
                let share = p.global_share();
                let confirmed = (0..N).all(|j| j == i || p.is_confirmed(j));
                (p.into_channels(), share, confirmed, report)
            })
        })
        .collect();
    handles.into_iter().map(|h| h.join().unwrap()).collect()
}

/// Covers: NET-CONN.ORDER, NET-PEER.OMIT.
#[test]
fn a_restarted_party_is_greeted_again_over_tcp() {
    // P_9 restarts between two DKGs: it only has its long-term keys. Those
    // below it still have their channels and dial it with a Ping it cannot
    // open: such a connection is closed (change 27) until they greet it
    // again, and then the Hello goes first. Everybody ends with a channel
    // confirmed with everybody, and the shares are right.
    let first = dkg_on_tcp(1, (0..N).map(|_| no_channels()).collect());
    let mut channels: Vec<Channels> = first.into_iter().map(|o| o.0).collect();
    channels[8] = no_channels();
    let start = Instant::now();
    let second = dkg_on_tcp(2, channels);
    let xs = dkg_avss::primitives::domain::make_evaluation_points(N).unwrap();
    let shares: Vec<_> = second.iter().map(|o| o.1.expect("every party has its share")).collect();
    assert!(dkg_avss::primitives::reed_solomon::rs_is_codeword(&xs, &shares, T).unwrap());
    let took = start.elapsed();
    for (i, o) in second.iter().enumerate() {
        assert!(o.2, "P_{} has not confirmed a channel with everybody after {took:?}", i + 1);
    }
    eprintln!(
        "restart: DKG 2 and every channel in {took:?}; P_9 closed {} first packets",
        second[8].3.refused_first_packet
    );
}

/// Covers: NET-CONN.SPOOF.
#[test]
fn after_a_cut_an_impostor_does_not_get_the_messages_of_the_party_it_claims() {
    // The real P_1 greets P_2 and leaves (as if its link were cut). The
    // other 14 go on, so P_2 keeps producing sealed messages for P_1. An
    // impostor connects to P_2 claiming to be P_1: nothing sealed reaches it.
    let listeners: Vec<TcpListener> = (0..N).map(|_| TcpListener::bind("127.0.0.1:0").unwrap()).collect();
    let addrs: Vec<SocketAddr> = listeners.iter().map(|l| l.local_addr().unwrap()).collect();
    let keys = public_keys(N);
    // The other 15 stay until they are done and the impostor has tried.
    let all = Together::new(N - 1);
    let tried = Arc::new(AtomicBool::new(false));
    let (gone_tx, gone_rx) = std::sync::mpsc::channel();
    let handles: Vec<_> = listeners
        .into_iter()
        .enumerate()
        .map(|(i, l)| {
            let (keys, addrs, gone) = (keys.clone(), addrs.clone(), gone_tx.clone());
            let (all, tried) = (all.clone(), Arc::clone(&tried));
            thread::spawn(move || {
                let mut p = party(i, &keys);
                let report = if i == 0 {
                    // P_1 stays until its channel with P_2 is up, then leaves.
                    let r = tcp::run(
                        &mut p,
                        l,
                        TcpConfig::new(addrs),
                        |p| p.has_channel(1),
                        Duration::from_millis(100),
                        Duration::from_secs(20),
                    )
                    .unwrap();
                    gone.send(()).unwrap();
                    r
                } else {
                    tcp::run(
                        &mut p,
                        l,
                        TcpConfig::new(addrs),
                        all.done_when(move |p| p.is_done() && tried.load(Ordering::SeqCst)),
                        Duration::ZERO,
                        Duration::from_secs(60),
                    )
                    .unwrap()
                };
                (p.has_channel(if i == 1 { 0 } else { 1 }), p.global_share().is_some(), report)
            })
        })
        .collect();
    gone_rx.recv().unwrap();
    let mut impostor = connect_as(addrs[1], 0);
    impostor.set_read_timeout(Some(Duration::from_millis(2500))).unwrap();
    if let Ok(b) = read_frame(&mut impostor, 1 << 20) {
        panic!("the impostor received a packet of type {}", b[0]);
    }
    tried.store(true, Ordering::SeqCst);
    let out: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let (p2_had_channel, p2_done, p2_report) = &out[1];
    assert!(*p2_had_channel, "P_2 had a channel with the real P_1");
    assert!(*p2_done, "P_2 ends the DKG without P_1");
    assert!(p2_report.deferred > 0, "P_2 had sealed messages for P_1 it kept back: {p2_report:?}");
}

/// Finding N18 (doc 05), fixed in change 27: a participant that reconnected
/// in a loop got everything sealed for it in the DKG on each connection.
/// Covers: NET-CONN.FLOOD.
#[test]
fn a_participant_that_reconnects_in_a_loop_gets_everything_once_per_interval() {
    let node = lone_node(|_| {});
    let (mut p1, mut s) = corrupt_p1(node.addr);
    // What P_2 had sealed for P_1 arrives on the proven connection.
    s.set_read_timeout(Some(WINDOW)).unwrap();
    let mut first = 0;
    while read_frame(&mut s, 1 << 20).is_ok() {
        first += 1;
    }
    drop(s);
    // 20 reconnections, 50 ms apart, each proven with a Ping.
    let (mut frames, mut bytes) = (0, 0);
    let (mut last, mut on_last) = (None, 0);
    let start = Instant::now();
    for _ in 0..20 {
        let mut c = connect_as(node.addr, 0);
        write_frame(&mut c, &p1.ping(1).unwrap()).unwrap();
        // P_2 answers each proven connection with its Ping: wait for it, then
        // take what else comes within 50 ms.
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        on_last = 0;
        while let Ok(b) = read_frame(&mut c, 1 << 20) {
            frames += 1;
            on_last += 1;
            bytes += b.len() + 4;
            c.set_read_timeout(Some(Duration::from_millis(50))).unwrap();
        }
        last = Some(c);
    }
    let took = start.elapsed();
    // The last connection stays: the deferred resend comes on it.
    let mut c = last.unwrap();
    c.set_read_timeout(Some(Duration::from_millis(2500))).unwrap();
    let mut late = 0;
    while read_frame(&mut c, 1 << 20).is_ok() {
        late += 1;
    }
    let report = node.stop();
    eprintln!("N18 report: {report:?}");
    // Each reconnection gets P_2's Ping; everything sealed goes at most once
    // per second (onto the connection open at that moment), not 20 times.
    let rounds = 2 + took.as_millis() as usize / 1000;
    eprintln!(
        "N18: {first} packets on the first connection; 20 reconnections in {took:?}: {frames} packets, {bytes} B; {late} on the last one later"
    );
    assert!(first >= 3, "P_2 had sealed messages for P_1: {first}");
    assert!(frames >= 20, "every reconnection is answered: {frames}");
    assert!(frames <= 20 + rounds * first, "{frames} packets for 20 reconnections");
    // On the last connection, after its Ping: the deferred resend (it may
    // have come while the loop still read it).
    assert!(on_last - 1 + late >= 1, "the deferred resend is not dropped");
}

/// Covers: NET-CONN.REPLAY.
#[test]
fn a_ping_played_again_proves_nothing() {
    // What a recorded Ping would give an attacker on its own connection:
    // the counter is used, so the copy does not open and the connection
    // stays unproven.
    let mut w = Wire::start();
    w.run();
    let ping = w.parties[0].ping(1).unwrap();
    assert!(w.parties[1].on_packet(0, &ping, w.now).authentic);
    let before = w.refused(1).replayed;
    assert!(!w.parties[1].on_packet(0, &ping, w.now).authentic, "the copy proves nothing");
    assert_eq!(w.refused(1).replayed, before + 1);
    // A Ping of P_1 presented as coming from P_3 does not open either.
    let ping = w.parties[0].ping(1).unwrap();
    assert!(!w.parties[1].on_packet(2, &ping, w.now).authentic);
}

/// A stranger that keeps `held` connections open to `addr` from `from`,
/// with one byte of a preamble on each, and opens another as soon as one
/// is closed, until `stop`. Gives how many it opened.
fn hold_connections(
    from: &'static str,
    addr: SocketAddr,
    held: usize,
    stop: Arc<AtomicBool>,
) -> thread::JoinHandle<usize> {
    thread::spawn(move || {
        let (mut open, mut opened): (Vec<TcpStream>, usize) = (Vec::new(), 0);
        while !stop.load(Ordering::Relaxed) {
            open.retain(|s| {
                s.set_nonblocking(true).unwrap();
                let mut b = [0u8; 1];
                matches!((&mut &*s).read(&mut b), Err(e) if e.kind() == ErrorKind::WouldBlock)
            });
            while open.len() < held {
                match connect_from(from, addr) {
                    Ok(mut s) => {
                        // One byte of the preamble: the node would wait for the rest.
                        let _ = s.write_all(b"D");
                        opened += 1;
                        open.push(s)
                    }
                    Err(_) => break,
                }
            }
            thread::sleep(Duration::from_millis(1));
        }
        opened
    })
}

/// A node with the default timeouts.
fn default_node() -> Lone {
    lone_node(|c| {
        let d = TcpConfig::new(c.addrs.clone());
        c.auth_timeout = d.auth_timeout;
        c.preamble_timeout = d.preamble_timeout;
    })
}

/// Finding N13 (doc 05), fixed in change 27: the slots for connections that
/// had not said who they were went to whoever came first.
/// Covers: NET-CONN.FLOOD.
#[test]
fn strangers_that_hold_idle_connections_do_not_keep_a_participant_out() {
    // Default timeouts. A stranger at an address of no participant keeps 150
    // connections open to P_2: each is closed as it comes (address filter).
    let node = default_node();
    let stop = Arc::new(AtomicBool::new(false));
    let attacker = hold_connections("127.0.0.2", node.addr, 150, Arc::clone(&stop));
    thread::sleep(Duration::from_secs(1));
    let (greeted, took) = p1_tries_for(node.addr, Duration::from_secs(20));
    stop.store(true, Ordering::Relaxed);
    let opened = attacker.join().unwrap();
    let report = node.stop();
    assert!(greeted, "P_1 never got through to P_2 in {took:?}");
    assert!(report.refused_address >= 150 && opened >= 150, "{opened} opened: {report:?}");
    eprintln!(
        "N13: P_1 in after {took:?}; {opened} connections of the stranger, all refused; at most {} open at once",
        report.peak_connections
    );
}

/// Finding N14 at the transport (doc 05), fixed in change 27: the same from
/// P_1's own address (the same host, a NAT): the filter cannot help, the
/// waiting connections are pushed out by the newer ones.
/// Covers: NET-CONN.FLOOD, NET-CONN.SPOOF.
#[test]
fn strangers_at_p1s_address_that_hold_idle_connections_do_not_keep_p1_out() {
    let node = default_node();
    let stop = Arc::new(AtomicBool::new(false));
    let attacker = hold_connections("127.0.0.1", node.addr, 150, Arc::clone(&stop));
    thread::sleep(Duration::from_secs(1));
    let (greeted, took) = p1_tries_for(node.addr, Duration::from_secs(20));
    stop.store(true, Ordering::Relaxed);
    let opened = attacker.join().unwrap();
    let report = node.stop();
    assert!(greeted, "P_1 never got through to P_2 in {took:?}");
    assert!(report.evicted > 0, "{report:?}");
    eprintln!(
        "N14/TCP: P_1 in after {took:?}; {opened} connections of the stranger, {} pushed out; at most {} open at once",
        report.evicted, report.peak_connections
    );
}

/// The true P_1 tries to greet P_2 at `addr` for `time`, as a node does: it
/// dials, greets, and dials again when the connection is closed.
fn p1_tries_for(addr: SocketAddr, time: Duration) -> (bool, Duration) {
    // The true P_1 tries for 20 s, as a node does: it dials, greets, and
    // dials again when the connection is closed.
    let start = Instant::now();
    let mut greeted = false;
    while !greeted && start.elapsed() < time {
        let mut p1 = party(0, &public_keys(N));
        let hello = p1.start(0).unwrap().into_iter().find(|o| o.to == 1).unwrap();
        let Ok(mut s) = TcpStream::connect(addr) else { continue };
        let _ = s.write_all(&preamble(0));
        let _ = write_frame(&mut s, &hello.bytes);
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        while let Ok(b) = read_frame(&mut s, 1 << 20) {
            for o in p1.on_packet(1, &b, 0).out.into_iter().filter(|o| o.to == 1) {
                let _ = write_frame(&mut s, &o.bytes);
            }
            if p1.is_confirmed(1) {
                greeted = true;
                break;
            }
        }
        thread::sleep(Duration::from_millis(100));
    }
    (greeted, start.elapsed())
}

/// Finding N14 (doc 05), fixed in change 27: the two slots of P_1 went to
/// the first two connections that claimed P_1 from its address.
/// Covers: NET-CONN.SPOOF, NET-CONN.DUP.
#[test]
fn an_impostor_from_p1s_address_does_not_keep_p1_out() {
    // Someone at P_1's address (the same host, a NAT, or on the path: the
    // source address filter cannot tell) keeps two connections that claim to
    // be P_1 and prove nothing, and opens new ones as soon as they are closed.
    let node = lone_node(|c| {
        let d = TcpConfig::new(c.addrs.clone());
        c.auth_timeout = d.auth_timeout;
        c.preamble_timeout = d.preamble_timeout;
    });
    let addr = node.addr;
    let stop = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&stop);
    let attacker = thread::spawn(move || {
        let mut held: Vec<TcpStream> = Vec::new();
        while !flag.load(Ordering::Relaxed) {
            held.retain(|s| {
                s.set_nonblocking(true).unwrap();
                let mut b = [0u8; 1];
                matches!((&mut &*s).read(&mut b), Err(e) if e.kind() == ErrorKind::WouldBlock)
            });
            while held.len() < 4 {
                held.push(connect_as(addr, 0));
            }
            thread::sleep(Duration::from_millis(1));
        }
    });
    thread::sleep(Duration::from_secs(1));
    let (greeted, took) = p1_tries_for(addr, Duration::from_secs(25));
    stop.store(true, Ordering::Relaxed);
    attacker.join().unwrap();
    let report = node.stop();
    assert!(greeted, "P_1 never got through to P_2 in {took:?}");
    eprintln!("N14/claims: P_1 in after {took:?}; at most {} open at once", report.peak_connections);
}

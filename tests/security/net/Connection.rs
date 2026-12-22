//! Entry point NET-CONN: TCP connections to a running node (real sockets
//! on 127.0.0.1). The node under attack is P_2 (index 1), so that a claim
//! of being P_1 (index 0) is a valid one, as an impostor would make it.

use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::common::NetSetup::{N, Outcome, T, Together, Wire, listeners, party, public_keys, run_cluster, stranger};
use dkg_avss::channel::Initiator;
use dkg_avss::net::tcp::{self, RunReport, TcpConfig, preamble, read_frame, write_frame};
use dkg_avss::net::{MAX_GREETING_BYTES, MAX_PACKET_BYTES, Packet, Party};
use rand::thread_rng;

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
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    // Everyone else at addresses where nobody listens.
    let mut addrs: Vec<SocketAddr> = (0..N).map(|_| "127.0.0.1:9".parse().unwrap()).collect();
    addrs[1] = addr;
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
        let mut p = party(1, &keys);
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
                let mut b = [0u8; 1];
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

fn forged_hello() -> Vec<u8> {
    let keys = public_keys(N);
    let (_, hello) = Initiator::start(&stranger(), 0, 1, &keys[1], &mut thread_rng());
    Packet::Hello(Box::new(hello)).to_bytes()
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

/// Covers: NET-CONN.DUP.
#[test]
fn only_two_unproven_connections_per_claimed_party() {
    let node = lone_node(|_| {});
    let conns: Vec<TcpStream> = (0..3).map(|_| connect_as(node.addr, 0)).collect();
    let refs: Vec<&TcpStream> = conns.iter().collect();
    assert_eq!(closed(&refs, 1), 1, "the third claim of P_1 is refused");
    assert_eq!(node.stop().connections_refused, 1);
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
    write_frame(&mut s, &forged_hello()).unwrap();
    s.set_read_timeout(Some(PATIENCE)).unwrap();
    // It gets an Answer (the node cannot know yet), and nothing sealed.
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
    // at once, before any HQC work.
    let node = lone_node(|cfg| cfg.addrs[0] = "127.0.0.2:9".parse().unwrap());
    let s = connect_as(node.addr, 0);
    assert_eq!(closed(&[&s], 1), 1);
    assert_eq!(node.stop().connections_refused, 1);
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
    write_frame(&mut s, &forged_hello()).unwrap();
    s.set_read_timeout(Some(PATIENCE)).unwrap();
    assert_eq!(read_frame(&mut s, 1 << 20).unwrap()[0], 2);
    node.stop();
}

/// Covers: NET-CONN.FLOOD.
#[test]
fn connections_beyond_the_limit_are_refused() {
    // 2n connections may wait for their preamble; the next ones are closed at once.
    let node = lone_node(|_| {});
    let conns: Vec<TcpStream> = (0..2 * N + 4).map(|_| TcpStream::connect(node.addr).unwrap()).collect();
    let refs: Vec<&TcpStream> = conns.iter().collect();
    assert_eq!(closed(&refs, 4), 4);
    assert_eq!(node.stop().connections_refused, 4);
}

/// Covers: NET-CONN.FLOOD.
#[test]
fn a_burst_of_connections_waits_outside_the_node() {
    // 60 connections at once on a node that takes 5 ms per event: it takes
    // them one at a time, the rest stays in the system's queue.
    let node = slow_node(Duration::from_millis(5), |_| {});
    let conns: Vec<TcpStream> = (0..60).map(|_| TcpStream::connect(node.addr).unwrap()).collect();
    assert_eq!(closed(&conns.iter().collect::<Vec<_>>(), 60 - 2 * N), 60 - 2 * N);
    let report = node.stop();
    assert_eq!((report.connections_accepted, report.peak_queued_connections), (60, 1), "{report:?}");
}

/// Covers: NET-CONN.FLOOD.
#[test]
fn strangers_that_never_stop_sending_do_not_fill_the_memory() {
    // A node that takes 5 ms per event, and two strangers that send packets
    // of 8 KB as fast as they can. At most one per connection waits for it;
    // the rest stays with the strangers (TCP stops them).
    let node = slow_node(Duration::from_millis(5), |_| {});
    let conns: Vec<_> = (0..2).map(|_| connect_as(node.addr, 0)).collect();
    let blasts: Vec<_> = conns.into_iter().map(|c| blast(c, vec![0xee; 8000])).collect();
    node.wait_junk(40);
    let report = node.stop();
    blasts.into_iter().for_each(|b| assert!(b.join().unwrap() > 0));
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

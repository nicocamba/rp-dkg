//! One DKG node as its own process, on TCP (change 24).
//!
//! ```text
//! dkg_node keygen      --dir DIR [--n 16] [--host 127.0.0.1] [--base-port 47100]
//! dkg_node boxes       --dir DIR --id I
//! dkg_node open-boxes  --dir DIR --id I
//! dkg_node fingerprint --dir DIR
//! dkg_node run         --dir DIR --id I [--expect FINGERPRINT] [--t 3] [--session S] [--mode exact|fri]
//!                      [--delta-ms 10] [--linger-ms 2500] [--dkgs 1] [--first-dkg 1] [--renew-every 10]
//! dkg_node cluster    [--dir DIR] [--n 16] [--t 3] ...
//! ```
//!
//! - `keygen` writes the deployment of a test cluster: `cluster.txt` (index,
//!   address and long-term public key of every node, the part installed on
//!   every node), `node_<i>.key` (the 32-byte seed of node i's private key,
//!   which only node i would have) and, running the two steps below for
//!   every node, the pair keys `node_<i>.pairs`.
//! - Pair keys (changes 27 and 28), in two steps once `cluster.txt` is
//!   known: on each node I, `boxes` seals a box for every other node,
//!   writes them to `boxes_<I>.txt` (public) and keeps the halves it sealed
//!   in `node_<I>.halves` (secret). Then, with every boxes file at hand,
//!   `open-boxes` on node I opens the boxes addressed to it, mixes each
//!   half it got with the one it sealed into the pair keys
//!   (`node_<I>.pairs`, secret) and wipes the halves. Nobody but the two
//!   nodes of a pair ever knows its key, even if the boxes were swapped on
//!   their way: then that pair cannot greet, which shows.
//! - `fingerprint` prints a hash of `cluster.txt`: indices, addresses and
//!   public keys, the only part of the installation that must be authentic
//!   (change 28). Each node prints it when it starts; with `--expect` it
//!   refuses to start unless it matches, so 64 hex characters compared by
//!   someone who knows the right value stand for the whole file. Nodes need
//!   fixed addresses: an unspecified one (0.0.0.0) is refused, because the
//!   transport accepts connections only from the installed addresses.
//! - `run` is node I (1-based): it reads its key and the cluster file,
//!   greets, runs the DKG and prints only public facts (Q, times, bytes).
//!   With `--dkgs D` it runs D DKGs one after the other (sessions `S-1`,
//!   `S-2`...) and greets again only every `--renew-every` DKGs: in between
//!   the channels go on, ratcheted after each DKG (changes 24 and 25). A
//!   node that restarts joins the others at DKG k with `--first-dkg k`.
//!   `--linger-ms` is how long a node stays after it has its share: longer
//!   than `Limits::handshake_retry`, so that a restarted node is greeted
//!   again and served before the others leave.
//! - `cluster` starts n `run` processes on this machine and checks that
//!   they all decided the same Q and that their shares are on one
//!   polynomial of degree t. For that check only, it asks the children to
//!   print their share (`--print-share`, a testing flag): a real node never
//!   shows it.

use std::collections::HashMap;
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::Duration;

use dkg_avss::F;
use dkg_avss::channel::pairkey::{KeyBox, PAIR_KEY_BYTES, open_box, seal_box};
use dkg_avss::channel::{Identity, PairKeys, PublicKey};
use dkg_avss::net::tcp::{self, TcpConfig};
use dkg_avss::net::{Limits, Party, PartyConfig};
use dkg_avss::primitives::domain::make_evaluation_points;
use dkg_avss::primitives::reed_solomon::rs_is_codeword;
use dkg_avss::protocol::agreement::Timing;
use dkg_avss::protocol::avss::deal::{ProximityMode, default_proximity_mode};
use dkg_avss::protocol::node::BroadcastMode;
use dkg_avss::wire::{Reader, Writer};
use rand::RngCore;
use sha2::{Digest, Sha256};

type Res<T> = Result<T, String>;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Res<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    (0..s.len()).step_by(2).map(|k| u8::from_str_radix(&s[k..k + 2], 16).map_err(|e| e.to_string())).collect()
}

/// `--key value` pairs after the subcommand.
fn options(args: &[String]) -> Res<HashMap<String, String>> {
    let mut map = HashMap::new();
    let mut it = args.iter();
    while let Some(k) = it.next() {
        let key = k.strip_prefix("--").ok_or(format!("unexpected argument {k}"))?;
        if key == "print-share" {
            map.insert(key.to_string(), "yes".into());
            continue;
        }
        let v = it.next().ok_or(format!("--{key} needs a value"))?;
        map.insert(key.to_string(), v.clone());
    }
    Ok(map)
}

fn get<T: std::str::FromStr>(o: &HashMap<String, String>, key: &str, default: T) -> Res<T> {
    match o.get(key) {
        Some(v) => v.parse().map_err(|_| format!("bad value for --{key}: {v}")),
        None => Ok(default),
    }
}

fn dir(o: &HashMap<String, String>) -> PathBuf {
    PathBuf::from(o.get("dir").cloned().unwrap_or_else(|| "target/cluster".into()))
}

fn keygen(o: &HashMap<String, String>) -> Res<()> {
    let n: usize = get(o, "n", 16)?;
    let host: String = get(o, "host", "127.0.0.1".to_string())?;
    let base: u16 = get(o, "base-port", 47100)?;
    let dir = dir(o);
    if host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_unspecified()) {
        return Err(format!("--host {host}: every node needs its own fixed address"));
    }
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let mut rng = rand::rngs::OsRng;
    let mut cluster = String::new();
    for i in 0..n {
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        let id = Identity::from_seed(&seed);
        std::fs::write(dir.join(format!("node_{}.key", i + 1)), hex(&seed)).map_err(|e| e.to_string())?;
        seed.fill(0);
        cluster.push_str(&format!("{} {}:{} {}\n", i + 1, host, base + i as u16, hex(&id.public_key().to_bytes())));
    }
    std::fs::write(dir.join("cluster.txt"), cluster).map_err(|e| e.to_string())?;
    // The two steps of the pair keys, as every node would run them.
    for id in 1..=n {
        boxes(&dir, id)?;
    }
    for id in 1..=n {
        open_boxes(&dir, id)?;
    }
    println!("{n} nodes written to {}; fingerprint {}", dir.display(), fingerprint(&dir)?);
    Ok(())
}

fn read_seed(dir: &Path, id: usize) -> Res<[u8; 32]> {
    unhex(std::fs::read_to_string(dir.join(format!("node_{id}.key"))).map_err(|e| e.to_string())?.trim())?
        .try_into()
        .map_err(|_| "the key file must hold 32 bytes".to_string())
}

/// The 32-byte secrets per peer node `id` keeps in `node_<id>.<kind>`
/// ("pairs": its pair keys; "halves": the halves it sealed, between the two
/// steps): one line per peer, `peer secret` (1-based). Empty if no file.
fn read_secrets(dir: &Path, id: usize, n: usize, kind: &str) -> Res<PairKeys> {
    let mut keys = PairKeys::new(id - 1, n);
    let file = format!("node_{id}.{kind}");
    let Ok(text) = std::fs::read_to_string(dir.join(&file)) else { return Ok(keys) };
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        let [peer, key] = parts[..] else { return Err(format!("{file}: bad line")) };
        let peer: usize = peer.parse().map_err(|_| format!("{file}: bad peer"))?;
        let key: [u8; PAIR_KEY_BYTES] = unhex(key)?.try_into().map_err(|_| format!("{file}: 32 bytes per peer"))?;
        if peer == 0 || peer > n {
            return Err(format!("{file}: peer {peer} out of range"));
        }
        keys.insert(peer - 1, &key);
    }
    Ok(keys)
}

fn read_pairs(dir: &Path, id: usize, n: usize) -> Res<PairKeys> {
    read_secrets(dir, id, n, "pairs")
}

fn write_secrets(dir: &Path, id: usize, keys: &PairKeys, kind: &str) -> Res<()> {
    let text: String = (0..keys.n()).filter_map(|j| keys.key(j).map(|k| format!("{} {}\n", j + 1, hex(k)))).collect();
    std::fs::write(dir.join(format!("node_{id}.{kind}")), text).map_err(|e| e.to_string())
}

/// SHA-256 of the installed part that must be authentic: n, and the index,
/// address and public key of every node, in order (change 28).
fn fingerprint(dir: &Path) -> Res<String> {
    let (addrs, keys) = read_cluster(dir)?;
    let mut h = Sha256::new();
    h.update(b"dkg_avss deployment v1");
    h.update((addrs.len() as u64).to_le_bytes());
    for (k, (addr, key)) in addrs.iter().zip(&keys).enumerate() {
        let a = addr.to_string();
        h.update((k as u64).to_le_bytes());
        h.update((a.len() as u64).to_le_bytes());
        h.update(a.as_bytes());
        h.update(key.to_bytes());
    }
    Ok(hex(&h.finalize()))
}

/// Step 1 on node `id`: a box for every other node (change 28: both ways).
fn boxes(dir: &Path, id: usize) -> Res<()> {
    let (addrs, keys) = read_cluster(dir)?;
    let n = addrs.len();
    let me = id.checked_sub(1).filter(|&m| m < n).ok_or(format!("--id must be in 1..={n}"))?;
    let mut seed = read_seed(dir, id)?;
    let identity = Identity::from_seed(&seed);
    seed.fill(0);
    let mut halves = PairKeys::new(me, n);
    let mut text = String::new();
    for (j, key) in keys.iter().enumerate().filter(|&(j, _)| j != me) {
        let (b, h) = seal_box(&identity, me, j, key, &mut rand::rngs::OsRng);
        halves.insert(j, &h);
        text.push_str(&format!("{} {} {}\n", id, j + 1, hex(&b.to_bytes())));
    }
    std::fs::write(dir.join(format!("boxes_{id}.txt")), text).map_err(|e| e.to_string())?;
    write_secrets(dir, id, &halves, "halves")
}

/// Step 2 on node `id`: opens the boxes the others sealed for it, mixes
/// them with the halves it sealed into its pair keys, and wipes the halves.
fn open_boxes(dir: &Path, id: usize) -> Res<()> {
    let (addrs, keys) = read_cluster(dir)?;
    let n = addrs.len();
    let me = id.checked_sub(1).filter(|&m| m < n).ok_or(format!("--id must be in 1..={n}"))?;
    let mut seed = read_seed(dir, id)?;
    let identity = Identity::from_seed(&seed);
    seed.fill(0);
    let sealed = read_secrets(dir, id, n, "halves")?;
    if !sealed.is_complete() {
        return Err(format!("node_{id}.halves is missing: run boxes on node {id} first"));
    }
    let mut opened = PairKeys::new(me, n);
    for from in (1..=n).filter(|&f| f != id) {
        let file = format!("boxes_{from}.txt");
        let text = std::fs::read_to_string(dir.join(&file)).map_err(|e| format!("{file}: {e}"))?;
        let line = text
            .lines()
            .find(|l| l.split_whitespace().nth(1) == Some(&id.to_string()))
            .ok_or(format!("{file} has no box for node {id}"))?;
        let b = KeyBox::from_bytes(&unhex(line.split_whitespace().nth(2).unwrap_or(""))?)
            .map_err(|_| format!("{file}: bad box"))?;
        if b.from != from - 1 {
            return Err(format!("{file}: a box from another node"));
        }
        let h = open_box(&identity, me, &keys[from - 1], &b).map_err(|e| format!("{file}: {e}"))?;
        opened.insert(from - 1, &h);
    }
    let pairs = PairKeys::combine(&sealed, &opened).ok_or("a half is missing")?;
    write_secrets(dir, id, &pairs, "pairs")?;
    // The halves are no longer needed: overwrite them, then remove the file.
    let halves = dir.join(format!("node_{id}.halves"));
    let len = std::fs::metadata(&halves).map(|m| m.len() as usize).unwrap_or(0);
    std::fs::write(&halves, vec![b'0'; len]).map_err(|e| e.to_string())?;
    std::fs::remove_file(&halves).map_err(|e| e.to_string())
}

fn read_cluster(dir: &Path) -> Res<(Vec<SocketAddr>, Vec<PublicKey>)> {
    let text = std::fs::read_to_string(dir.join("cluster.txt")).map_err(|e| format!("cluster.txt: {e}"))?;
    let (mut addrs, mut keys) = (Vec::new(), Vec::new());
    for (k, line) in text.lines().enumerate() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        let [id, addr, key] = parts[..] else { return Err(format!("cluster.txt line {}", k + 1)) };
        if id != (k + 1).to_string() {
            return Err(format!("cluster.txt line {}: nodes must be in order", k + 1));
        }
        addrs.push(addr.parse().map_err(|_| format!("bad address {addr}"))?);
        keys.push(PublicKey::from_bytes(&unhex(key)?).map_err(|_| "bad public key".to_string())?);
    }
    Ok((addrs, keys))
}

fn run(o: &HashMap<String, String>) -> Res<()> {
    let dir = dir(o);
    let id: usize = get(o, "id", 0)?;
    let (addrs, keys) = read_cluster(&dir)?;
    let n = addrs.len();
    if id == 0 || id > n {
        return Err(format!("--id must be in 1..={n}"));
    }
    let me = id - 1;
    // The transport accepts connections only from the installed addresses.
    if let Some(k) = addrs.iter().position(|a| a.ip().is_unspecified()) {
        return Err(format!("node {} has an unspecified address ({}): every node needs a fixed one", k + 1, addrs[k]));
    }
    let print = fingerprint(&dir)?;
    if let Some(expected) = o.get("expect")
        && !expected.eq_ignore_ascii_case(&print)
    {
        return Err(format!("cluster.txt has fingerprint {print}, not the expected {expected}"));
    }
    println!("P_{id}: deployment fingerprint {print}");
    let t: usize = get(o, "t", 3)?;
    let mode = match o.get("mode").map(String::as_str) {
        None => default_proximity_mode(n, t),
        Some("exact") => ProximityMode::Exact,
        Some("fri") => ProximityMode::Fri,
        Some(m) => return Err(format!("unknown mode {m}")),
    };
    let delta: u64 = get(o, "delta-ms", 10)?;
    let dkgs: usize = get(o, "dkgs", 1)?;
    // A node that restarts joins at the next DKG, with no channels.
    let first: usize = get(o, "first-dkg", 1)?.max(1);
    let renew: usize = get(o, "renew-every", 10)?.max(1);
    let session: String = get(o, "session", "dkg".to_string())?;
    let mut seed = read_seed(&dir, id)?;
    let pairs = read_pairs(&dir, id, n)?;
    if !pairs.is_complete() {
        return Err(format!("node_{id}.pairs lacks the key of some peer: run boxes and open-boxes"));
    }
    let listener = TcpListener::bind(addrs[me]).map_err(|e| format!("bind {}: {e}", addrs[me]))?;
    let linger = Duration::from_millis(get(o, "linger-ms", 2500)?);
    let mut channels = None;
    for k in first..=dkgs {
        let cfg = PartyConfig {
            me,
            n,
            t,
            mode,
            broadcast: BroadcastMode::Bracha,
            timing: Timing { delta, validity_slack: 6 * delta, rho: 5 * delta },
            session_id: format!("{session}-{k}").into_bytes(),
            number: k as u64,
            limits: Limits::default(),
        };
        let mut randomness = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut randomness);
        let party = Party::new(cfg, Identity::from_seed(&seed), keys.clone(), pairs.clone(), randomness)
            .map_err(|e| e.to_string())?;
        randomness.fill(0);
        // Greet again every `renew` DKGs; in between keep the channels.
        let mut party = match channels.take() {
            Some(c) if (k - 1) % renew != 0 => party.with_channels(c),
            _ => party,
        };
        let l = listener.try_clone().map_err(|e| e.to_string())?;
        let report =
            tcp::run(&mut party, l, TcpConfig::new(addrs.clone()), Party::is_done, linger, Duration::from_secs(120))
                .map_err(|e| e.to_string())?;
        let Some(q) = party.agreed() else { return Err(format!("P_{id}: no decision in DKG {k}")) };
        let q1: Vec<usize> = q.iter().map(|d| d + 1).collect();
        println!(
            "P_{id} DKG {k}: Q = {q1:?}, share ready after {} ms, sent {} B, received {} B, refused {:?}",
            report.time_to_share.map_or(0, |d| d.as_millis()),
            report.bytes_sent,
            report.bytes_received,
            party.refused()
        );
        if o.contains_key("print-share")
            && let Some(s) = party.global_share()
        {
            let mut w = Writer::new();
            w.field(&s);
            println!("SHARE {id} {k} {}", hex(&w.into_bytes()));
        }
        channels = Some(party.into_channels());
    }
    seed.fill(0);
    Ok(())
}

fn cluster(o: &HashMap<String, String>, args: &[String]) -> Res<()> {
    let dir = dir(o);
    if !dir.join("cluster.txt").exists() {
        keygen(o)?;
    }
    let (addrs, _) = read_cluster(&dir)?;
    let n = addrs.len();
    if (1..=n).any(|id| !dir.join(format!("node_{id}.pairs")).exists()) {
        // A test deployment written before the pair keys (change 27).
        for id in 1..=n {
            boxes(&dir, id)?;
        }
        for id in 1..=n {
            open_boxes(&dir, id)?;
        }
    }
    let t: usize = get(o, "t", 3)?;
    // Every child checks the installation it reads against this fingerprint.
    let print = fingerprint(&dir)?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let children: Vec<_> = (1..=n)
        .map(|id| {
            let mut c = Command::new(&exe);
            c.arg("run").args(args).args(["--id", &id.to_string(), "--print-share"]).stdout(Stdio::piped());
            if !o.contains_key("expect") {
                c.args(["--expect", &print]);
            }
            if !o.contains_key("dir") {
                c.args(["--dir", &dir.to_string_lossy()]);
            }
            c.spawn().map_err(|e| e.to_string())
        })
        .collect::<Res<_>>()?;
    let dkgs: usize = get(o, "dkgs", 1)?;
    // Per DKG: the Q line of every node and the share of every node.
    let mut qs: Vec<Vec<String>> = vec![Vec::new(); dkgs];
    let mut shares: Vec<Vec<Option<F>>> = vec![vec![None; n]; dkgs];
    for child in children {
        let out = child.wait_with_output().map_err(|e| e.to_string())?;
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            if let Some(rest) = line.strip_prefix("SHARE ") {
                let parts: Vec<&str> = rest.split(' ').collect();
                let [id, k, h] = parts[..] else { return Err("bad SHARE line".into()) };
                let (id, k): (usize, usize) = (id.parse().map_err(|_| "bad id")?, k.parse().map_err(|_| "bad k")?);
                let bytes = unhex(h)?;
                let s = Reader::new(&bytes).field().map_err(|_| "bad share")?;
                shares[k - 1][id - 1] = Some(s);
            } else {
                println!("{line}");
                let k =
                    line.split(" DKG ").nth(1).and_then(|r| r.split(':').next()).and_then(|k| k.parse::<usize>().ok());
                if let (Some(k), Some(q)) = (k, line.split("Q = ").nth(1).and_then(|r| r.split(", share").next())) {
                    qs[k - 1].push(q.to_string());
                }
            }
        }
    }
    let xs = make_evaluation_points(n).map_err(|e| e.to_string())?;
    let mut ok = true;
    for k in 0..dkgs {
        let same_q = qs[k].len() == n && qs[k].iter().all(|q| *q == qs[k][0]);
        let all: Option<Vec<F>> = shares[k].iter().copied().collect();
        let consistent = all.is_some_and(|ys| rs_is_codeword(&xs, &ys, t).unwrap_or(false));
        println!(
            "DKG {}: {n} processes, same Q = {same_q}, shares on one polynomial of degree {t} = {consistent}",
            k + 1
        );
        ok &= same_q && consistent;
    }
    if ok { Ok(()) } else { Err("the cluster did not agree".into()) }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let Some(cmd) = args.get(1) else {
        eprintln!("usage: dkg_node keygen|boxes|open-boxes|fingerprint|run|cluster [--option value]...");
        return ExitCode::FAILURE;
    };
    let rest = &args[2..];
    let result = options(rest).and_then(|o| match cmd.as_str() {
        "keygen" => keygen(&o),
        "boxes" => get(&o, "id", 0).and_then(|id| boxes(&dir(&o), id)),
        "open-boxes" => get(&o, "id", 0).and_then(|id| open_boxes(&dir(&o), id)),
        "fingerprint" => fingerprint(&dir(&o)).map(|f| println!("{f}")),
        "run" => run(&o),
        "cluster" => cluster(&o, rest),
        other => Err(format!("unknown command {other}")),
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A test deployment of `n` nodes in its own folder under the target dir.
    fn deployment(name: &str, n: usize) -> (PathBuf, HashMap<String, String>) {
        let dir = std::env::temp_dir().join(format!("dkg_node_test_{}_{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut o = HashMap::new();
        o.insert("dir".to_string(), dir.to_string_lossy().into_owned());
        o.insert("n".to_string(), n.to_string());
        keygen(&o).unwrap();
        (dir, o)
    }

    #[test]
    fn the_installation_gives_every_pair_one_key_and_leaves_no_halves() {
        let (dir, _) = deployment("install", 4);
        let keys: Vec<PairKeys> = (1..=4).map(|id| read_pairs(&dir, id, 4).unwrap()).collect();
        for i in 0..4 {
            assert!(keys[i].is_complete());
            assert!(!dir.join(format!("node_{}.halves", i + 1)).exists(), "the halves are wiped");
            for j in (0..4).filter(|&j| j != i) {
                assert_eq!(keys[i].key(j), keys[j].key(i), "P_{} and P_{}", i + 1, j + 1);
            }
        }
        // Each node published a box for every other.
        let boxes = std::fs::read_to_string(dir.join("boxes_1.txt")).unwrap();
        assert_eq!(boxes.lines().count(), 3);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_fingerprint_covers_every_address_and_public_key() {
        let (dir, mut o) = deployment("fingerprint", 4);
        let print = fingerprint(&dir).unwrap();
        assert_eq!(print.len(), 64);
        let file = dir.join("cluster.txt");
        let original = std::fs::read_to_string(&file).unwrap();
        // Another port, another public key (node 4's in node 3's line).
        std::fs::write(&file, original.replacen("127.0.0.1:47101", "127.0.0.1:47199", 1)).unwrap();
        assert_ne!(fingerprint(&dir).unwrap(), print);
        let lines: Vec<&str> = original.lines().collect();
        let key4 = lines[3].split_whitespace().nth(2).unwrap();
        let swapped: String = lines
            .iter()
            .enumerate()
            .map(|(k, l)| {
                let p: Vec<&str> = l.split_whitespace().collect();
                if k == 2 { format!("{} {} {key4}\n", p[0], p[1]) } else { format!("{l}\n") }
            })
            .collect();
        std::fs::write(&file, swapped).unwrap();
        assert_ne!(fingerprint(&dir).unwrap(), print);
        // A node that expects the right fingerprint refuses the changed file.
        o.insert("id".to_string(), "1".to_string());
        o.insert("expect".to_string(), print.clone());
        let err = run(&o).unwrap_err();
        assert!(err.contains("not the expected"), "{err}");
        std::fs::write(&file, original).unwrap();
        assert_eq!(fingerprint(&dir).unwrap(), print);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_node_with_an_unspecified_address_does_not_start() {
        let (dir, mut o) = deployment("unspecified", 4);
        let file = dir.join("cluster.txt");
        let text = std::fs::read_to_string(&file).unwrap();
        std::fs::write(&file, text.replacen("127.0.0.1:47101", "0.0.0.0:47101", 1)).unwrap();
        o.insert("id".to_string(), "1".to_string());
        let err = run(&o).unwrap_err();
        assert!(err.contains("unspecified"), "{err}");
        // Nor can a deployment be written with one.
        let mut bad = o.clone();
        bad.insert("host".to_string(), "0.0.0.0".to_string());
        bad.insert("dir".to_string(), dir.join("other").to_string_lossy().into_owned());
        assert!(keygen(&bad).unwrap_err().contains("fixed address"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

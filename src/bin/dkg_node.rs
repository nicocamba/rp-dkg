//! One DKG node as its own process, on TCP (change 24).
//!
//! ```text
//! dkg_node keygen  --dir DIR [--n 16] [--host 127.0.0.1] [--base-port 47100]
//! dkg_node run     --dir DIR --id I [--t 3] [--session S] [--mode exact|fri] [--delta-ms 10] [--linger-ms 2500]
//!                  [--dkgs 1] [--first-dkg 1] [--renew-every 10]
//! dkg_node cluster [--dir DIR] [--n 16] [--t 3] ...
//! ```
//!
//! - `keygen` writes the deployment of a test cluster: `cluster.txt` (index,
//!   address and long-term public key of every node, the part installed on
//!   every node) and `node_<i>.key` (the 32-byte seed of node i's private
//!   key, which only node i would have).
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
use dkg_avss::channel::{Identity, PublicKey};
use dkg_avss::net::tcp::{self, TcpConfig};
use dkg_avss::net::{Limits, Party, PartyConfig};
use dkg_avss::primitives::domain::make_evaluation_points;
use dkg_avss::primitives::reed_solomon::rs_is_codeword;
use dkg_avss::protocol::agreement::Timing;
use dkg_avss::protocol::avss::deal::ProximityMode;
use dkg_avss::protocol::node::BroadcastMode;
use dkg_avss::wire::{Reader, Writer};
use rand::RngCore;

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
    println!("{n} nodes written to {}", dir.display());
    Ok(())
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
    let t: usize = get(o, "t", 3)?;
    let mode = match o.get("mode").map(String::as_str) {
        None | Some("exact") => ProximityMode::Exact,
        Some("fri") => ProximityMode::Fri,
        Some(m) => return Err(format!("unknown mode {m}")),
    };
    let delta: u64 = get(o, "delta-ms", 10)?;
    let dkgs: usize = get(o, "dkgs", 1)?;
    // A node that restarts joins at the next DKG, with no channels.
    let first: usize = get(o, "first-dkg", 1)?.max(1);
    let renew: usize = get(o, "renew-every", 10)?.max(1);
    let session: String = get(o, "session", "dkg".to_string())?;
    let mut seed: [u8; 32] =
        unhex(std::fs::read_to_string(dir.join(format!("node_{id}.key"))).map_err(|e| e.to_string())?.trim())?
            .try_into()
            .map_err(|_| "the key file must hold 32 bytes".to_string())?;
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
        let party = Party::new(cfg, Identity::from_seed(&seed), keys.clone(), randomness).map_err(|e| e.to_string())?;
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
    let t: usize = get(o, "t", 3)?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let children: Vec<_> = (1..=n)
        .map(|id| {
            let mut c = Command::new(&exe);
            c.arg("run").args(args).args(["--id", &id.to_string(), "--print-share"]).stdout(Stdio::piped());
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
        eprintln!("usage: dkg_node keygen|run|cluster [--option value]...");
        return ExitCode::FAILURE;
    };
    let rest = &args[2..];
    let result = options(rest).and_then(|o| match cmd.as_str() {
        "keygen" => keygen(&o),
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

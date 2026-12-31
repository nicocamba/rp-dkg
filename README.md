# rp-dkg — a hash-based, post-quantum Distributed Key Generation in Rust

`n` parties jointly create a secret key that **no single party ever sees**:
each one ends with a *share*, any `t + 1` shares together determine the key,
and `t` or fewer reveal nothing about it. Up to `t` parties may be malicious,
and the protocol keeps working whatever they do.

Everything here rests on **hash functions and a code-based KEM only**: no
discrete logarithms, no pairings, no lattices, no signatures. That keeps it
secure against quantum computers and light enough to aim at
resource-constrained platforms such as small satellites.

This is the implementation of the research project *Post-Quantum Secret Key
Sharing: Algebraic Constructions and Applications to Resource-constrained
Environments* (ISAE-SUPAERO).

> **Status: research prototype.** The whole protocol runs on a real network:
> each party is its own process and talks to the others over TCP, with every
> message sealed by post-quantum channels. So far it has only been run on one
> machine. It has not been reviewed by a third party and must not be used to
> protect real secrets.

---

## Contents

- [Why](#why)
- [What the protocol guarantees](#what-the-protocol-guarantees)
- [How it works](#how-it-works)
- [Quick start](#quick-start)
- [How it is tested](#how-it-is-tested)
- [Numbers](#numbers)
- [Code layout](#code-layout)
- [Design choices](#design-choices)
- [Limitations and next steps](#limitations-and-next-steps)
- [History of this repository](#history-of-this-repository)
- [References](#references)
- [Provenance and license](#provenance-and-license)

---

## Why

The long-term goal is **threshold decryption for HQC**, the code-based KEM
that NIST selected for post-quantum standardisation (future FIPS 207). In a
threshold scheme the decryption key is split among `n` parties, so that any
`t + 1` of them can decrypt together. Someone has to create that split key
without ever holding it whole: that is what a **DKG** does.

Classical DKGs (Pedersen, Gennaro et al.) are built on verifiable secret
sharing schemes whose security comes from discrete logarithms, which a
quantum computer breaks. This project builds the DKG on the **bivariate,
proximity-test-based asynchronous VSS (AVSS)** of Augot, Blazy, Delavenne
and Mallordy (AFRICACRYPT 2025), which only needs a hash function (SHA-256).

The second constraint is **weight**. The target is hardware with little
CPU, memory and bandwidth, so every design decision was taken by comparing
alternatives on cost, and choosing the lighter one when security allowed.

## What the protocol guarantees

With `n` parties, of which at most `t` are corrupt (here `n = 16`, `t = 3`;
the code requires `n ≥ 3t + 1` in exact mode, for any `n`, and `n ≥ 4t + 1` in
FRI mode, with `n` and `t + 1` powers of two):

| Property | Meaning |
|---|---|
| **Secrecy** | The `t` corrupt parties learn nothing about the key. |
| **Correctness** | The shares of all honest parties lie on one polynomial of degree `t`; its value at 0 is the key. |
| **Agreement** | All honest parties use the same set `Q` of dealers, even if corrupt parties lie in the agreement. |
| **Termination** | Every honest party ends with its share once the network delivers messages in bounded time (after *GST*, see below). |
| **Safety without clocks** | No property except termination depends on timing assumptions: a slow or adversarial network can delay the result, never corrupt it. |

## How it works

### The building block: one AVSS instance

A **dealer** shares a secret `s` with the `n` parties. It picks a random
bivariate polynomial `φ(X, Y)` of degree `≤ t` in each variable with
`φ(0, 0) = s`, and a random mask `r(X, Y)` of the same shape. Party `P_i`
receives the **row** `φ(x_i, Y)` and `r(x_i, Y)`; its final share is the
**column** `φ(X, x_i)`, which it rebuilds from the values the others send it.

The dealer must prove, without revealing anything, that what it sent really
comes from such polynomials. It commits to every row with a Merkle tree,
derives a challenge `α` by Fiat–Shamir, and proves that `ψ = φ + α·r` has
the right degree. Because `r` is random, `ψ` says nothing about `φ`. The
degree proof has two modes:

- **exact** (default below `n = 4096`): `ψ` is published as its `(t+1)²`
  coefficients and every party checks its own row against it. Any `n`.
  GoSSamer uses a similar check.
- **bivariate FRI** (default from `n = 4096`): a proximity proof
  (Augot–Bordage–Nardi §7.3), much larger for small `n` but slower to grow.
  It halves the domain and the degree in every round, so `n` and `t + 1`
  must be powers of two.

The limit is measured: with `t = n/4 − 1` the public Deal takes 295 KB
(exact) against 3.2 MB (FRI) for `n = 512`, 4.3 against 5.3 MB for
`n = 2048`, and 17 against 6.7 MB for `n = 4096`. The two sizes cross at
`n ≈ 2300`. In computing time the exact mode was faster at every size
measured, so for the small groups this project aims at it is always the
better choice.

**Any number of parties.** The evaluation points are powers of a root of
unity, and the FFT works on `N` of them, with `N` a power of two. In exact
mode, when `n` is not a power of two, `N` is the next one and the parties
take the first `n` points. The other `N − n` values belong to nobody and the
Dealer erases them. Messages do not grow; only the Dealer works more
(0.18 ms for `n = 17`, against 0.11 ms for `n = 16`).

```mermaid
sequenceDiagram
    autonumber
    participant D as Dealer
    participant Pi as Party P_i
    participant Pj as Party P_j
    D->>Pi: public Deal (row roots, proof on ψ), via reliable broadcast
    D->>Pi: private row φ(x_i, Y), r(x_i, Y)
    Note over Pi: checks the row against its root and against ψ
    Pi->>Pj: Echo: φ(x_i, x_j), r(x_i, x_j) + Merkle paths
    Note over Pj: checks each Echo against P_i's row roots
    Pj->>Pi: Ready (enough valid Echo, or t+1 Ready)
    Note over Pi: with 2t+1 Ready: rebuild φ(X, x_i) from the Echo values
```

The public part of the Deal goes through **Bracha's reliable broadcast**
(with digests and a pull for parties that miss it), so a dealer that shows
different Deals to different parties cannot split the honest parties.
In exact mode an Echo that passes its checks is right, so a party
interpolates its share from `t + 1` of them. In FRI mode a few wrong values
could pass (the proof shows proximity, not equality), so shares are decoded
with **online Berlekamp–Welch**, which corrects them.

### The DKG on top

1. All `n` parties act as dealers at the same time: `n` AVSS instances run
   in parallel.
2. The parties agree on a set `Q` of `n − t` dealers whose AVSS finished.
   This uses **UAC**, a leader-based, **signature-free** consensus for
   partial synchrony (Fernández-Pinto, Bravo, Chockler, Gotsman, OPODIS
   2026), with the bounded-memory variant of its §6.
3. Each party adds up the shares it received from the dealers of `Q`. That
   sum is its share of the key; the key is the sum of the secrets of `Q`.

`Q` contains at least `t + 1` honest dealers, so the key is uniformly random
and unknown to the corrupt parties. Dealers that finish after `Q` is decided
are simply not needed.

### Network model

Partial synchrony (Dwork–Lynch–Stockmeyer): before an unknown time *GST*
the network may delay messages arbitrarily; after it, every message arrives
within `Δ`. Safety holds always; only termination waits for GST.

On a real network a node accepts connections only from the installed
addresses, but an address proves nothing by itself. Who is who is decided
only by cryptography (a completed HQC greeting, or a message that opens with
the pair's channel); a connection gets no protocol message until it proves
it, and what a stranger can make a node spend (memory, HQC work,
connections) is bounded: a greeting without a valid tag is dropped before
any HQC work, and at most one packet per connection waits to be processed,
however fast it is sent. The worst it can do is delay, like a slow network.

### Private, authenticated channels

Every pair of parties talks over a channel built only from post-quantum
primitives chosen by NIST: HQC (its standard is still in preparation) and
Ascon (already a standard).

- **Handshake:** HQC-128 in the KK pattern of Post-Quantum Noise. Each party
  has a long-term HQC key installed before deployment, and the KEM itself
  authenticates both ends, so **no signature scheme is needed**.
- **Greeting tags:** each pair also shares a key that only tags its
  greetings. A forged one is rejected with one MAC (≈ 3 µs) instead of
  ≈ 0.8 ms of HQC work. The key is made once, before launch (see
  [Quick start](#quick-start)).
- **Messages:** Ascon-AEAD128 (NIST SP 800-232, designed for constrained
  devices) with counter nonces, a replay filter and a key ratchet.
- **Renewal:** every pair greets once at deployment, all keys ratchet after
  each DKG, and every pair greets again every `K` DKGs (`K = 10` by default)
  or when a party reboots. A party that missed some DKGs ratchets as many
  times as it takes to catch up.
- **Check before use:** in every DKG both ends of a channel first exchange a
  25-byte `Ping`. If a peer has restarted and lost its keys, the pair greets
  again, and its messages wait unsealed until then.

Every message has a strict, hand-written byte encoding: lengths follow from
`(n, t, mode)`, field elements must be canonical, each message has exactly
one encoding, and a reader rejects bad bytes before allocating anything.
The session, sender, receiver and AVSS instance are authenticated as Ascon
associated data, so a frame cannot be replayed into another session,
instance or receiver.

## Quick start

Requires Rust ≥ 1.89 (needed by the `hqc-kem` crate).

```sh
git clone https://github.com/nicocamba/rp-dkg.git
cd rp-dkg
cargo test --release                       # the 338 tests
cargo run --release --bin dkg_demo         # a full DKG, n = 16, t = 3
cargo run --release --bin avss_demo        # one AVSS instance
DKG_VERBOSE=1 cargo run --release --bin dkg_demo   # narrate what happens underneath
```

On a real network (TCP, here on one machine):

```sh
cargo run --release --bin dkg_node -- cluster                          # 16 processes, one DKG
cargo run --release --bin dkg_node -- cluster --dkgs 3 --renew-every 2 # 3 DKGs, greeting every 2
cargo run --release --bin dkg_node -- cluster --n 14 --t 4 --dir target/cluster14   # any number of nodes
```

`cluster` writes a test deployment to `target/cluster` (addresses and public
keys of all nodes, each node's private seed, and its pair keys), starts one
`dkg_node run` process per node and checks that they agree on `Q` and that
their shares lie on one polynomial of degree `t`. If the folder already has a
deployment, `cluster` uses it and ignores `--n`: for another number of nodes,
give another `--dir`. Each node can also be started alone with
`dkg_node run --dir DIR --id I`, for example on different machines with
`keygen --host`. A node that restarts joins again at DKG `k` with
`--first-dkg k`.

Every pair of nodes also shares a secret key, used only to tag greetings
so that nobody else can make a node do HQC work. It is set up once, before
launch, in two steps: `dkg_node boxes --id I` seals a box for every other
node with that node's HQC public key (public, 4 437 bytes each), and
`dkg_node open-boxes --id I` opens the boxes sealed for `I`. Each pair has
two boxes, one each way, and its key mixes both halves: only the receiver
can open a box, so whoever carries the boxes learns nothing, and whoever
swaps them learns no key either (that pair simply cannot greet, which
shows). `keygen` does both steps for the test cluster.

The only file that must reach every node unchanged is `cluster.txt`
(indices, addresses and public keys). `dkg_node fingerprint` prints a
64-character hash of it; every node prints it when it starts, and
`run --expect HASH` refuses to start on any other. Nodes need fixed
addresses: `0.0.0.0` is refused, since connections are only accepted from
the installed addresses.

The demos never print shares or secrets, only who received a share. With
`DKG_VERBOSE=1` the runs narrate every phase (still without secret values).

More:

```sh
cargo run --release --example protocol_costs   # compute per sub-protocol, latency over modelled networks, memory
cargo run --release --example greeting_costs   # installation boxes, greeting tags, forged greetings
cargo run --release --example benchmark        # Deal and verification timings
cargo run --release --example sealed_cost      # bytes and time of sealing and greeting
cargo run --release --example consensus_cost   # messages of the consensus, good and bad cases
cargo run --example coverage                   # attack-matrix coverage report
DKG_SIM_SEEDS=20 cargo test --release --test security   # attacks with 20x more random schedules
```

Using the library directly:

```rust
use dkg_avss::protocol::avss::deal::ProximityMode;
use dkg_avss::runs::dkg::{run_dkg_parallel, Agreement, DkgFaultPlan};
use dkg_avss::simulator::Random;

let mut rng = rand::thread_rng();
// P_1..P_3 are corrupt and show different Deals to different parties.
let faults = DkgFaultPlan {
    byzantine_party_ids: vec![1, 2, 3],
    equivocating_dealers: vec![1, 2, 3],
    ..Default::default()
};
let out = run_dkg_parallel(&faults, ProximityMode::Exact, &mut Random::new(7), Agreement::default(), &mut rng)
    .expect("the DKG ends");
println!("agreed dealers: {:?}", out.agreed_dealers); // shares are never printed
```

## How it is tested

**338 tests**, none ignored, in three binaries plus unit tests:

| Folder | Question | Tests |
|---|---|---|
| `tests/correctness/` | Does it work when everybody is honest? (including 16 nodes over real TCP, one of them restarting between DKGs, and any number of parties, not only powers of two) | 66 |
| `tests/security/` | What if someone cheats? One file per message type an attacker controls. | 234 |
| `tests/regression/` | Do past attacks stay fixed, and does Rust still match the C++ reference byte for byte? | 9 |
| `src/` | Unit tests of internals (26), and of the `dkg_node` binary: installation, fingerprint, addresses (3) | 29 |

### The attack matrix

To know what has *not* been tested, attacks are organised as a matrix:
**30 entry points** (every message type a corrupt party can send, the
network, the packets and TCP connections of a real node, the decided set
`Q`, the final key) × **10 manipulations**:

`OMIT` · `DUP` · `ORDER` · `FORGE` · `EQUIV` · `SPOOF` · `REPLAY` · `MALF` · `FLOOD` · `LEAK`

Each of the 300 cells in [`tests/security/matrix.txt`](tests/security/matrix.txt)
states what must happen, or why it does not apply. Every security test
names the cells it covers with a `/// Covers:` line, and a test checks that
the tags and the matrix agree.

**Today all 206 cells that need a test are covered.** The other 94 do not
apply (for example, local computations cannot be spoofed).

Some examples of what the tests check:

- a dealer that sends different public Deals to each half of the parties,
  rows that do not match their commitment, or a proof far from the code;
- forged, duplicated, replayed or out-of-range Echo, Ready and broadcast
  messages; floods of early messages before the Deal arrives;
- leaders that stay silent or propose different sets to different parties;
  partitions before GST; bounded memory under consensus floods;
- frames that are dropped, duplicated, bit-flipped, redirected, spoofed or
  kept from an earlier session; random bytes (never a panic, one canonical
  encoding);
- **real network:** forged, replayed or reordered greetings; a stranger
  greeting as another party; floods of greetings (one HQC answer per peer
  per interval); connections that claim a party and never prove it, bad
  preambles, frame lengths of 4 GiB, too many connections; a connection cut
  in the middle of the DKG (through a proxy) that is resumed; senders that
  never stop (the DKG ends and the memory stays bounded); a party that
  restarts, or misses some DKGs, and gets its share in the next one; keys
  stolen after a DKG, which do not open what was recorded in it;
- **traffic analysis:** message sizes depend on the message type only,
  never on a secret (measured: the size tells an observer the type, which
  is documented, not hidden);
- **privacy:** two dealers with different secrets give `t` corrupt parties
  exactly the same rows, Echo values, `ψ` and FRI proof;
- **secret hygiene:** no type holding a secret prints it (`Debug` shows
  `{ .. }`), and all of them are wiped from memory when dropped (`zeroize`).

### Are the tests strong enough?

Security checks were removed from the code one at a time (**mutation
testing**) to confirm that some test fails each time. Where none did, a test
was added. This is how several precise adversarial schedules came to exist,
for example the one where ignoring a consensus lock would let two honest
parties decide differently.

### Byte-for-byte equality with the C++ reference

The project started in C++/NTL. `tools/cpp_exporter/` compiles the original
C++ library with a deterministic generator and dumps 1384 values (SHA-256,
Merkle, transcript, FFT, a complete Deal in both modes with the whole FRI
proof, Berlekamp–Welch). `tests/regression/CppVectors.rs` recomputes them in
Rust: 1383 are identical, and the remaining one differs on purpose (an
intentional improvement of the exact mode).

To regenerate the vectors (needs g++, NTL and GMP):

```sh
git worktree add ../rp-dkg-cpp cpp-reference      # the C++ reference, next to this checkout
sh tools/cpp_exporter/generate.sh ../rp-dkg-cpp
```

## Numbers

`n = 16`, `t = 3`, optimised build on a laptop.

| Operation | Exact mode | FRI mode |
|---|---|---|
| Deal (dealer side) | ≈ 0.1 ms | ≈ 0.35 ms |
| Verify a Deal (one party) | ≈ 0.02 ms | ≈ 0.45 ms |
| Public Deal | 1.3 KB | 42 KB |

A **complete DKG** (16 parallel AVSS, broadcast, consensus) exchanges
18 192 messages. In exact mode (private row 513 B, Echo 289 B, Ready 1 B) that is **2.26 MB in total, ≈ 141 KB sent per
party**, once sealed (26 bytes per message: instance, counter, tag;
+23 % over unsealed messages).

Channel setup: one HQC greeting per pair, 120 pairs, 1.87 MB in total
(≈ 117 KB per party, ≈ 1.9 ms of HQC per pair). With renewal every 10 DKGs
this adds about 11 % to the traffic of each DKG.

The consensus is cheap in the good case: 1 552 of those messages and 9 KB.
With 3 silent leaders it sends about 18 times more messages until an honest
leader is reached, which adds about 8 % to the bytes of the DKG.

Over **real TCP** on one machine (16 nodes in 16 processes): every node has
its share after ≈ 0.25 s (threads) to ≈ 0.7 s (processes), with ≈ 4.5 MB
sent in total, of which ≈ 1.9 MB are the 120 greetings. A DKG that reuses
the channels of the previous one takes a third of the time or less, and
about half the bytes.

### The whole protocol, sub-protocol by sub-protocol

Measured with `examples/protocol_costs.rs` on one fast laptop core
(`n = 16`, exact mode). Compute per node and per DKG, without channels:

| Sub-protocol | ms per node |
|---|---|
| Deal (once per node) | 0.11 |
| AVSS Echo and Ready (and the share) | 0.36 |
| Bracha Send, Echo and Ready, including the Deal check on delivery (0.11) | 0.39 |
| Consensus (UAC) | 0.02 |
| **Total** | **0.88** |

With the channels (HQC greeting, Ascon sealing) a node computes **2.5 ms
per DKG** and 16 ms in a DKG that greets (every 10 DKGs), sends 144 KB
(264 KB with greetings) and needs about 1 MB for the protocol state. On a
network, the DKG is bound by rounds, not compute: a DKG on existing
channels takes 10 one-way delays (2 to confirm the channels, 3 for Bracha,
2 for the AVSS, 3 for the consensus), and one that greets takes 12. In a
discrete-event model where every node is a processor running the measured
code:

| Network (one-way delay, uplink) | DKG with greetings | Next DKGs |
|---|---|---|
| none (compute only) | 20 ms | 3 ms |
| LAN (0.25 ms, 1 Gbit/s) | 21 ms | 4 ms |
| same country (10 ms, 100 Mbit/s) | 138 ms | 108 ms |
| same continent (25 ms) | 329 ms | 267 ms |
| intercontinental (75 ms) | 964 ms | 800 ms |

`n = 32` takes about as long (bound by delays); compute and bytes grow
with `n²` per node (`n = 64`: 50 ms and 3 MB per node and DKG). The model
has no packet loss nor TCP slow start. Not yet measured on embedded
hardware: a Raspberry Pi-class board (a few times slower per core) or any
small 64-bit Linux board is enough, with fixed addresses and about 10 MB of
memory per node.

## Code layout

The library is built in layers; each layer only uses the ones above it.

```
src/
  primitives/          layer 0: maths and hashes, no network
    field.rs           F_p, p = 2^128 - 2^68 - 2^67 - 2^66 + 1 (FFT-friendly)
    domain.rs, ntt.rs  roots of unity, FFT, evaluation on a grid
    polynomial.rs      Poly, BivPoly
    matrix.rs          rectangular matrices of field elements
    merkle.rs          SHA-256, position-bound Merkle trees
    transcript.rs      Fiat–Shamir
    reed_solomon.rs    online Berlekamp–Welch, degree checks
    fri_bivariate.rs   bivariate FRI
    hygiene.rs         secret_type!: hidden Debug, wipe on drop
    system_parameters.rs  default n, t and security level
  channel/             layer 1: private, authenticated links
    kem.rs             HQC-128 identities and keys
    handshake.rs       KK handshake
    pairkey.rs         one key per pair, sealed in HQC boxes, to tag greetings
    session.rs         Ascon-AEAD128, counters, replay filter, ratchet
    mesh.rs            the channels of every pair, renewal every K DKGs
  protocol/            layers 2–5 and 7: what each party runs
    broadcast.rs       Bracha reliable broadcast with digests and pull
    avss/deal.rs       the dealer
    avss/getshare.rs   verification, Echo, Ready, share reconstruction
    agreement/         UAC: adopt-commit and the view-based consensus
    dkg.rs             input, validity of Q, global share
    node.rs            layer 7, one party: all of the above, messages in, messages out
  wire/                layer 6: strict byte encoding and sealed header
  net/                 layer 8: one party on a real network
    packet.rs          Hello, Answer, Finish, Sealed, Ping: strict, bounded; greetings tagged
    party.rs           node + its own channels: greetings, sealing, resend (sans-IO)
    tcp.rs             TCP transport with std threads: framing, who may connect, when a connection is trusted
  simulator/           the network that moves n nodes: schedulers, adversaries, virtual time, sealed links
  runs/                complete runs with fault plans (what the demos and tests use)
  bin/                 avss_demo, dkg_demo, dkg_node (one node on TCP; keygen, boxes, open-boxes, fingerprint, run, cluster)
tests/                 correctness/, security/ (+ matrix.txt), regression/, common/
examples/              protocol_costs, benchmark, sealed_cost, consensus_cost, greeting_costs, coverage
tools/cpp_exporter/    test-vector generator against the C++ reference
```

Each party is a `Node`: it receives a message or a timer and answers with
what to send and which timers to set. It knows nothing about the network
(a "sans-IO" design), so the same node runs in the simulator or behind a
real transport. On a real network a `Party` wraps it with its own end of
every channel: bytes in, bytes out, still without sockets, so every attack
on it is tested in memory. The TCP transport only moves bytes: one thread
owns the party; each connection has a reader and a writer with a bounded
queue, so a peer that does not read is cut off instead of growing memory,
and the reader takes the next packet only when the last one has been
handled, so a peer that sends too fast is stopped by TCP itself.

The simulator runs everything in one thread: concurrency is the delivery
order chosen by a scheduler (`Fifo`, seeded `Random`, `Reverse`, `Slow`,
`PartialSync` with GST, `Δ` and partitions), so every run can be replayed
exactly from its seed. Adversaries play the corrupt parties (in the AVSS, in
the consensus) and the network itself (on the sealed bytes).

The code forbids `unsafe`, and impossible protocol states do not compile:
for instance, the challenge `α` only exists inside a verified Deal.

## Design choices

Where there were several reasonable options, they were compared before
choosing. The main ones:

| Question | Chosen | Main alternative, and why not |
|---|---|---|
| Degree proof below `n = 4096` | exact check on `ψ`'s coefficients | FRI everywhere: a public Deal about 30× larger for `n = 16`, slower to compute at every size measured, and only for powers of two |
| Reliable broadcast | Bracha with digests and pull | full message in every Echo: `n` times more bytes |
| Agreement on `Q` | UAC, signature-free, partial synchrony | asynchronous ACS with a common coin: more rounds and messages; kept as a future fallback |
| Authentication | HQC KEM in the KK pattern | post-quantum signatures: heavier, and lattice-based ones would add a second hardness assumption |
| Symmetric encryption | Ascon-AEAD128 | AES-GCM: needs hardware support to be fast and constant-time |
| Wire format | hand-written, strict | serde + postcard: lengths inside the bytes, several encodings per message |
| Key renewal | greet, ratchet each DKG, greet every K DKGs | greet every DKG (+86 % traffic) or only once (no healing after a key theft) |
| Transport for the demo | TCP with standard-library threads | `tokio`: scales to thousands of connections, not needed for `n = 16`, too heavy for a microcontroller |
| When a connection is trusted | after its first authentic packet (a 25-byte `Ping` on reconnection) | its claimed index: anyone could divert a party's messages; a full HQC greeting per connection: repeats the HQC work at every cut |
| Who may start a greeting | a 16-byte HMAC tag with a key per pair, made once from two HQC boxes (one each way) that only their receiver opens, checked before any HQC work | a resumption key after the first greeting: does not protect the first greeting nor one after a restart; keys chosen by the installer: the installer would know them |
| What must reach the nodes authentically | only `cluster.txt`, checked by its fingerprint; boxes may be swapped without revealing a key | an installer signature: needs a signature scheme and makes the installer a single point of failure; one box per pair: the boxes would need authenticity too |
| Who may connect | the installed addresses of the parties that dial; the first packet must prove something; the oldest waiting connection makes room | first come, first served: anyone can fill the slots |
| A peer that restarted | a `Ping` on every channel at the start of each DKG; greet again if it does not answer | an unauthenticated "I lost my keys" notice: anyone could force HQC work with it |
| Packets waiting to be processed | one per connection, with TCP backpressure | one bounded queue for all: a flooder fills it and honest messages stay out |
| Traffic analysis | measured and documented | padding everything to the largest message: about 10× the bytes |
| Secret hygiene | per type, with `zeroize` | a `Secret<T>` wrapper everywhere: enforced by the compiler, but much more invasive |

## Limitations and next steps

- **Security status.** The study of attacks on the implementation is closed
  for now: every cell of the attack matrix has a test or a reason, no
  finding of the audits is open, and every defence of the network layer has
  been removed on purpose to check that a test fails. Out of scope: timing
  and other side channels, physical attacks, an independent review of the
  `hqc-kem` release candidate, coverage-guided fuzzing and formal proofs.
- **Real network, first version.** The DKG runs over TCP between separate
  processes, with reconnection and channels kept across DKGs, but it has
  only been run on one machine, with millisecond timers. Next: slow links
  with frequent cuts (timers from milliseconds to hours), mission profiles
  (swarm, geostationary relay, ground stations), several machines.
- **A restart in the middle of a DKG** loses that DKG (the party counts among
  the `t` faulty ones); it is back in the next one.
- **Fixed retransmission period.** While undecided, the consensus repeats its
  messages at a fixed rate, which adds load to a network that is already
  slow. To be revisited with the slow links.
- **Deployment needs.** Only `cluster.txt` must arrive unchanged (compare
  its fingerprint over a trusted channel and start with `--expect`); nodes
  need fixed IP addresses. Before a real deployment: each node should
  create its own identity (today `keygen` creates all of them in one
  place, which is fine for a test bench), the testing flag
  `--print-share` should go, `t`, the mode and the session should join the
  fingerprint, and the key files need disk protection.
- **Denial of service.** A stranger without pair keys can no longer make a
  node do HQC work or use up a party's greeting turns, nor keep a party
  out by filling the connection slots (measured: the party gets in within
  about 120 ms during the attack). A corrupt participant can still delay
  its own greetings with the parties above it, and someone on the path can
  drop or relay packets (outside the network assumption).
- **FRI mode needs powers of two** (`n` and `t + 1`). How to lift this has not
  been studied; larger groups that do not fit use the exact mode.
- **Traffic analysis.** Message sizes reveal the message type (and so the
  progress of the protocol); they are not padded.
- **Network assumption.** The network of the mission (direct links, relays
  between satellites, ground stations) must eventually deliver messages
  between honest parties; how it routes them is outside the DKG, and relays
  are not DKG parties. The DKG never trusts the network with secrecy or
  integrity: channels are end-to-end, and a failing network can stall the
  DKG but not make it output a wrong key.
- **Outside this project.** The DKG ends when every party holds its share. It
  assumes an authentic list of public keys and at most `t` compromised
  parties: adding, replacing and removing nodes or their keys belongs to
  whoever runs the mission. Using the key without rebuilding it (deriving
  other keys from it, or threshold decryption) is a protocol on top, left as
  future work.
- **Not constant-time.** Neither this code nor its dependencies have been
  checked against timing or power side channels.
- **Best-effort wiping.** Stored secrets are wiped on drop, but temporary
  copies made by field arithmetic are not tracked.
- **Unsalted Merkle leaves.** With uniformly random 128-bit secrets this
  leaks nothing. Before sharing *small* values (see the structured key
  below), the leaves must be salted, otherwise `t` corrupt parties could
  check guesses offline.
- **Not yet on embedded hardware.** Next: `no_std` + `alloc`, a hardware
  random generator, and measurements of cycles and peak memory on an
  embedded target.
- **Later:** batched AVSS, and a key with the structure HQC needs (a binary
  vector of fixed weight) for threshold decryption.

## History of this repository

Until December 2026 this repository held the C++/NTL implementation of the
AVSS. The project then moved to Rust, which is now the only code on `main`.
The last C++ version is kept, unchanged, under the tag
[`cpp-reference`](https://github.com/nicocamba/rp-dkg/tree/cpp-reference),
and the Rust code is checked against it byte for byte.

The starting point was the AVSS prototype of
[Lyna27/projet-avss](https://github.com/Lyna27/projet-avss). An audit of
that prototype found four attacks that worked against it. The protocol was
then rebuilt step by step, following the paper, until all four fail, and
each one is now a regression test (`tests/regression/ProofsOfConcept.rs`).

## References

- D. Augot, O. Blazy, H. Delavenne, L.-B. Mallordy. *Bivariate Proximity Test-Based Asynchronous Verifiable Secret Sharing.* AFRICACRYPT 2025.
- D. Augot, S. Bordage, J. Nardi. *Efficient Multivariate Low-Degree Tests via Interactive Oracle Proofs of Proximity for Polynomial Codes.* Designs, Codes and Cryptography 91(3), 2023 (bivariate FRI, §7.3).
- Xing et al. *GoSSamer.* IEEE S&P 2026, IACR ePrint 2025/1516 (a similar exact check).
- E. Ben-Sasson, I. Bentov, Y. Horesh, M. Riabzev. *Fast Reed–Solomon Interactive Oracle Proofs of Proximity.* ICALP 2018.
- E. Ben-Sasson, D. Carmon, Y. Ishai, S. Kopparty, S. Saraf. *Proximity Gaps for Reed–Solomon Codes.* J. ACM 70(5), 2023.
- M. Ben-Or, R. Canetti, O. Goldreich. *Asynchronous Secure Computation.* STOC 1993 (online error correction).
- G. Bracha. *Asynchronous Byzantine Agreement Protocols.* Information and Computation, 1987.
- C. Dwork, N. Lynch, L. Stockmeyer. *Consensus in the Presence of Partial Synchrony.* J. ACM, 1988.
- Fernández-Pinto, Bravo, Chockler, Gotsman. *Optimal Signature-Free Consensus Made Simple.* OPODIS 2026 (UAC).
- I. Abraham, G. Stern. *Information Theoretic HotStuff.* OPODIS 2020.
- R. Gennaro, S. Jarecki, H. Krawczyk, T. Rabin. *Secure Distributed Key Generation for Discrete-Log Based Cryptosystems.* EUROCRYPT 1999.
- Y. Angel, B. Dowling, A. Hülsing, P. Schwabe, F. Weber. *Post Quantum Noise.* ACM CCS 2022.
- C. Aguilar Melchor et al. *Hamming Quasi-Cyclic (HQC).* [pqc-hqc.org](https://pqc-hqc.org/).
- NIST SP 800-232. *Ascon-Based Lightweight Cryptography Standards for Constrained Devices.* 2025.
- D. Bernhard, O. Pereira, B. Warinschi. *How Not to Prove Yourself: Pitfalls of the Fiat–Shamir Heuristic.* ASIACRYPT 2012.

## Provenance and license

This repository is a fork of [Lyna27/projet-avss](https://github.com/Lyna27/projet-avss).
The original code, by Lyna Ouali, implements the same paper and was the
starting point of this work.

No open-source license is included, because the original repository does
not grant one.

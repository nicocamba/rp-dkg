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

> **Status: research prototype.** The whole protocol runs, with every message
> encoded to bytes and sealed with post-quantum channels, but all parties
> live in one process and a simulator plays the network. It has not been
> reviewed by a third party and must not be used to protect real secrets.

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
the code requires `n ≥ 4t + 1` in FRI mode and `n ≥ 3t + 1` in exact mode):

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

- **exact** (`n < 512`): `ψ` is published as its `(t+1)²` coefficients and
  every party checks its own row against it. Smallest and fastest for small
  `n`.
- **bivariate FRI** (`n ≥ 512`): a proximity proof (Augot–Bordage–Nardi
  §7.3), whose size grows only logarithmically.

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
    Note over Pi: with 2t+1 Ready: decode φ(X, x_i) from the Echo values
```

The public part of the Deal goes through **Bracha's reliable broadcast**
(with digests and a pull for parties that miss it), so a dealer that shows
different Deals to different parties cannot split the honest parties.
Shares are decoded with **online Berlekamp–Welch**, so wrong values sent by
corrupt parties are corrected rather than trusted.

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

### Private, authenticated channels

Every pair of parties talks over a channel built only from post-quantum,
standardised primitives:

- **Handshake:** HQC-128 in the KK pattern of Post-Quantum Noise. Each party
  has a long-term HQC key installed before deployment, and the KEM itself
  authenticates both ends, so **no signature scheme is needed**.
- **Messages:** Ascon-AEAD128 (NIST SP 800-232, designed for constrained
  devices) with counter nonces, a replay filter and a key ratchet.
- **Renewal:** every pair greets once at deployment, all keys ratchet after
  each DKG, and every pair greets again every `K` DKGs (`K = 10` by default)
  or when a party reboots.

Every message has a strict, hand-written byte encoding: lengths follow from
`(n, t, mode)`, field elements must be canonical, each message has exactly
one encoding, and a reader rejects bad bytes before allocating anything.
The session, sender, receiver and AVSS instance are authenticated as Ascon
associated data, so a frame cannot be replayed into another session,
instance or receiver.

## Quick start

Requires Rust ≥ 1.85 (edition 2024).

```sh
git clone https://github.com/nicocamba/rp-dkg.git
cd rp-dkg
cargo test --release                       # the 249 tests
cargo run --release --bin dkg_demo         # a full DKG, n = 16, t = 3
cargo run --release --bin avss_demo        # one AVSS instance
DKG_VERBOSE=1 cargo run --release --bin dkg_demo   # narrate what happens underneath
```

The demos never print shares or secrets, only who received a share. With
`DKG_VERBOSE=1` the runs narrate every phase (still without secret values).

More:

```sh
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

**249 tests**, in three binaries plus unit tests:

| Folder | Question | Tests |
|---|---|---|
| `tests/correctness/` | Does it work when everybody is honest? | 53 |
| `tests/security/` | What if someone cheats? One file per message type an attacker controls. | 167 |
| `tests/regression/` | Do past attacks stay fixed, and does Rust still match the C++ reference byte for byte? | 9 |
| `src/` | Unit tests of internals | 20 |

### The attack matrix

To know what has *not* been tested, attacks are organised as a matrix:
**27 entry points** (every message type a corrupt party can send, the
network, the decided set `Q`, the final key) × **10 manipulations**:

`OMIT` · `DUP` · `ORDER` · `FORGE` · `EQUIV` · `SPOOF` · `REPLAY` · `MALF` · `FLOOD` · `LEAK`

Each of the 270 cells in [`tests/security/matrix.txt`](tests/security/matrix.txt)
states what must happen, or why it does not apply. Every security test
names the cells it covers with a `/// Covers:` line, and a test checks that
the tags and the matrix agree.

**Today all 184 cells that need a test are covered.** 84 do not apply (for
example, local computations cannot be spoofed), and 2 wait for a real
network (handshake flooding, traffic analysis).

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
| Public Deal / private row / Echo / Ready | 1281 / 513 / 289 / 1 B | larger proof |

A **complete DKG** (16 parallel AVSS, broadcast, consensus) exchanges
18 192 messages. In exact mode that is **2.26 MB in total, ≈ 141 KB sent per
party**, once sealed (26 bytes per message: instance, counter, tag;
+23 % over unsealed messages).

Channel setup: one HQC greeting per pair, 120 pairs, 1.87 MB in total
(≈ 117 KB per party, ≈ 10 ms of HQC per pair). With renewal every 10 DKGs
this adds about 11 % to the traffic of each DKG.

The consensus adds only `n²` short messages in the good case; with 3 silent
leaders it sends about 9 times more messages until an honest leader is
reached.

These timings come from a PC. They have not yet been measured on embedded
hardware.

## Code layout

The library is built in layers; each layer only uses the ones above it.

```
src/
  primitives/          layer 0: maths and hashes, no network
    field.rs           F_p, p = 2^128 - 2^68 - 2^67 - 2^66 + 1 (FFT-friendly)
    domain.rs, ntt.rs  roots of unity, FFT, evaluation on a grid
    polynomial.rs      Poly, BivPoly
    merkle.rs          SHA-256, position-bound Merkle trees
    transcript.rs      Fiat–Shamir
    reed_solomon.rs    online Berlekamp–Welch, degree checks
    fri_bivariate.rs   bivariate FRI
    hygiene.rs         secret_type!: hidden Debug, wipe on drop
  channel/             layer 1: private, authenticated links
    kem.rs             HQC-128 identities and keys
    handshake.rs       KK handshake
    session.rs         Ascon-AEAD128, counters, replay filter, ratchet
    mesh.rs            the channels of every pair, renewal every K DKGs
  protocol/            layers 2–5: what each party runs
    broadcast.rs       Bracha reliable broadcast with digests and pull
    avss/deal.rs       the dealer
    avss/getshare.rs   verification, Echo, Ready, share reconstruction
    agreement/         UAC: adopt-commit and the view-based consensus
    dkg.rs             input, validity of Q, global share
  wire/                layer 6: strict byte encoding and sealed header
  simulator/           the network: schedulers, adversaries, virtual time, sealed links
  runs/                complete runs with fault plans (what the demos and tests use)
  bin/                 avss_demo, dkg_demo
tests/                 correctness/, security/ (+ matrix.txt), regression/, common/
examples/              benchmark, sealed_cost, consensus_cost, coverage
tools/cpp_exporter/    test-vector generator against the C++ reference
```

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
| Degree proof for small `n` | exact check on `ψ`'s coefficients | FRI everywhere: about 10× larger for `n = 16` |
| Reliable broadcast | Bracha with digests and pull | full message in every Echo: `n` times more bytes |
| Agreement on `Q` | UAC, signature-free, partial synchrony | asynchronous ACS with a common coin: more rounds and messages; kept as a future fallback |
| Authentication | HQC KEM in the KK pattern | post-quantum signatures: heavier, and lattice-based ones would add a second hardness assumption |
| Symmetric encryption | Ascon-AEAD128 | AES-GCM: needs hardware support to be fast and constant-time |
| Wire format | hand-written, strict | serde + postcard: lengths inside the bytes, several encodings per message |
| Key renewal | greet, ratchet each DKG, greet every K DKGs | greet every DKG (+86 % traffic) or only once (no healing after a key theft) |
| Secret hygiene | per type, with `zeroize` | a `Secret<T>` wrapper everywhere: enforced by the compiler, but much more invasive |

## Limitations and next steps

- **Simulated network.** All parties run in one process. The bytes and
  frames are the ones that would travel, but sockets, process boundaries
  and real delays are still to come; the HQC greetings do not yet go
  through the simulated network.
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

- D. Augot, O. Blazy, H. Delavenne, B. Mallordy. *Bivariate Proximity Test-Based Asynchronous Verifiable Secret Sharing.* AFRICACRYPT 2025.
- D. Augot, S. Bordage, J. Nardi. *Efficient Multivariate Low-Degree Tests via Interactive Oracle Proofs of Proximity for Polynomial Codes.* Designs, Codes and Cryptography 91(3), 2023 (bivariate FRI, §7.3).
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

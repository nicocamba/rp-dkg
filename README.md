# Hash-Based Asynchronous VSS for a Post-Quantum DKG

C++ implementation of the bivariate, hash-based **Asynchronous Verifiable Secret Sharing (AVSS)** protocol of Augot, Blazy, Delavenne and Mallordy (AFRICACRYPT 2025). It is the building block for a **post-quantum Distributed Key Generation (DKG)**: a way for `n` parties to create a shared secret key that no single party ever holds. The DKG is the next step.

The code started from [Lyna27/projet-avss](https://github.com/Lyna27/projet-avss). An audit found four working attacks against that code. The protocol was then rebuilt step by step until all four attacks fail and the implementation follows the paper. Every attack is now a regression test.

This is part of the research project *Post-Quantum Secret Key Sharing: Algebraic Constructions and Applications to Resource-constrained Environments* (ISAE-SUPAERO).

> **Project status:** research prototype. All parties run in one process and messages are delivered by a simulator, not a network. The AVSS is complete and tested against Byzantine behaviour. The asynchronous DKG around it (reliable broadcast, agreement on the set of dealers) is designed but not implemented yet. This code has not been reviewed by a third party and must not be used to protect real secrets.

## Why this exists

The final goal is **threshold decryption for HQC**, the code-based KEM selected by NIST for post-quantum standardisation. In a threshold scheme the secret key is split among `n` parties, and any `t + 1` of them can decrypt together, while `t` or fewer learn nothing. Someone has to create that split key without ever seeing it whole. That is the role of a DKG, and every DKG is built on a **verifiable secret sharing** primitive.

Classical VSS schemes (Feldman, Pedersen) rely on discrete logarithms, which a quantum computer breaks. This AVSS uses **only a hash function** (SHA-256), so it stays secure against quantum attackers. It is also **asynchronous**: it makes no assumption about message delays, and it tolerates up to `t` malicious parties, possibly including the dealer.

## What the protocol guarantees

With `n` parties, at most `t` of them corrupt (the dealer may be one of them):

- **Secrecy.** If the dealer is honest, the `t` corrupt parties learn nothing about the secret.
- **Strong commitment.** If any honest party accepts the dealer, all honest parties end with shares of one single secret, even if the dealer and its accomplices cheat.
- **Termination.** If the dealer is honest, or if one honest party finishes, every honest party finishes, whatever the network delays.

## How it works

```text
Dealer                                            Party P_i (one of n)
------                                            --------------------
secret s
  |
  v
phi(X,Y), degree <= t in X and in Y, phi(0,0) = s
r(X,Y), random mask of the same shape
  |
  |  Merkle-commit every row of phi and of r
  |  alpha = Hash(context || commitments)        (Fiat–Shamir)
  |  psi = phi + alpha * r
  |  proof that psi has degree <= t in X and Y   (exact check or bivariate FRI)
  |
  |-- broadcast: commitments, proof ------------> check the proof
  |-- private:   row i of phi and of r ---------> check the row against its commitment
                                                         |
                       Echo: P_j sends P_i the value     |
                       phi(x_j, x_i) + 3 Merkle paths <--+--> each Echo is opened against
                                                         |    the committed rows of phi, r, psi
                                                         v
                                                  enough valid Echo -> Ready
                                                  2t+1 Ready -> rebuild column phi(X, x_i)
                                                         |
                                                         v
                                                  share_i = phi(0, x_i)
```

The shares `phi(0, x_1), ..., phi(0, x_n)` lie on one polynomial of degree `t` whose value at 0 is `s`. This is a Shamir sharing of `s`, obtained without trusting the dealer. The mask `r` hides `phi`. The challenge `alpha`, computed only after `phi` and `r` are committed, stops the dealer from using the mask to hide a bad `phi`.

The dealer proves the degree of `psi` in one of two ways:

- **Exact mode** (default when `n < 512`): the dealer publishes the whole `n x n` matrix of `psi`, and every party checks with an FFT that each row and column has degree at most `t`. It has no error probability and is cheaper for small `n`.
- **FRI mode** (default when `n >= 512`): a bivariate FRI proof ([ABN23, §7.3], as the paper specifies), which only shows that `psi` is *close* to a valid polynomial. Shares are therefore decoded with Berlekamp–Welch instead of plain interpolation.

The simulated DKG on top runs one AVSS per dealer and adds up the shares of the accepted dealers. Each party then holds a share of the sum of their secrets.

## From the original code to this one

The audit wrote four concrete attacks (proofs of concept, in [`audit/poc_attacks.cpp`](audit/poc_attacks.cpp)) against the original code. All four worked. None works now.

| Property | Original | Now |
|---|---|---|
| Secret hidden from `t` corrupt parties | No (PoC 1: `phi` had too few coefficients) | Yes |
| Merkle openings bound to a position | No (PoC 2) | Yes, with domain separation |
| Dealer proves the degree of what it shares | No (PoC 3: only `t+1` fixed columns were checked) | Yes: exact check or bivariate FRI |
| Fiat–Shamir bound to session, dealer and every commitment | Partly | Yes, one transcript |
| Echo values bound to a commitment | No (PoC 4: dealer and accomplice inject a wrong value) | Yes |
| Correct shares despite wrong values | No (blind interpolation) | Yes (exact check, or online decoding) |
| Robust to asynchronous delivery and malicious Echo | No | Yes |
| Tests | 5 honest scenarios | 18 tests, each scenario in both modes |

Main changes, in order:

1. **Field and domain.** A 128-bit prime `p = 2^128 - 2^68 - 2^67 - 2^66 + 1` with `2^66` dividing `p - 1`. The evaluation points are the roots of unity `x_i = ω^i`, which the FRI and the FFT need.
2. **Fiat–Shamir transcript.** One hash chain absorbs the session id, the dealer index, `n`, `t`, `p`, the points and every commitment, in order. A deal is valid in one session, for one dealer only.
3. **Bivariate FRI** as specified by the paper, replacing a check that looked at only `t + 1` columns.
4. **Committed Echo values.** Each Echo value is opened against the committed row of `phi`. Without this, the degree proof on `psi` said nothing about the values that make up the shares.
5. **Decoding.** In FRI mode, shares are decoded with Berlekamp–Welch over every received value, and `n >= 4t + 1` is required so that decoding always terminates.
6. **Asynchronous robustness.** The Echo sender comes from the authenticated channel, early Echo messages are buffered, and a party with a bad private row still recovers its share from the others.
7. **Exact mode, FFT, `alpha != 0`.** The cheaper exact check for small groups; an `O(n^2 log n)` FFT for evaluation and degree checks; and the rule `alpha != 0` (with `alpha = 0`, publishing `psi` would reveal `phi`).

The full reasoning behind each change, with the attacks, the deviations from the paper and the open problems, is in [`Registro_de_cambios.pdf`](Registro_de_cambios.pdf) (in Spanish).

### Deviations from the paper's figures

- **A.** The paper runs the proximity proof on column commitments, while parties check rows, and nothing links the two. Here the FRI runs directly on the row commitments that parties use.
- **B.** The paper commits to `phi` but never opens that commitment, which allows PoC 4. Here every Echo value is opened against it.
- **C, D, E** (FRI mode only). Decode instead of interpolating, send Ready after `n - t` valid Echo with `n >= 4t + 1`, and check the degree of one's own row. Together they guarantee that decoding succeeds and terminates.

A and B are our reading of the figures as written. They still need to be confirmed with the authors.

## Parameters

| | Value |
|---|---|
| Field | `F_p`, `p = 2^128 - 2^68 - 2^67 - 2^66 + 1` (128 bits, 2-adicity 66) |
| Parties and threshold | `n = 16`, `t = 3` |
| Evaluation points | `x_i = ω^i`, with `ω` of order exactly `n` |
| Hash | SHA-256 (own implementation, FIPS 180-4), Merkle trees with domain separation |
| Requirements | `n` a power of 2; exact mode `n >= 3t + 1`; FRI mode `n >= 4t + 1` and `t + 1` a power of 2 |
| FRI queries | 1067, for a soundness error below `2^-128` (paper, eq. 27) |

With `n = 16`, the exact mode accepts up to `t = 5`.

## Performance

One AVSS instance, unoptimised build, in milliseconds. "Receive" is the work of one party when the deal arrives.

| n | t | Deal (exact) | Deal (FRI) | Receive (exact) | Receive (FRI) |
|---|---|---|---|---|---|
| 16 | 3 | 2 | 6 | 1.4 | 12 |
| 64 | 15 | 29 | 50 | 16 | 51 |
| 256 | 63 | 502 | 761 | 265 | 137 |
| 512 | 127 | 2173 | 2985 | 980 | 179 |

Before the FFT, the deal for `n = 256` took 43 s. For `n = 16`, the exact proof is 4 KB, against 39 KB for the FRI proof.

## Repository layout

```text
.
├── avss_main.cpp                  # Demo: one AVSS instance
├── dkg_main.cpp                   # Demo: simulated DKG on top of AVSS
├── include/
│   ├── avss.hpp                   # AVSS interface and fault plan for tests
│   ├── dkg.hpp                    # DKG interface
│   └── protocolo_avss/
│       ├── deal.hpp               # Dealer
│       ├── getshare.hpp           # Party: deal check, Echo, Ready, share
│       └── auxiliares/            # Building blocks
│           ├── field.hpp          #   F_p and randomness
│           ├── domain.hpp         #   roots of unity ω^i
│           ├── ntt.hpp            #   FFT over the domain
│           ├── polynomial.hpp     #   univariate and bivariate polynomials
│           ├── reed_solomon.hpp   #   degree checks, Berlekamp–Welch
│           ├── merkle.hpp         #   SHA-256 and Merkle trees
│           ├── transcript.hpp     #   Fiat–Shamir transcript
│           ├── fri_bivariate.hpp  #   bivariate FRI
│           └── system_parameters.hpp
├── src/                           # Implementations, same structure
├── tests/                         # Byzantine scenarios and unit tests
├── audit/poc_attacks.cpp          # The four audit attacks, run as a test
├── docs/
│   ├── registro_cambios.html      # Source of the change log
│   └── generar_pdf.sh             # Rebuilds the PDF with headless Edge/Chrome
├── Registro_de_cambios.pdf        # Change log (Spanish)
└── CMakeLists.txt
```

Code comments are in Spanish.

## Requirements

- A C++17 compiler (GCC or Clang)
- CMake 3.20 or later and Ninja
- [NTL](https://libntl.org/) and GMP

On Windows, install them with [MSYS2](https://www.msys2.org/) and work from the **UCRT64** shell:

```sh
pacman -S --needed mingw-w64-ucrt-x86_64-gcc mingw-w64-ucrt-x86_64-cmake \
  mingw-w64-ucrt-x86_64-ninja mingw-w64-ucrt-x86_64-ntl mingw-w64-ucrt-x86_64-gmp
```

On Debian or Ubuntu:

```sh
sudo apt install g++ cmake ninja-build libntl-dev libgmp-dev
```

## Build and run

From the repository root:

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
./build/avss_demo        # one AVSS instance
./build/dkg_demo         # simulated DKG
ctest --test-dir build --output-on-failure
```

On Windows the executables end in `.exe`.

`avss_demo` prints the prime, the share of each party and whether `t + 1` shares rebuild the secret. `dkg_demo` prints the accepted dealers, each party's global share and the same reconstruction check. Neither prints a secret: the comparison is done internally.

## Tests

`ctest` runs 18 tests. Each Byzantine scenario runs once in exact mode and once in FRI mode, with three corrupt parties out of sixteen:

- **Dealer attacks:** invalid proofs, private rows that do not match their commitment, deals that arrive late.
- **Party attacks:** withheld Echo, forged Echo, Echo that differ by recipient, early and repeated Ready.
- **The four audit attacks** (`test_poc_attacks`): the test fails if any of them works again.
- **Unit tests** for the field and domain, the transcript, Merkle position binding, the FFT, Reed–Solomon decoding and the bivariate FRI.

[`tests/README.md`](tests/README.md) describes what each test checks.

These tests show that specific attacks fail. They are not a proof of security.

## Limitations

- **Single process.** There are no sockets and no real asynchrony: a simulator delivers the messages, in orders chosen by the tests.
- **The DKG is a sequential simulation.** It accepts the first `t + 1` dealers whose AVSS succeeds. A real asynchronous DKG needs the parties to agree on that set despite malicious parties and delays. This requires reliable broadcast, asynchronous common subset (ACS), binary agreement and a hash-based common coin. The design is in section 6 of the change log; the code is not written yet.
- **Merkle leaves have no salt.** This is fine for random field elements, but not for low-entropy values such as HQC key bits.
- **Scalar secrets only.** The structured secret key of HQC (a sparse binary vector) is not shared yet.
- **No independent review.** The deviations from the paper still need to be confirmed with its authors.

## Roadmap

1. Asynchronous DKG: reliable broadcast, ACS with binary agreement and a hash-based common coin, and a concurrent simulator.
2. Systematic security analysis of the complete DKG.
3. Distributed generation of a key with the structure HQC needs.

## References

- D. Augot, O. Blazy, H. Delavenne, B. Mallordy. *Bivariate Proximity Test-Based Asynchronous Verifiable Secret Sharing*. AFRICACRYPT 2025.
- D. Augot, S. Bordage, J. Nardi (ABN23). *Efficient Multivariate Low-Degree Tests via Interactive Oracle Proofs of Proximity for Polynomial Codes*. Designs, Codes and Cryptography 91(3), 2023 (bivariate FRI, §7.3).
- E. Ben-Sasson, I. Bentov, Y. Horesh, M. Riabzev. *Fast Reed–Solomon Interactive Oracle Proofs of Proximity* (FRI). ICALP 2018.
- E. Ben-Sasson, S. Kopparty, S. Saraf (BKS18). *Worst-Case to Average Case Reductions for the Distance to a Code*. ECCC TR18-090, 2018 (correlated agreement).
- E. Ben-Sasson, D. Carmon, Y. Ishai, S. Kopparty, S. Saraf. *Proximity Gaps for Reed–Solomon Codes*. J. ACM 70(5), 2023.
- G. Bracha. *Asynchronous Byzantine Agreement Protocols*. Information and Computation, 1987.
- M. Ben-Or, R. Canetti, O. Goldreich. *Asynchronous Secure Computation*. STOC 1993 (online error correction).
- D. Bernhard, O. Pereira, B. Warinschi. *How Not to Prove Yourself: Pitfalls of the Fiat–Shamir Heuristic*. ASIACRYPT 2012.
- HQC: [pqc-hqc.org](https://pqc-hqc.org/).

## Provenance and license

This repository is a fork of [Lyna27/projet-avss](https://github.com/Lyna27/projet-avss). The original code, by Lyna Ouali, implements the same paper and served as the starting point. Most of it has since been rewritten; [`Registro_de_cambios.pdf`](Registro_de_cambios.pdf) lists each change and why it was made.

No open-source license is included, because the original repository does not grant one.

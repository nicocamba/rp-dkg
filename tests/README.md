# DKG Byzantine Behavior Scenarios

This folder contains separate executable scenarios for the first DKG simulator. The normal all-honest run remains in `dkg_main.cpp`; these scenarios pass a fault plan to the same AVSS and DKG implementation instead of maintaining copied or modified protocol files.

## Model

All scenarios use `n = 16`, `t = 3`, the project's fixed FFT-friendly field and the evaluation points `x_i = ω^i`. Parties `P_1`, `P_2`, and `P_3` are marked Byzantine in the scenarios where some party misbehaves. The DKG simulator needs four accepted AVSS Dealers, so a failed Dealer is skipped and later parties are tried.

Every scenario runs twice, once per proximity mode (change 10): `Exact` (the Dealer publishes the whole `psi` and each party checks every row and column) and `Fri` (bivariate FRI). It must pass in both. Faults are injected at the message-delivery boundary or into the Dealer's proof. The regular AVSS verification functions still process each delivered message. The DKG test oracle uses shares from modeled honest parties only: it checks that all of them lie on one degree-t polynomial (stage 6) and that t+1 of them reconstruct the secret; it compares internally with the sum of accepted Dealer secrets and never prints that secret.

## Scenario files

- `three_invalid_dealers.cpp`: `P_1`–`P_3` corrupt their Dealer proof: in FRI mode they alter the final value of the FRI proof (stage 3); in exact mode they alter one value of the published `psi`. Their AVSS instances should be rejected; DKG should accept `P_4`–`P_7` and reconstruct successfully.
- `three_echo_withholders.cpp`: `P_1`–`P_3` withhold all outgoing Echo messages. The 13 other parties should provide enough valid openings and Ready messages for AVSS to finish.
- `three_forged_echoes.cpp`: `P_1`–`P_3` alter the `a_ij` value in every outgoing Echo. Receivers should reject the mismatching Merkle opening and continue with valid Echo messages.
- `three_equivocating_echoes.cpp`: `P_1`–`P_3` send valid Echo messages to odd-numbered recipients and altered messages to even-numbered recipients.
- `three_premature_ready.cpp`: `P_1`–`P_3` send Ready before processing Echo and repeat those Ready messages. AVSS should ignore duplicate senders and still derive valid shares.
- `three_bad_rows.cpp`: stage 6. Dealers `P_1`–`P_3` send `P_5`–`P_7` a private row that does not match its commitment. Those parties reject the row (`hon_d = 0`) and send no Echo, but keep the public commitments and obtain their share from the others' Echo; all 13 honest global shares must lie on one polynomial.
- `three_late_deals.cpp`: stage 6. `P_5`–`P_7` receive the Deal after the other parties' Echo phase. They must buffer those Echo messages, verify them when the Deal arrives, send their own Echo and finish with correct shares.
- `merkle_position_binding.cpp`: regression test for Merkle openings. An opening must prove a value at one specific position: swapped positions, padding positions, shortened paths and internal nodes presented as leaves are rejected. Also checks that `receive_echo` rejects an Echo carrying the valid opening of another party's position, and that `receive_deal` rejects a private row of `A` that belongs to another party (it does not match `c_phi_Y[i]`).
- `domain_parameters.cpp`: stage-0 checks on the prime (128 bits, prime, 2-adicity 66) and on the evaluation domain (ω of order exactly n, distinct non-zero points, `x_{i+n/2} = -x_i`, squaring maps the order-n domain onto the order-n/2 one, interpolation at 0, rejection of non-power-of-two sizes).
- `transcript_binding.cpp`: stage-1 Fiat–Shamir transcript checks: deterministic and injective encoding, order and label separation, chained challenges, unbiased index challenges; in both proximity modes, an honest Deal is accepted, but the same Deal is rejected under another session id, attributed to another Dealer or read under the other mode, and tampering with `c_r_Y`, `c_psi_Y` or `c_phi_Y` is rejected; `alpha` and the FRI challenges come from the same transcript a participant rebuilds.
- `fri_bivariate.cpp`: stage-2 bivariate FRI (ABN23 §7.3) unit tests: the fold matches the algebraic decomposition; honest proofs verify for several (n, k); functions of degree t+1, random functions, the PoC 3 junk column and a single wrong point are rejected; tampered proofs (final value, layer roots, fiber values, swapped paths, missing or extra openings, other transcript/query count/k/row root) are rejected.
- `echo_binding.cpp`: stage-4 regression test for PoC 4. Every Echo value `a` must open against the committed row of `phi` (`c_phi_Y[j]`, fixed before `alpha`). With an honest Dealer all Echo messages are accepted; an altered `a`, the `a` path of another position and a missing `a` path are rejected. It then replays PoC 4: a Dealer commits a junk row of `r` for `P_1` and an exact `psi` (so the FRI passes); `P_10` accepts the Deal but rejects both attacker options for `P_1`'s Echo (fake `a = psi - alpha b`, or the true `a` with the junk `b`), while the honest Echo of `P_2` is accepted.
- `reed_solomon.cpp`: stage-5 unit tests of the Reed–Solomon decoder: Berlekamp–Welch corrects up to (n−t−1)/2 errors (1 to 6 for n = 16, t = 3), rejects more errors than allowed, works on unordered subsets; codeword check; online decoding only answers once a polynomial agrees with 2t+1 values, never picks a wrong one.
- `getshare_decoding.cpp`: stage-5 regression test (FRI mode, the only one that decodes since change 12). A malicious Dealer commits one wrong value in the rows of `P_1`–`P_3` at `P_10`'s column; their Echo messages pass every Merkle check. Interpolating the first t+1 values (old `reconstruct`) gives a wrong share; the new `reconstruct` waits until 7 correct values (|V| = 10) and returns the correct share. Also: Ready is sent at |V| = n − t; a party given a wrong private row keeps the commitments and still obtains its share from the others' Echo; `init_participant` rejects n < 4t+1.
- `echo_robustness.cpp`: stage-6 regression test for issues 4 and 5. The Echo sender comes from the channel; an invalid Echo no longer blocks the sender's later valid one; a party cannot pass off another party's Echo as its own; Echo messages that arrive before the Deal are buffered and verified when it arrives (and may trigger Ready); a repeated Deal is ignored; a rejected Deal discards the buffer; a party with a wrong private row still fills V and gets its share.
- `exact_mode.cpp`: change 10. The default mode is exact for n = 16 and 256 and FRI for n = 512; an honest exact Deal publishes the 16×16 `psi` and no FRI proof and is accepted by all parties; a single wrong value out of 256 in `psi` is rejected by everyone (under the FRI it would pass with probability ≈ 2^-24); with an exact `psi` and one wrong committed value of `A` in `P_1`'s row, `P_1`'s Echo carrying it is rejected; PoC 3 and PoC 4 replayed in exact mode are rejected. Change 12: the exact mode uses the paper's GetShare: minimum n is 3t+1 (4t+1 with the FRI), so n = 16 accepts t = 5 in exact mode; Ready via Echo at |V| = 2t+1; with |V| = t+1 the exact mode interpolates the correct column while the FRI mode still waits; a full AVSS with n = 16, t = 5 and the 5 corrupt parties silent gives all 16 parties shares of one degree-5 polynomial that yields the secret.
- `ntt.cpp`: change 11. The FFT over the domain `ω^i` matches direct evaluation (n = 1..256) and its inverse undoes it; `evaluate_on_grid` matches pointwise `P.evaluate`; the FFT row check agrees with Lagrange interpolation; the FFT tensor check rejects a single changed value at any of the 256 positions, degree t+1 only in X (rows pass, columns do not), degree t+1 in Y and the PoC 3 junk column, accepts `X^t Y^t`, and agrees with checking every row and column with Lagrange.
- `audit/poc_attacks.cpp` (test `test_poc_attacks`): the four audit proofs of concept, run in FRI mode (the mode they target); the test fails if any attack works again.
- `test_support.hpp`: shared scenario runner; checks DKG success, accepted/rejected Dealer IDs, and the reconstruction result.

## Build and run

From the project root in the MSYS2 UCRT64 environment:

```sh
cmake -S . -B build -G Ninja
cmake --build build
ctest --test-dir build --output-on-failure
```

Each executable can also be run separately from the project root:

```sh
./build/test_three_invalid_dealers.exe
./build/test_three_echo_withholders.exe
./build/test_three_forged_echoes.exe
./build/test_three_equivocating_echoes.exe
./build/test_three_premature_ready.exe
./build/test_three_bad_rows.exe
./build/test_three_late_deals.exe
```

These are centralized simulations of selected Byzantine actions, not a network implementation or a proof that the protocol is secure. Each file isolates one behavior; the rest of each participant's modeled actions follow the protocol.

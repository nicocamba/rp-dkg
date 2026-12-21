// Reference-vector exporter for the C++ project (folder DKG).
//
// Uses the C++ library as is (it does not modify anything in DKG): with
// deterministic inputs (polynomials drawn from a fixed transcript) it computes
// SHA-256, Merkle trees, the transcript, the FFT, a full Deal in both modes,
// FRI, GetShare and Berlekamp-Welch, and writes them to a "key value" text
// file. The Rust test `tests/cpp_equivalence/CppVectors.rs` computes the same
// values and requires the file to be IDENTICAL, line by line.
//
// Build and run: tools/cpp_exporter/generate.sh
#include <cstdio>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <vector>

#include <NTL/ZZ.h>
#include <NTL/ZZ_p.h>

#include "protocolo_avss/auxiliares/domain.hpp"
#include "protocolo_avss/auxiliares/field.hpp"
#include "protocolo_avss/auxiliares/fri_bivariate.hpp"
#include "protocolo_avss/auxiliares/merkle.hpp"
#include "protocolo_avss/auxiliares/ntt.hpp"
#include "protocolo_avss/auxiliares/polynomial.hpp"
#include "protocolo_avss/auxiliares/reed_solomon.hpp"
#include "protocolo_avss/auxiliares/system_parameters.hpp"
#include "protocolo_avss/auxiliares/transcript.hpp"
#include "protocolo_avss/deal.hpp"
#include "protocolo_avss/getshare.hpp"

namespace {

using Mat = std::vector<std::vector<FieldElement>>;
std::ostringstream out;

std::string hex(const uint8_t* p, std::size_t len) {
    static const char* d = "0123456789abcdef";
    std::string s;
    for (std::size_t i = 0; i < len; ++i) { s += d[p[i] >> 4]; s += d[p[i] & 15]; }
    return s;
}
std::string hex(const Hash_type& h) { return hex(h.data(), h.size()); }
std::string hex(const FieldElement& x) {
    uint8_t b[16];
    NTL::BytesFromZZ(b, NTL::rep(x), 16);
    return hex(b, 16);
}
std::string hex(const MerklePath& p) {
    std::string s;
    for (const auto& h : p.siblings) s += hex(h);
    return s.empty() ? "-" : s;
}

void line(const std::string& k, const std::string& v) { out << k << " " << v << "\n"; }
void line(const std::string& k, const FieldElement& v) { line(k, hex(v)); }
void line(const std::string& k, const Hash_type& v) { line(k, hex(v)); }
void line(const std::string& k, std::size_t v) { line(k, std::to_string(v)); }

// Deterministic generator: successive challenges of a fixed transcript.
struct Gen {
    Transcript tr{"golden-vectors/gen"};
    FieldElement next() { return tr.challenge_field("coef"); }
    std::vector<FieldElement> vec(std::size_t n) {
        std::vector<FieldElement> v;
        for (std::size_t i = 0; i < n; ++i) v.push_back(next());
        return v;
    }
    // (kx x ky) coefficients, by rows: coef[i][j] of X^i Y^j.
    BivPoly biv(std::size_t kx, std::size_t ky) {
        BivPoly P;
        P.coeffs_X.resize(kx);
        for (std::size_t i = 0; i < kx; ++i)
            for (std::size_t j = 0; j < ky; ++j) NTL::SetCoeff(P.coeffs_X[i], static_cast<long>(j), next());
        return P;
    }
};

std::vector<uint8_t> bytes(const std::string& s) { return {s.begin(), s.end()}; }

void sec_sha() {
    line("sha.empty", hash_bytes(nullptr, 0));
    const std::string abc = "abc";
    line("sha.abc", hash_bytes(reinterpret_cast<const uint8_t*>(abc.data()), abc.size()));
    for (std::size_t len : {55u, 56u, 63u, 64u, 65u, 119u, 120u, 1000u}) {
        std::vector<uint8_t> m(len);
        for (std::size_t i = 0; i < len; ++i) m[i] = static_cast<uint8_t>(i * 7 + 3);
        line("sha.len" + std::to_string(len), hash_bytes(m.data(), m.size()));
    }
    // Official NIST vectors (FIPS 180-4, SHA-256 examples): the hand-written
    // SHA-256 of the C++ code had no known-answer test.
    const std::string m448 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    line("sha.nist448", hash_bytes(reinterpret_cast<const uint8_t*>(m448.data()), m448.size()));
    const std::string m896 = "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
    line("sha.nist896", hash_bytes(reinterpret_cast<const uint8_t*>(m896.data()), m896.size()));
    const std::vector<uint8_t> million(1000000, static_cast<uint8_t>('a'));
    line("sha.million_a", hash_bytes(million.data(), million.size()));
}

void sec_merkle(Gen& g) {
    const auto v = g.vec(16);
    line("merkle.leaf0", hash_element(v[0]));
    const std::string hello = "hello";
    line("merkle.leaf_hello", hash_leaf(reinterpret_cast<const uint8_t*>(hello.data()), hello.size()));
    line("merkle.node01", hash_node(hash_element(v[0]), hash_element(v[1])));
    const auto tree = MerkleTree::tree_field(v);
    line("merkle.root16", tree.root());
    for (std::size_t i : {0u, 5u, 15u}) line("merkle.path16." + std::to_string(i), hex(tree.path(i)));
    const std::vector<FieldElement> five(v.begin(), v.begin() + 5);
    const auto t5 = MerkleTree::tree_field(five);
    line("merkle.root5", t5.root());
    line("merkle.path5.4", hex(t5.path(4)));
    line("merkle.root1", MerkleTree::commit({v[7]}));
}

void sec_transcript(Gen& g) {
    Transcript tr("P");
    line("tr.init", tr.state());
    const std::string hello = "hello";
    tr.absorb_bytes("x", reinterpret_cast<const uint8_t*>(hello.data()), hello.size());
    tr.absorb_bytes("empty", nullptr, 0);
    tr.absorb_u64("u", 0x0102030405060708ULL);
    tr.absorb_zz("p", NTL::ZZ_p::modulus());
    tr.absorb_zz("zero", NTL::ZZ(0));
    tr.absorb_zz("thousand", NTL::ZZ(1000));
    tr.absorb_field("f", g.next());
    tr.absorb_fields("fs", g.vec(3));
    Hash_type c{};
    c[0] = 0xab; c[31] = 0xcd;
    tr.absorb_commitment("c", c);
    tr.absorb_commitments("cs", {c, Hash_type{}});
    line("tr.after_absorb", tr.state());
    line("tr.challenge_bytes", tr.challenge_bytes("cb"));
    line("tr.challenge_field", tr.challenge_field("cf"));
    std::string idx;
    for (std::size_t bound : {std::size_t{1}, std::size_t{3}, std::size_t{16}, std::size_t{256},
                              std::size_t{1000003}, (std::size_t{1} << 40) + 3,
                              (std::size_t{1} << 63) + 1}) {
        for (int k = 0; k < 4; ++k) idx += std::to_string(tr.challenge_index("ci", bound)) + ",";
    }
    line("tr.challenge_index", idx);
    line("tr.final", tr.state());
}

void sec_domain(Gen& g) {
    line("domain.omega16", root_of_unity(16));
    line("domain.omega2^62", root_of_unity(std::size_t{1} << 62));
    const auto x = make_evaluation_points(16);
    for (std::size_t i = 0; i < 16; ++i) line("domain.x" + std::to_string(i), x[i]);
    const auto c = g.vec(16);
    const auto e = ntt_evaluate(c, 16);
    for (std::size_t i = 0; i < 16; ++i) line("ntt.eval" + std::to_string(i), e[i]);
    const auto ys = g.vec(16);
    const auto ci = ntt_interpolate(ys);
    for (std::size_t i = 0; i < 16; ++i) line("ntt.interp" + std::to_string(i), ci[i]);
    std::vector<FieldElement> y4(x.begin(), x.begin() + 4);
    line("domain.interp0", interpolate_at_zero(x, ys, 4));
}

void dump_fri(const std::string& pre, const FriProof& pf) {
    for (std::size_t i = 0; i < pf.layer_roots.size(); ++i)
        line(pre + ".layer_root" + std::to_string(i), pf.layer_roots[i]);
    line(pre + ".final", pf.final_value);
    line(pre + ".l0.count", pf.layer0.size());
    for (const auto& [key, op] : pf.layer0)
        for (std::size_t s = 0; s < 4; ++s) {
            line(pre + ".l0." + std::to_string(key) + ".v" + std::to_string(s), op.values[s]);
            line(pre + ".l0." + std::to_string(key) + ".p" + std::to_string(s), hex(op.paths[s]));
        }
    for (std::size_t i = 0; i < pf.layers.size(); ++i) {
        line(pre + ".l" + std::to_string(i + 1) + ".count", pf.layers[i].size());
        for (const auto& [key, op] : pf.layers[i]) {
            const std::string k = pre + ".l" + std::to_string(i + 1) + "." + std::to_string(key);
            for (std::size_t s = 0; s < 4; ++s) line(k + ".v" + std::to_string(s), op.values[s]);
            line(k + ".path", hex(op.path));
        }
    }
}

Mat grid(const BivPoly& P, std::size_t n) { return evaluate_on_grid(P, n); }

// run_deal with fixed polynomials (the body of run_deal, step by step).
void sec_deal(Gen& g, ProximityMode mode) {
    const std::size_t n = SYSTEM_PARTICIPANTS, t = SYSTEM_THRESHOLD;
    const std::string pre = std::string("deal.") + proximity_mode_name(mode);
    AvssSessionContext ctx;
    ctx.session_id = bytes("golden");
    ctx.dealer_index = 2;
    ctx.proximity = mode;

    const BivPoly phi = g.biv(t + 1, t + 1);
    const BivPoly r = g.biv(t + 1, t + 1);
    const Mat A = grid(phi, n), B = grid(r, n);
    std::vector<Commitment> c_phi(n), c_r(n);
    for (std::size_t i = 0; i < n; ++i) { c_phi[i] = MerkleTree::commit(A[i]); c_r[i] = MerkleTree::commit(B[i]); }
    const auto x = make_evaluation_points(n);
    Transcript tr = start_avss_transcript(ctx, n, t, x);
    line(pre + ".transcript_start", tr.state());
    const FieldElement alpha = derive_alpha(tr, c_phi, c_r);
    for (std::size_t i = 0; i < n; ++i) {
        line(pre + ".c_phi" + std::to_string(i), c_phi[i]);
        line(pre + ".c_r" + std::to_string(i), c_r[i]);
    }
    line(pre + ".alpha", alpha);
    Mat W(n, std::vector<FieldElement>(n));
    for (std::size_t i = 0; i < n; ++i)
        for (std::size_t j = 0; j < n; ++j) W[i][j] = A[i][j] + alpha * B[i][j];
    for (std::size_t j = 0; j < n; ++j) line(pre + ".A0_" + std::to_string(j), A[0][j]);

    DealResult deal;
    deal.broadcast_data.c_phi_Y = c_phi;
    deal.broadcast_data.c_r_Y = c_r;
    if (mode == ProximityMode::Exact) {
        line(pre + ".psi_5_9", W[5][9]);
        deal.broadcast_data.psi = W;
    } else {
        std::vector<MerkleTree::Tree> rows(n);
        std::vector<Commitment> c_psi(n);
        for (std::size_t i = 0; i < n; ++i) { rows[i] = MerkleTree::tree_field(W[i]); c_psi[i] = rows[i].root(); }
        for (std::size_t i = 0; i < n; ++i) line(pre + ".c_psi" + std::to_string(i), c_psi[i]);
        absorb_psi_commitments(tr, c_psi);
        line(pre + ".queries", avss_fri_query_count(n, t));
        deal.broadcast_data.pi = fri_prove(W, rows, t + 1, avss_fri_query_count(n, t), tr);
        deal.broadcast_data.c_psi_Y = c_psi;
        dump_fri(pre + ".fri", deal.broadcast_data.pi);
    }
    line(pre + ".transcript_end", tr.state());
    deal.private_data.resize(n);
    for (std::size_t i = 0; i < n; ++i) { deal.private_data[i].a_i = A[i]; deal.private_data[i].b_i = B[i]; }

    // Full honest GetShare: Deal, Echo in order, Ready, reconstruction.
    std::vector<ParticipantState> P;
    std::vector<std::vector<EchoMessage>> E(n);
    for (std::size_t i = 0; i < n; ++i) {
        P.push_back(init_participant(i, n, t, ctx));
        E[i] = receive_deal(P[i], deal.broadcast_data, deal.private_data[i]).echoes;
    }
    std::string ready_order;
    std::vector<bool> ready(n, false);
    for (std::size_t s = 0; s < n; ++s)
        for (std::size_t rcv = 0; rcv < n; ++rcv) {
            if (rcv == s) continue;
            if (receive_echo(P[rcv], s, E[s][rcv < s ? rcv : rcv - 1])) {
                ready[rcv] = true;
                ready_order += std::to_string(rcv) + "@" + std::to_string(P[rcv].V.size()) + ",";
            }
        }
    line(pre + ".echo_ready", ready_order);
    for (std::size_t s = 0; s < n; ++s)
        if (ready[s])
            for (std::size_t rcv = 0; rcv < n; ++rcv) receive_rdy(P[rcv], s);
    line(pre + ".echo_P1_to_P10.path_psi", hex(E[0][8].path_psi));
    FieldElement zero;
    NTL::conv(zero, 0L);
    for (std::size_t i = 0; i < n; ++i) {
        const auto res = reconstruct(P[i]);
        line(pre + ".share" + std::to_string(i), res ? hex(NTL::eval(res->phi_share, zero)) : "none");
    }
    line(pre + ".secret", phi.evaluate(zero, zero));
}

void sec_fri32(Gen& g) {
    const std::size_t n = 32, k = 8;
    const Mat M = grid(g.biv(k, k), n);
    std::vector<MerkleTree::Tree> trees;
    std::vector<Commitment> roots;
    for (const auto& row : M) { trees.push_back(MerkleTree::tree_field(row)); roots.push_back(trees.back().root()); }
    Transcript tr("fri-golden");
    tr.absorb_commitments("rows", roots);
    const std::size_t q = 40;
    const FriProof pf = fri_prove(M, trees, k, q, tr);
    dump_fri("fri32", pf);
    line("fri32.transcript_end", tr.state());
    line("fri32.query_count_16_3", fri_query_count(16, 3, 128));
    line("fri32.query_count_32_7", fri_query_count(32, 7, 128));
    line("fri32.query_count_1024_255", fri_query_count(1024, 255, 128));
}

void sec_rs(Gen& g) {
    const auto x = make_evaluation_points(16);
    const auto c = g.vec(4);
    Uni_Poly f;
    for (long i = 0; i < 4; ++i) NTL::SetCoeff(f, i, c[static_cast<std::size_t>(i)]);
    std::vector<FieldElement> ys;
    for (const auto& xi : x) ys.push_back(NTL::eval(f, xi));
    for (std::size_t k : {2u, 7u, 12u, 13u}) ys[k] += g.next();
    auto dec = rs_decode(x, ys, 3, 6);
    std::string s;
    if (dec) for (long i = 0; i <= NTL::deg(*dec); ++i) s += hex(NTL::coeff(*dec, i)) + ",";
    line("rs.decode", dec ? s : "none");
    line("rs.decode_too_few", rs_decode(x, ys, 3, 3) ? "some" : "none");
    auto on = rs_online_decode(std::vector<FieldElement>(x.begin(), x.begin() + 11),
                               std::vector<FieldElement>(ys.begin(), ys.begin() + 11), 3, 3);
    line("rs.online11", on ? "some" : "none");
    auto on16 = rs_online_decode(x, ys, 3, 3);
    std::string s2;
    if (on16) for (long i = 0; i <= NTL::deg(*on16); ++i) s2 += hex(NTL::coeff(*on16, i)) + ",";
    line("rs.online16", on16 ? s2 : "none");
}

} // namespace

int main(int argc, char** argv) {
    init_field(system_prime());
    Gen g;
    sec_sha();
    sec_merkle(g);
    sec_transcript(g);
    sec_domain(g);
    sec_deal(g, ProximityMode::Exact);
    sec_deal(g, ProximityMode::Fri);
    sec_fri32(g);
    sec_rs(g);
    if (argc > 1) {
        FILE* f = std::fopen(argv[1], "wb");
        if (!f) return 1;
        const std::string s = out.str();
        std::fwrite(s.data(), 1, s.size(), f);
        std::fclose(f);
    } else {
        std::cout << out.str();
    }
    return 0;
}

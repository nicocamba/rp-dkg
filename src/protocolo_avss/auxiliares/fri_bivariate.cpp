#include "protocolo_avss/auxiliares/fri_bivariate.hpp"

#include <cmath>
#include <stdexcept>
#include <NTL/ZZ.h>
#include <NTL/ZZ_p.h>

#include "protocolo_avss/auxiliares/domain.hpp"

namespace {

using Matrix = std::vector<std::vector<FieldElement>>;

// Número de rondas r = log2(k), comprobando las condiciones de [ABN23, Thm. 3].
std::size_t num_rounds(std::size_t n, std::size_t k) {
    if (!is_power_of_two(n) || !is_power_of_two(k) || k < 2 || k > n)
        throw std::invalid_argument("FRI: n and k must be powers of two with 2 <= k <= n.");
    std::size_t r = 0;
    while ((std::size_t{1} << r) < k) ++r;
    return r;
}

// Fibra de la posición (fa, fb) de una capa de tamaño 2h x 2h.
std::array<FieldElement, 4> fiber_of(const Matrix& f, std::size_t fa, std::size_t fb, std::size_t h) {
    return {f[fa][fb], f[fa + h][fb], f[fa][fb + h], f[fa + h][fb + h]};
}

// Inicio común del transcript del FRI (probador y verificador).
void absorb_fri_parameters(Transcript& tr, std::size_t n, std::size_t k, std::size_t queries) {
    tr.absorb_u64("fri.n", n);
    tr.absorb_u64("fri.k", k);
    tr.absorb_u64("fri.queries", queries);
}

struct Challenge { FieldElement p1, p2; };

Challenge draw_challenge(Transcript& tr) {
    Challenge c;
    c.p1 = tr.challenge_field("fri.p1");
    c.p2 = tr.challenge_field("fri.p2");
    return c;
}

} // namespace

double fri_proximity_delta(std::size_t n, std::size_t t) {
    if (t >= n) throw std::invalid_argument("FRI: t must be < n.");
    const double d = static_cast<double>(n - t);
    const double nn = static_cast<double>(n);
    return (d * d - 1.0) / (6.0 * nn * nn);
}

std::size_t fri_query_count(std::size_t n, std::size_t t, unsigned security_bits) {
    // eps = 1/(72 log n)  =>  2 eps log n = 1/36   (paper AVSS, Sec. 4.3).
    const double base = 1.0 - fri_proximity_delta(n, t) + 1.0 / 36.0;
    if (base >= 1.0)
        throw std::invalid_argument("FRI: delta too small for this (n, t).");
    const double per_query_bits = -std::log2(base);
    return static_cast<std::size_t>(
        std::ceil((static_cast<double>(security_bits) + 3.0) / per_query_bits));
}

FieldElement fold_fiber(const std::array<FieldElement, 4>& v,
                        const FieldElement& x, const FieldElement& y,
                        const FieldElement& p1, const FieldElement& p2) {
    FieldElement two;
    NTL::conv(two, 2L);
    const FieldElement inv2 = NTL::inv(two);
    // Plegado en X: de f(x,.) y f(-x,.) a [parte par] + p1 [parte impar]:
    //   (f(x,.) + f(-x,.))/2 = E(x^2,.),  (f(x,.) - f(-x,.))/(2x) = O(x^2,.)
    const FieldElement inv_x = NTL::inv(x);
    auto fold_x = [&](const FieldElement& at_x, const FieldElement& at_minus_x) {
        return (at_x + at_minus_x) * inv2 + p1 * (at_x - at_minus_x) * inv2 * inv_x;
    };
    const FieldElement at_y = fold_x(v[0], v[1]);        // en  y
    const FieldElement at_minus_y = fold_x(v[2], v[3]);  // en -y
    // Mismo plegado en Y con p2:
    //   resultado = g00 + p1 g10 + p2 (g01 + p1 g11)  evaluado en (x^2, y^2).
    const FieldElement inv_y = NTL::inv(y);
    return (at_y + at_minus_y) * inv2 + p2 * (at_y - at_minus_y) * inv2 * inv_y;
}

Hash_type hash_fiber(const std::array<FieldElement, 4>& values) {
    const long width = NTL::NumBytes(NTL::ZZ_p::modulus());
    std::vector<uint8_t> buf(static_cast<std::size_t>(4 * width), 0u);
    for (std::size_t s = 0; s < 4; ++s)
        NTL::BytesFromZZ(buf.data() + s * width, NTL::rep(values[s]), width);
    return hash_leaf(buf.data(), buf.size());
}

FriProof fri_prove(const Matrix& evals,
                   const std::vector<MerkleTree::Tree>& row_trees,
                   std::size_t k, std::size_t num_queries, Transcript& tr) {
    const std::size_t n = evals.size();
    const std::size_t r = num_rounds(n, k);
    if (row_trees.size() != n)
        throw std::invalid_argument("FRI prove: one row tree per row is required.");
    for (const auto& row : evals)
        if (row.size() != n) throw std::invalid_argument("FRI prove: evals must be n x n.");

    absorb_fri_parameters(tr, n, k, num_queries);

    // layers[i] = f_i en su dominio N_i x N_i (N_i = n / 2^i); trees[i] para i >= 1.
    std::vector<Matrix> layers{evals};
    std::vector<MerkleTree::Tree> trees(r);  // trees[0] no se usa (capa 0 = filas)
    FriProof proof;

    FieldElement omega_i = root_of_unity(n);
    for (std::size_t i = 0; i < r; ++i) {
        const Challenge ch = draw_challenge(tr);
        const Matrix& cur = layers[i];
        const std::size_t h = cur.size() / 2;

        // f_{i+1}(x^2, y^2) = Fold[f_i, p_i] a partir de la fibra (+-x, +-y).
        std::vector<FieldElement> pw(h);
        NTL::conv(pw[0], 1L);
        for (std::size_t a = 1; a < h; ++a) pw[a] = pw[a - 1] * omega_i;
        Matrix next(h, std::vector<FieldElement>(h));
        for (std::size_t fa = 0; fa < h; ++fa)
            for (std::size_t fb = 0; fb < h; ++fb)
                next[fa][fb] = fold_fiber(fiber_of(cur, fa, fb, h), pw[fa], pw[fb], ch.p1, ch.p2);

        if (i + 1 < r) {
            // Compromiso de f_{i+1}: una hoja por fibra de la capa i+1.
            const std::size_t h2 = h / 2;
            std::vector<Hash_type> leaves;
            leaves.reserve(h2 * h2);
            for (std::size_t fa = 0; fa < h2; ++fa)
                for (std::size_t fb = 0; fb < h2; ++fb)
                    leaves.push_back(hash_fiber(fiber_of(next, fa, fb, h2)));
            trees[i + 1] = MerkleTree::build(leaves);
            proof.layer_roots.push_back(trees[i + 1].root());
            tr.absorb_commitment("fri.layer_root", proof.layer_roots.back());
        } else {
            // f_r debería ser constante: se envía su valor en claro.
            proof.final_value = next[0][0];
            tr.absorb_field("fri.final", proof.final_value);
        }
        layers.push_back(std::move(next));
        omega_i = omega_i * omega_i;  // generador del dominio siguiente
    }

    // Consultas: puntos uniformes de L x L; se abren las fibras de su cadena.
    proof.layers.resize(r - 1);
    for (std::size_t q = 0; q < num_queries; ++q) {
        const std::size_t idx = tr.challenge_index("fri.query", n * n);
        std::size_t a = idx / n, b = idx % n;
        for (std::size_t i = 0; i < r; ++i) {
            const std::size_t h = layers[i].size() / 2;
            const std::size_t fa = a % h, fb = b % h, key = fa * h + fb;
            if (i == 0) {
                if (!proof.layer0.count(key)) {
                    FriLayer0Opening op;
                    op.values = fiber_of(layers[0], fa, fb, h);
                    for (std::size_t s = 0; s < 4; ++s)
                        op.paths[s] = row_trees[fa + (s & 1) * h].path(fb + (s >> 1) * h);
                    proof.layer0.emplace(key, std::move(op));
                }
            } else if (!proof.layers[i - 1].count(key)) {
                FriLayerOpening op;
                op.values = fiber_of(layers[i], fa, fb, h);
                op.path = trees[i].path(key);
                proof.layers[i - 1].emplace(key, std::move(op));
            }
            a = fa;
            b = fb;
        }
    }
    return proof;
}

bool fri_verify(const FriProof& proof,
                const std::vector<Commitment>& row_roots,
                std::size_t n, std::size_t k, std::size_t num_queries,
                Transcript& tr) {
    std::size_t r;
    try {
        r = num_rounds(n, k);
    } catch (const std::invalid_argument&) {
        return false;
    }
    if (row_roots.size() != n || proof.layer_roots.size() != r - 1 ||
        proof.layers.size() != r - 1)
        return false;

    // Rehace el transcript: mismos retos que vio el probador.
    absorb_fri_parameters(tr, n, k, num_queries);
    std::vector<Challenge> ch(r);
    for (std::size_t i = 0; i < r; ++i) {
        ch[i] = draw_challenge(tr);
        if (i + 1 < r)
            tr.absorb_commitment("fri.layer_root", proof.layer_roots[i]);
        else
            tr.absorb_field("fri.final", proof.final_value);
    }

    std::vector<FieldElement> omega(r);
    omega[0] = root_of_unity(n);
    for (std::size_t i = 1; i < r; ++i) omega[i] = omega[i - 1] * omega[i - 1];

    // Cada fibra abierta se verifica (Merkle) una sola vez; además se cuenta
    // qué fibras usan las consultas para rechazar aperturas sobrantes.
    std::map<std::size_t, bool> ok0;
    std::vector<std::map<std::size_t, bool>> ok(r - 1);

    for (std::size_t q = 0; q < num_queries; ++q) {
        const std::size_t idx = tr.challenge_index("fri.query", n * n);
        std::size_t a = idx / n, b = idx % n;
        FieldElement expected;  // valor de f_i en (a,b) según el plegado anterior
        for (std::size_t i = 0; i < r; ++i) {
            const std::size_t h = (n >> i) / 2;
            const std::size_t fa = a % h, fb = b % h, key = fa * h + fb;
            const std::array<FieldElement, 4>* values = nullptr;

            if (i == 0) {
                const auto it = proof.layer0.find(key);
                if (it == proof.layer0.end()) return false;
                if (!ok0.count(key)) {
                    for (std::size_t s = 0; s < 4; ++s) {
                        const std::size_t row = fa + (s & 1) * h, col = fb + (s >> 1) * h;
                        if (!verify_path(row_roots[row], hash_element(it->second.values[s]),
                                         col, n, it->second.paths[s]))
                            return false;
                    }
                    ok0[key] = true;
                }
                values = &it->second.values;
            } else {
                const auto it = proof.layers[i - 1].find(key);
                if (it == proof.layers[i - 1].end()) return false;
                if (!ok[i - 1].count(key)) {
                    if (!verify_path(proof.layer_roots[i - 1], hash_fiber(it->second.values),
                                     key, h * h, it->second.path))
                        return false;
                    ok[i - 1][key] = true;
                }
                values = &it->second.values;
                // Coherencia entre rondas: f_i(a,b) = Fold[f_{i-1}, p_{i-1}](a,b).
                const std::size_t sel = (a >= h ? 1 : 0) + (b >= h ? 2 : 0);
                if ((*values)[sel] != expected) return false;
            }

            expected = fold_fiber(*values, NTL::power(omega[i], static_cast<long>(fa)),
                                  NTL::power(omega[i], static_cast<long>(fb)),
                                  ch[i].p1, ch[i].p2);
            a = fa;
            b = fb;
        }
        // Última ronda: el plegado debe ser la constante beta.
        if (expected != proof.final_value) return false;
    }

    // Solo se aceptan aperturas que alguna consulta necesita (prueba canónica).
    if (ok0.size() != proof.layer0.size()) return false;
    for (std::size_t i = 0; i + 1 < r; ++i)
        if (ok[i].size() != proof.layers[i].size()) return false;
    return true;
}

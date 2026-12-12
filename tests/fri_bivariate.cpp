// Etapa 2: FRI bivariado [ABN23, Sec. 7.3]. Completitud, rechazo de funciones
// lejos de RS (x) RS y rechazo de pruebas manipuladas.
#include <iostream>
#include <string>
#include <vector>

#include <NTL/ZZ_pX.h>

#include "protocolo_avss/auxiliares/domain.hpp"
#include "protocolo_avss/auxiliares/fri_bivariate.hpp"
#include "protocolo_avss/auxiliares/polynomial.hpp"
#include "protocolo_avss/auxiliares/system_parameters.hpp"

namespace {

using Matrix = std::vector<std::vector<FieldElement>>;
int failures = 0;

void check(bool condition, const std::string& what) {
    std::cout << (condition ? "[PASS] " : "[FAIL] ") << what << "\n";
    if (!condition) ++failures;
}

// Polinomio con grado < kx en X y < ky en Y.
BivPoly random_poly(std::size_t kx, std::size_t ky) {
    BivPoly P;
    P.coeffs_X.resize(kx);
    for (auto& c : P.coeffs_X) NTL::random(c, static_cast<long>(ky));
    return P;
}

Matrix grid(const BivPoly& P, const std::vector<FieldElement>& x) {
    Matrix M(x.size(), std::vector<FieldElement>(x.size()));
    for (std::size_t a = 0; a < x.size(); ++a)
        for (std::size_t b = 0; b < x.size(); ++b) M[a][b] = P.evaluate(x[a], x[b]);
    return M;
}

struct Committed {
    std::vector<MerkleTree::Tree> trees;
    std::vector<Commitment> roots;
};

Committed commit_rows(const Matrix& M) {
    Committed c;
    for (const auto& row : M) {
        c.trees.push_back(MerkleTree::tree_field(row));
        c.roots.push_back(c.trees.back().root());
    }
    return c;
}

// Transcript de contexto común: la etiqueta y las raíces de fila ya absorbidas.
Transcript context(const std::vector<Commitment>& roots, const std::string& label = "fri-test") {
    Transcript tr(label);
    tr.absorb_commitments("rows", roots);
    return tr;
}

FriProof prove(const Matrix& M, const Committed& c, std::size_t k, std::size_t q) {
    Transcript tr = context(c.roots);
    return fri_prove(M, c.trees, k, q, tr);
}

bool verify(const FriProof& pf, const Committed& c, std::size_t n, std::size_t k, std::size_t q,
            const std::string& label = "fri-test") {
    Transcript tr = context(c.roots, label);
    return fri_verify(pf, c.roots, n, k, q, tr);
}

bool run(const Matrix& M, std::size_t k, std::size_t q) {
    const Committed c = commit_rows(M);
    return verify(prove(M, c, k, q), c, M.size(), k, q);
}

// Fold calculado "a mano" con la descomposición g_{e1 e2} de los coeficientes.
void test_fold_matches_decomposition() {
    const std::size_t k = 8;
    const BivPoly f = random_poly(k, k);
    const FieldElement x = random_element(), y = random_element();
    const FieldElement p1 = random_element(), p2 = random_element();
    const std::array<FieldElement, 4> v = {f.evaluate(x, y), f.evaluate(-x, y),
                                           f.evaluate(x, -y), f.evaluate(-x, -y)};
    FieldElement expected;
    NTL::conv(expected, 0L);
    const FieldElement u = x * x, w = y * y;
    for (std::size_t i = 0; i < k; ++i)
        for (long j = 0; j < static_cast<long>(k); ++j) {
            // c_{i,j} X^i Y^j aporta a g_{i%2, j%2} el monomio u^(i/2) w^(j/2).
            FieldElement term = NTL::coeff(f.coeffs_X[i], j) *
                NTL::power(u, static_cast<long>(i / 2)) * NTL::power(w, j / 2);
            if (i % 2) term *= p1;
            if (j % 2) term *= p2;
            expected += term;
        }
    check(fold_fiber(v, x, y, p1, p2) == expected,
          "fold_fiber = g00 + p1 g10 + p2 g01 + p1 p2 g11 en (x^2, y^2)");
}

void test_parameters() {
    const double d = fri_proximity_delta(16, 3);
    check(d > 0.1093 && d < 0.1094, "delta(16,3) = ((n-t)^2 - 1)/(6 n^2) = 168/1536");
    const std::size_t q = fri_query_count(16, 3, 128);
    std::cout << "       consultas para 2^-128 con n=16, t=3: " << q << "\n";
    check(q >= 1000 && q <= 1100, "fri_query_count(16, 3, 128) ~ 1067 (paper, ec. 27)");
}

void test_completeness() {
    struct Case { std::size_t n, k; };
    for (const Case cs : {Case{16, 4}, Case{16, 2}, Case{32, 8}, Case{64, 16}, Case{16, 16}}) {
        const auto x = make_evaluation_points(cs.n);
        const Matrix M = grid(random_poly(cs.k, cs.k), x);
        // k = n (tasa 1) no tiene radio de proximidad: solo se prueba completitud.
        const std::size_t q = cs.k < cs.n ? fri_query_count(cs.n, cs.k - 1, 128) : 64;
        check(run(M, cs.k, q),
              "honesto acepta: n=" + std::to_string(cs.n) + ", k=" + std::to_string(cs.k));
    }
}

void test_soundness() {
    const std::size_t n = SYSTEM_PARTICIPANTS, t = SYSTEM_THRESHOLD, k = t + 1;
    const std::size_t q = fri_query_count(n, t, 128);
    const auto x = make_evaluation_points(n);

    check(!run(grid(random_poly(k + 1, k), x), k, q), "grado t+1 en X se rechaza");
    check(!run(grid(random_poly(k, k + 1), x), k, q), "grado t+1 en Y se rechaza");
    check(!run(grid(random_poly(n, n), x), k, q), "polinomio de grado n-1 (aleatorio) se rechaza");

    // PoC 3 de la auditoría: basura en la columna t+1 de todas las filas.
    Matrix M = grid(random_poly(k, k), x);
    const FieldElement junk = random_element();
    for (std::size_t a = 0; a < n; ++a) M[a][t + 1] += junk;
    check(!run(M, k, q), "PoC 3: basura en la columna t+1 de todas las filas se rechaza");

    // Un único punto erróneo (distancia 1/256 < delta): FRI solo garantiza
    // cercanía, pero con ~1067 consultas lo encuentra salvo prob. ~2^-24.
    Matrix one = grid(random_poly(k, k), x);
    one[5][9] += junk;
    check(!run(one, k, q), "un solo punto erróneo se detecta (con alta probabilidad)");
}

void test_tampering() {
    const std::size_t n = SYSTEM_PARTICIPANTS, t = SYSTEM_THRESHOLD, k = t + 1;
    const std::size_t q = fri_query_count(n, t, 128);
    const auto x = make_evaluation_points(n);
    const Matrix M = grid(random_poly(k, k), x);
    const Committed c = commit_rows(M);
    const FriProof good = prove(M, c, k, q);
    FieldElement one;
    NTL::conv(one, 1L);

    check(verify(good, c, n, k, q), "la prueba honesta verifica");

    FriProof p = good;
    p.final_value += one;
    check(!verify(p, c, n, k, q), "beta alterado se rechaza");

    p = good;
    p.layer_roots[0][0] ^= 1;
    check(!verify(p, c, n, k, q), "raíz de una capa alterada se rechaza");

    p = good;
    p.layers[0].begin()->second.values[2] += one;
    check(!verify(p, c, n, k, q), "valor de una fibra de la capa 1 alterado se rechaza");

    p = good;
    p.layer0.begin()->second.values[0] += one;
    check(!verify(p, c, n, k, q), "valor de una fibra de la capa 0 alterado se rechaza");

    p = good;
    std::swap(p.layer0.begin()->second.paths[0], p.layer0.begin()->second.paths[1]);
    check(!verify(p, c, n, k, q), "rutas de la capa 0 intercambiadas se rechazan");

    p = good;
    p.layer0.erase(p.layer0.begin());
    check(!verify(p, c, n, k, q), "falta una fibra necesaria -> se rechaza");

    p = good;
    p.layer0[n * n] = good.layer0.begin()->second;  // clave que ninguna consulta usa
    check(!verify(p, c, n, k, q), "fibra sobrante -> se rechaza (prueba canónica)");

    check(!verify(good, c, n, k, q, "otro-contexto"), "con otro transcript (otro contexto) se rechaza");
    check(!verify(good, c, n, k, q - 1), "con otro número de consultas se rechaza");
    check(!verify(good, c, n, 2, q), "con otro k se rechaza");

    Committed other = c;
    other.roots[3][0] ^= 1;
    check(!verify(good, other, n, k, q), "con otra raíz de fila se rechaza");
}

} // namespace

int main() {
    init_field(system_prime());
    test_fold_matches_decomposition();
    test_parameters();
    test_completeness();
    test_soundness();
    test_tampering();
    std::cout << (failures == 0 ? "\nAll FRI checks passed.\n" : "\nSome FRI checks FAILED.\n");
    return failures == 0 ? 0 : 1;
}

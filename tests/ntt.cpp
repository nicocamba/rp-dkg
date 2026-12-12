// Cambio 11: FFT (NTT radix 2) sobre el dominio omega^i. Se compara con los
// algoritmos directos (evaluación punto a punto e interpolación de Lagrange),
// que siguen disponibles para puntos cualesquiera.
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

#include "protocolo_avss/auxiliares/domain.hpp"
#include "protocolo_avss/auxiliares/ntt.hpp"
#include "protocolo_avss/auxiliares/polynomial.hpp"
#include "protocolo_avss/auxiliares/reed_solomon.hpp"
#include "protocolo_avss/auxiliares/system_parameters.hpp"

namespace {

using Vec = std::vector<FieldElement>;
using Mat = std::vector<Vec>;
int failures = 0;

void check(bool condition, const std::string& what) {
    std::cout << (condition ? "[PASS] " : "[FAIL] ") << what << "\n";
    if (!condition) ++failures;
}

FieldElement nonzero() {
    FieldElement e;
    do e = random_element(); while (NTL::IsZero(e));
    return e;
}

Vec random_vec(std::size_t len) {
    Vec v(len);
    for (auto& e : v) e = random_element();
    return v;
}

// Evaluación directa (Horner en cada punto): O(n^2).
Vec naive_evaluate(const Vec& c, const Vec& xs) {
    Vec out;
    for (const auto& x : xs) {
        FieldElement acc;
        for (std::size_t j = c.size(); j-- > 0;) acc = acc * x + c[j];
        out.push_back(acc);
    }
    return out;
}

Mat naive_grid(const BivPoly& P, std::size_t n) {
    const Vec x = make_evaluation_points(n);
    Mat M(n, Vec(n));
    for (std::size_t i = 0; i < n; ++i)
        for (std::size_t j = 0; j < n; ++j) M[i][j] = P.evaluate(x[i], x[j]);
    return M;
}

// Comprobación directa: todas las filas y columnas con la interpolación de Lagrange.
bool naive_tensor(const Mat& M, std::size_t t) {
    const std::size_t n = M.size();
    const Vec xs = make_evaluation_points(n);
    for (const auto& row : M)
        if (!rs_is_codeword(xs, row, t)) return false;
    Vec col(n);
    for (std::size_t j = 0; j < n; ++j) {
        for (std::size_t i = 0; i < n; ++i) col[i] = M[i][j];
        if (!rs_is_codeword(xs, col, t)) return false;
    }
    return true;
}

BivPoly monomial(std::size_t t, std::size_t dx, std::size_t dy) {
    BivPoly P;
    P.coeffs_X.resize(std::max(t, dx) + 1);
    NTL::SetCoeff(P.coeffs_X[dx], static_cast<long>(dy), nonzero());
    return P;
}

void test_transform() {
    bool eval_ok = true, roundtrip_ok = true, short_ok = true;
    for (std::size_t n : {1u, 2u, 4u, 8u, 16u, 64u, 256u}) {
        const Vec c = random_vec(n);
        const Vec v = ntt_evaluate(c, n);
        eval_ok = eval_ok && v == naive_evaluate(c, make_evaluation_points(n));
        roundtrip_ok = roundtrip_ok && ntt_interpolate(v) == c;
        const Vec c_short = random_vec((n + 1) / 2);  // grado < n: se completa con ceros
        short_ok = short_ok && ntt_evaluate(c_short, n) == naive_evaluate(c_short, make_evaluation_points(n));
    }
    check(eval_ok, "ntt_evaluate coincide con la evaluación directa en omega^k (n = 1..256)");
    check(roundtrip_ok, "ntt_interpolate(ntt_evaluate(c)) = c");
    check(short_ok, "con menos coeficientes que puntos se completa con ceros");

    bool threw = false;
    try { ntt_evaluate(random_vec(3), 12); } catch (const std::invalid_argument&) { threw = true; }
    check(threw, "n que no es potencia de 2: se rechaza");
}

void test_grid() {
    bool ok = true;
    for (auto nt : std::vector<std::pair<std::size_t, std::size_t>>{{16, 3}, {32, 7}, {64, 15}}) {
        const BivPoly P = rand_biv_poly(nt.second, random_element());
        ok = ok && evaluate_on_grid(P, nt.first) == naive_grid(P, nt.first);
    }
    check(ok, "evaluate_on_grid coincide con P.evaluate punto a punto (n = 16, 32, 64)");
}

void test_codeword_checks() {
    const std::size_t n = 16, t = 3;
    const Vec xs = make_evaluation_points(n);
    const Vec good = ntt_evaluate(random_vec(t + 1), n);
    check(rs_is_codeword_on_domain(good, t), "fila de grado t: es del código");
    Vec bad = good;
    bad[11] += nonzero();
    check(!rs_is_codeword_on_domain(bad, t), "un solo valor cambiado: ya no es del código");
    check(!rs_is_codeword_on_domain(ntt_evaluate(random_vec(t + 2), n), t), "grado t+1: no es del código");

    bool agree = true;
    for (int k = 0; k < 50; ++k) {
        Vec v = ntt_evaluate(random_vec(t + 1), n);
        if (k % 2) v[static_cast<std::size_t>(k) % n] += nonzero();
        agree = agree && rs_is_codeword_on_domain(v, t) == rs_is_codeword(xs, v, t);
    }
    check(agree, "rs_is_codeword_on_domain da lo mismo que la interpolación de Lagrange (50 casos)");
}

void test_tensor() {
    const std::size_t n = 16, t = 3;
    const Mat M = evaluate_on_grid(rand_biv_poly(t, random_element()), n);
    check(rs_is_tensor_codeword(M, t), "rejilla de un P de grado (t,t): es del código producto");

    bool single = true;
    for (std::size_t i = 0; i < n; ++i)
        for (std::size_t j = 0; j < n; ++j) {
            Mat B = M;
            B[i][j] += nonzero();
            single = single && !rs_is_tensor_codeword(B, t);
        }
    check(single, "un solo valor cambiado, en cualquiera de las 256 posiciones: se rechaza");

    // X^(t+1): cada fila es constante (pasa), pero las columnas son de grado t+1.
    check(!rs_is_tensor_codeword(evaluate_on_grid(monomial(t, t + 1, 0), n), t),
          "grado t+1 solo en X (filas correctas, columnas no): se rechaza");
    check(!rs_is_tensor_codeword(evaluate_on_grid(monomial(t, 0, t + 1), n), t),
          "grado t+1 solo en Y: se rechaza");
    check(rs_is_tensor_codeword(evaluate_on_grid(monomial(t, t, t), n), t), "X^t Y^t: se acepta");

    // PoC 3: basura en una columna de todas las filas.
    Mat J = M;
    const FieldElement junk = nonzero();
    for (std::size_t i = 0; i < n; ++i) J[i][t + 1] += junk;
    check(!rs_is_tensor_codeword(J, t), "PoC 3 (columna basura): se rechaza");

    bool agree = true;
    for (int k = 0; k < 20; ++k) {
        Mat R = evaluate_on_grid(rand_biv_poly(t), n);
        if (k % 2) R[static_cast<std::size_t>(k) % n][static_cast<std::size_t>(3 * k) % n] += nonzero();
        agree = agree && rs_is_tensor_codeword(R, t) == naive_tensor(R, t);
    }
    check(agree, "la comprobación con FFT da lo mismo que comprobar filas y columnas con Lagrange (20 casos)");
}

} // namespace

int main() {
    init_field(system_prime());
    test_transform();
    test_grid();
    test_codeword_checks();
    test_tensor();
    std::cout << (failures == 0 ? "\nAll NTT checks passed.\n" : "\nSome NTT checks FAILED.\n");
    return failures == 0 ? 0 : 1;
}

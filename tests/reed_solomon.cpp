// Etapa 5: decodificación Reed–Solomon (Berlekamp–Welch y en línea).
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

#include "protocolo_avss/auxiliares/domain.hpp"
#include "protocolo_avss/auxiliares/reed_solomon.hpp"
#include "protocolo_avss/auxiliares/system_parameters.hpp"

namespace {

int failures = 0;

void check(bool condition, const std::string& what) {
    std::cout << (condition ? "[PASS] " : "[FAIL] ") << what << "\n";
    if (!condition) ++failures;
}

Uni_Poly random_poly(long degree) {
    Uni_Poly f;
    for (long k = 0; k <= degree; ++k) NTL::SetCoeff(f, k, random_element());
    return f;
}

FieldElement nonzero() {
    FieldElement e;
    do e = random_element(); while (NTL::IsZero(e));
    return e;
}

std::vector<FieldElement> evals(const Uni_Poly& f, const std::vector<FieldElement>& xs) {
    std::vector<FieldElement> ys;
    for (const auto& x : xs) ys.push_back(NTL::eval(f, x));
    return ys;
}

// Mete errores en las posiciones dadas.
std::vector<FieldElement> corrupt(std::vector<FieldElement> ys, const std::vector<size_t>& at) {
    for (size_t k : at) ys[k] += nonzero();
    return ys;
}

void test_berlekamp_welch() {
    const size_t n = 16, t = 3;
    const auto xs = make_evaluation_points(n);
    const Uni_Poly f = random_poly(t);
    const auto ys = evals(f, xs);

    auto g = rs_decode(xs, ys, t, 0);
    check(g && *g == f, "sin errores: devuelve f");

    // Con n = 16 y t = 3 se corrigen hasta (16 - 4) / 2 = 6 errores.
    bool all_ok = true;
    for (size_t e = 1; e <= 6; ++e) {
        std::vector<size_t> at;
        for (size_t k = 0; k < e; ++k) at.push_back((5 * k + 2) % n);
        auto h = rs_decode(xs, corrupt(ys, at), t, e);
        all_ok = all_ok && h && *h == f;
    }
    check(all_ok, "corrige e errores para e = 1..6 (n = 16, t = 3)");

    std::vector<size_t> seven = {0, 2, 4, 6, 8, 10, 12};
    auto bad = rs_decode(xs, corrupt(ys, seven), t, 6);
    check(!bad, "con 7 errores (más de los admitidos) devuelve nullopt");

    auto few = rs_decode(xs, corrupt(ys, {1, 9}), t, 1);
    check(!few, "con 2 errores y max_errors = 1 devuelve nullopt");

    // Grado t+1: no es palabra del código de grado t.
    check(!rs_is_codeword(xs, evals(random_poly(t + 1), xs), t), "grado t+1 no es palabra del código");
    check(rs_is_codeword(xs, ys, t), "grado t es palabra del código");
    check(!rs_is_codeword(xs, corrupt(ys, {7}), t), "un solo punto cambiado ya no es palabra del código");

    bool threw = false;
    try { rs_decode(std::vector<FieldElement>(xs.begin(), xs.begin() + 6), std::vector<FieldElement>(ys.begin(), ys.begin() + 6), t, 2); }
    catch (const std::invalid_argument&) { threw = true; }
    check(threw, "pedir más errores de los que caben (6 puntos, 2 errores) lanza");

    // Subconjunto de puntos arbitrario (como V en GetShare).
    std::vector<FieldElement> sx, sy;
    for (size_t k : {15, 3, 8, 0, 11, 6, 13, 1, 9}) { sx.push_back(xs[k]); sy.push_back(ys[k]); }
    sy[0] += nonzero(); sy[4] += nonzero();
    auto s = rs_decode(sx, sy, t, 2);
    check(s && *s == f, "subconjunto desordenado de 9 puntos con 2 errores: devuelve f");
}

void test_online() {
    const size_t n = 16, t = 3;
    const auto xs = make_evaluation_points(n);
    const Uni_Poly f = random_poly(t);
    // Llegan primero 3 valores erróneos (los de los corruptos) y luego los buenos.
    auto ys = evals(f, xs);
    for (size_t k = 0; k < t; ++k) ys[k] += nonzero();

    size_t first = 0;
    bool always_right = true;
    for (size_t m = 1; m <= n; ++m) {
        std::vector<FieldElement> px(xs.begin(), xs.begin() + m), py(ys.begin(), ys.begin() + m);
        auto g = rs_online_decode(px, py, t, t);
        if (g && first == 0) first = m;
        if (g) always_right = always_right && *g == f;
    }
    check(first == 3 * t + 1, "en línea: con 3 erróneos primero, decodifica al llegar a 3t+1 = 10 valores (7 correctos)");
    check(always_right, "en línea: cuando devuelve algo, siempre es el polinomio correcto");

    // 4 erróneos coordinados (más que t) sobre OTRO polinomio g, y solo 3
    // correctos: no basta con coincidir con 4 puntos, se exigen 2t+1 = 7.
    const Uni_Poly g = random_poly(t);
    std::vector<FieldElement> px(xs.begin(), xs.begin() + 7), py;
    for (size_t k = 0; k < 7; ++k) py.push_back(k < 4 ? NTL::eval(g, xs[k]) : NTL::eval(f, xs[k]));
    check(!rs_online_decode(px, py, t, t), "en línea: 4 + 3 puntos de dos polinomios distintos, no elige ninguno");

    auto exact = rs_online_decode(std::vector<FieldElement>(xs.begin(), xs.begin() + 7),
                                  evals(f, std::vector<FieldElement>(xs.begin(), xs.begin() + 7)), t, t);
    check(exact && *exact == f, "en línea: 2t+1 valores correctos y ninguno erróneo bastan");
}

} // namespace

int main() {
    init_field(system_prime());
    test_berlekamp_welch();
    test_online();
    std::cout << (failures == 0 ? "\nAll Reed-Solomon checks passed.\n"
                                : "\nSome Reed-Solomon checks FAILED.\n");
    return failures == 0 ? 0 : 1;
}

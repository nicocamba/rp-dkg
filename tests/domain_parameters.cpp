// Etapa 0: el primo y el dominio de evaluación cumplen lo que el FRI
// bivariado [ABN23, Sec. 7.3] y el AVSS dan por supuesto.
#include <iostream>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include <NTL/ZZ.h>
#include <NTL/ZZ_pX.h>

#include "protocolo_avss/auxiliares/domain.hpp"
#include "protocolo_avss/auxiliares/system_parameters.hpp"

namespace {

int failures = 0;

void check(bool condition, const std::string& what) {
    std::cout << (condition ? "[PASS] " : "[FAIL] ") << what << "\n";
    if (!condition) ++failures;
}

template <typename F>
bool throws_invalid_argument(F f) {
    try { f(); } catch (const std::invalid_argument&) { return true; }
    return false;
}

} // namespace

int main() {
    const NTL::ZZ p = system_prime();
    const std::size_t n = SYSTEM_PARTICIPANTS, t = SYSTEM_THRESHOLD;

    // --- Primo ---
    const NTL::ZZ expected = NTL::power2_ZZ(128) - NTL::power2_ZZ(68)
                           - NTL::power2_ZZ(67) - NTL::power2_ZZ(66) + 1;
    check(p == expected, "p = 2^128 - 2^68 - 2^67 - 2^66 + 1");
    check(NTL::NumBits(p) == 128, "p tiene 128 bits");
    check(NTL::ProbPrime(p, 80) == 1, "p es primo (Miller-Rabin, 80 rondas)");
    const NTL::ZZ p1 = p - 1;
    check(p1 % NTL::power2_ZZ(SYSTEM_TWO_ADICITY) == 0 &&
          NTL::IsOdd(p1 / NTL::power2_ZZ(SYSTEM_TWO_ADICITY)),
          "2-adicidad de p-1 exactamente 66");

    init_field(p);

    // --- Parámetros (n, t) ---
    check(n >= 3 * t + 1, "n >= 3t+1 (resiliencia asíncrona)");
    check(is_power_of_two(n), "n es potencia de 2 (dominio del FRI)");
    check(is_power_of_two(t + 1), "t+1 es potencia de 2 (plegado exacto del grado)");

    // --- Raíz de la unidad y dominio ---
    const FieldElement w = root_of_unity(n);
    check(NTL::power(w, static_cast<long>(n)) == 1 &&
          NTL::power(w, static_cast<long>(n / 2)) == -1,
          "omega tiene orden exactamente n");
    FieldElement big = root_of_unity(std::size_t{1} << 62);
    check(NTL::power(big, NTL::power2_ZZ(61)) == -1, "existe raíz de orden 2^62");

    const auto x = make_evaluation_points(n);
    std::set<std::string> distinct;
    bool nonzero = true;
    for (const auto& xi : x) {
        std::ostringstream os;
        os << xi;
        distinct.insert(os.str());
        nonzero &= !NTL::IsZero(xi);
    }
    check(x.size() == n && distinct.size() == n, "los n puntos son distintos");
    check(nonzero, "0 no es un punto de evaluación (el secreto phi(0,0) no se reparte)");

    bool antipodal = true, squares = true;
    const auto x_half = make_evaluation_points(n / 2);
    for (std::size_t i = 0; i < n / 2; ++i) {
        antipodal &= (x[i + n / 2] == -x[i]);
        // omega_n^2 = omega_{n/2}, luego (omega_n^i)^2 = omega_{n/2}^i.
        squares &= (x[i] * x[i] == x_half[i]);
    }
    check(antipodal, "x_{i+n/2} = -x_i (fibras {x,-x} del plegado)");
    check(squares, "x -> x^2 lleva el dominio de orden n al de orden n/2");

    // --- Interpolación en 0 ---
    NTL::ZZ_pX f;
    NTL::random(f, static_cast<long>(t + 1));
    std::vector<FieldElement> y(n);
    for (std::size_t i = 0; i < n; ++i) y[i] = NTL::eval(f, x[i]);
    check(interpolate_at_zero(x, y, t + 1) == NTL::coeff(f, 0),
          "interpolate_at_zero recupera f(0) con t+1 puntos omega^i");

    // --- Entradas inválidas ---
    check(throws_invalid_argument([] { root_of_unity(10); }),
          "root_of_unity(10) se rechaza (no es potencia de 2)");
    check(throws_invalid_argument([] { make_evaluation_points(10); }),
          "make_evaluation_points(10) se rechaza");

    std::cout << (failures == 0 ? "\nAll domain checks passed.\n"
                                : "\nSome domain checks FAILED.\n");
    return failures == 0 ? 0 : 1;
}

#include "protocolo_avss/auxiliares/domain.hpp"

#include <stdexcept>
#include <NTL/ZZ.h>
#include <NTL/ZZ_p.h>

#include "protocolo_avss/auxiliares/system_parameters.hpp"

bool is_power_of_two(std::size_t n) {
    return n != 0 && (n & (n - 1)) == 0;
}

FieldElement root_of_unity(std::size_t order) {
    if (!is_power_of_two(order))
        throw std::invalid_argument("root_of_unity: order must be a power of two.");

    const NTL::ZZ p_minus_1 = NTL::ZZ_p::modulus() - 1;
    // N = 2^log2(order) construido en ZZ: en Windows `unsigned long` es de
    // 32 bits y convertir size_t directamente truncaría órdenes >= 2^32.
    long log2_order = 0;
    while ((std::size_t{1} << log2_order) < order) ++log2_order;
    const NTL::ZZ N = NTL::power2_ZZ(log2_order);
    if (p_minus_1 % N != 0)
        throw std::invalid_argument(
            "root_of_unity: the field has no multiplicative subgroup of this order.");

    // omega = g^((p-1)/N) con g no residuo cuadrático: omega^(N/2) = g^((p-1)/2) = -1,
    // luego el orden de omega es exactamente N.
    FieldElement g;
    NTL::conv(g, SYSTEM_QUADRATIC_NON_RESIDUE);
    const FieldElement omega = NTL::power(g, p_minus_1 / N);

    // Comprobación defensiva (barata) de que el orden es exactamente N.
    if (NTL::power(omega, N) != 1 ||
        (order > 1 && NTL::power(omega, N / 2) != -1))
        throw std::logic_error("root_of_unity: wrong order (is the field the system field?).");
    return omega;
}

std::vector<FieldElement> make_evaluation_points(std::size_t n) {
    const FieldElement omega = root_of_unity(n);
    std::vector<FieldElement> points;
    points.reserve(n);
    FieldElement x;
    NTL::conv(x, 1L);
    for (std::size_t i = 0; i < n; ++i) {
        points.push_back(x);
        x *= omega;
    }
    return points;
}

FieldElement interpolate_at_zero(
    const std::vector<FieldElement>& x_coords,
    const std::vector<FieldElement>& values,
    std::size_t count
) {
    if (count > x_coords.size() || count > values.size())
        throw std::invalid_argument("interpolate_at_zero: not enough points.");

    FieldElement result;
    NTL::conv(result, 0L);
    for (std::size_t i = 0; i < count; ++i) {
        FieldElement numerator, denominator;
        NTL::conv(numerator, 1L);
        NTL::conv(denominator, 1L);
        for (std::size_t j = 0; j < count; ++j) {
            if (i == j)
                continue;
            numerator *= -x_coords[j];
            denominator *= x_coords[i] - x_coords[j];
        }
        result += values[i] * (numerator / denominator);
    }
    return result;
}

#include "protocolo_avss/auxiliares/reed_solomon.hpp"

#include <NTL/mat_ZZ_p.h>
#include <NTL/vec_ZZ_p.h>
#include <algorithm>
#include <stdexcept>

#include "protocolo_avss/auxiliares/domain.hpp"
#include "protocolo_avss/auxiliares/ntt.hpp"

std::optional<Uni_Poly> rs_decode(
    const std::vector<FieldElement>& xs,
    const std::vector<FieldElement>& ys,
    std::size_t degree,
    std::size_t max_errors
) {
    const std::size_t m = xs.size();
    if (ys.size() != m)
        throw std::invalid_argument("RS decode: xs and ys have different sizes.");
    if (m < degree + 1 + 2 * max_errors)
        throw std::invalid_argument("RS decode: not enough points for that many errors.");

    // Incógnitas: E(X) = e_0 + ... + e_E X^E (localizador de errores) y
    // Q(X) = q_0 + ... + q_{d+E} X^{d+E}. Ecuaciones: Q(x_k) - y_k E(x_k) = 0.
    // Si f es la palabra correcta y hay <= E errores, (E*, f E*) es solución,
    // y TODA solución no nula cumple Q/E = f (Q E' - Q' E se anula en
    // m >= d + 2E + 1 puntos y tiene grado <= d + 2E).
    const long ne = static_cast<long>(max_errors) + 1;
    const long nq = static_cast<long>(degree + max_errors) + 1;
    NTL::mat_ZZ_p M;
    M.SetDims(static_cast<long>(m), ne + nq);
    for (std::size_t k = 0; k < m; ++k) {
        const long row = static_cast<long>(k);
        FieldElement pw;
        NTL::conv(pw, 1L);
        for (long l = 0; l < std::max(ne, nq); ++l) {
            if (l < ne) M[row][l] = -ys[k] * pw;
            if (l < nq) M[row][ne + l] = pw;
            pw *= xs[k];
        }
    }

    // kernel(X, A) da las filas x con x*A = 0; queremos M v = 0, así que A = M^T.
    NTL::mat_ZZ_p Mt, K;
    NTL::transpose(Mt, M);
    NTL::kernel(K, Mt);
    if (K.NumRows() == 0)
        return std::nullopt;  // ningún f con <= max_errors errores

    Uni_Poly E, Q;
    for (long l = 0; l < ne; ++l) NTL::SetCoeff(E, l, K[0][l]);
    for (long l = 0; l < nq; ++l) NTL::SetCoeff(Q, l, K[0][ne + l]);
    if (NTL::IsZero(E))
        return std::nullopt;

    Uni_Poly f, rem;
    NTL::DivRem(f, rem, Q, E);
    if (!NTL::IsZero(rem) || NTL::deg(f) > static_cast<long>(degree))
        return std::nullopt;
    // Con más errores de los admitidos el sistema puede dar algo; solo vale
    // si de verdad coincide con todos los puntos salvo max_errors.
    if (rs_agreement(f, xs, ys) + max_errors < m)
        return std::nullopt;
    return f;
}

std::size_t rs_agreement(
    const Uni_Poly& f,
    const std::vector<FieldElement>& xs,
    const std::vector<FieldElement>& ys
) {
    std::size_t agree = 0;
    for (std::size_t k = 0; k < xs.size(); ++k)
        if (NTL::eval(f, xs[k]) == ys[k]) ++agree;
    return agree;
}

bool rs_is_codeword(
    const std::vector<FieldElement>& xs,
    const std::vector<FieldElement>& ys,
    std::size_t degree
) {
    if (xs.size() < degree + 1)
        throw std::invalid_argument("RS check: not enough points.");
    if (ys.size() != xs.size())
        return false;
    // Interpola los degree+1 primeros puntos y comprueba los demás: O(n * degree).
    NTL::vec_ZZ_p px, py;
    px.SetLength(static_cast<long>(degree + 1));
    py.SetLength(static_cast<long>(degree + 1));
    for (std::size_t k = 0; k <= degree; ++k) {
        px[static_cast<long>(k)] = xs[k];
        py[static_cast<long>(k)] = ys[k];
    }
    Uni_Poly f;
    NTL::interpolate(f, px, py);
    for (std::size_t k = degree + 1; k < xs.size(); ++k)
        if (NTL::eval(f, xs[k]) != ys[k])
            return false;
    return true;
}

namespace {

bool high_coefficients_zero(const std::vector<FieldElement>& c, std::size_t degree) {
    for (std::size_t l = degree + 1; l < c.size(); ++l)
        if (!NTL::IsZero(c[l]))
            return false;
    return true;
}

} // namespace

bool rs_is_codeword_on_domain(
    const std::vector<FieldElement>& ys,
    std::size_t degree
) {
    if (!is_power_of_two(ys.size()))
        throw std::invalid_argument("RS check on domain: n must be a power of two.");
    return high_coefficients_zero(ntt_interpolate(ys), degree);
}

bool rs_is_tensor_codeword(
    const std::vector<std::vector<FieldElement>>& M,
    std::size_t degree
) {
    const std::size_t n = M.size();
    if (!is_power_of_two(n))
        throw std::invalid_argument("RS tensor check: n must be a power of two.");
    // 1. Filas: R[i] = coeficientes en Y de la fila i.
    std::vector<std::vector<FieldElement>> R(n);
    for (std::size_t i = 0; i < n; ++i) {
        if (M[i].size() != n)
            return false;
        R[i] = ntt_interpolate(M[i]);
        if (!high_coefficients_zero(R[i], degree))
            return false;
    }
    // 2. Columnas de coeficientes: R[.][l] es un polinomio en X evaluado en el
    //    dominio; tiene que ser de grado <= degree. (Las columnas l > degree son
    //    cero tras el paso 1.)
    std::vector<FieldElement> col(n);
    for (std::size_t l = 0; l <= degree && l < n; ++l) {
        for (std::size_t i = 0; i < n; ++i) col[i] = R[i][l];
        if (!high_coefficients_zero(ntt_interpolate(col), degree))
            return false;
    }
    return true;
}

std::optional<Uni_Poly> rs_online_decode(
    const std::vector<FieldElement>& xs,
    const std::vector<FieldElement>& ys,
    std::size_t degree,
    std::size_t max_wrong
) {
    const std::size_t m = xs.size();
    const std::size_t needed = degree + 1 + max_wrong;
    if (m < needed)
        return std::nullopt;
    // Con m puntos se pueden corregir (m - d - 1)/2 errores; no hace falta más de max_wrong.
    const std::size_t e = std::min(max_wrong, (m - degree - 1) / 2);
    auto f = rs_decode(xs, ys, degree, e);
    if (!f || rs_agreement(*f, xs, ys) < needed)
        return std::nullopt;
    return f;
}

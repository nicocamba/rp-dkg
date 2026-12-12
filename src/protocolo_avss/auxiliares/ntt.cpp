#include "protocolo_avss/auxiliares/ntt.hpp"

#include <stdexcept>
#include <utility>
#include <vector>

#include "protocolo_avss/auxiliares/domain.hpp"

namespace {

/*
 * omega de orden n (o su inverso). root_of_unity hace una exponenciación con
 * exponente de 128 bits; como cada comprobación exacta hace ~n transformadas
 * del mismo tamaño, se guarda. La clave incluye el módulo por si se cambia de
 * cuerpo (se guarda como ZZ, no como ZZ_p, que depende del módulo activo).
 */
FieldElement cached_root(std::size_t n, bool inverse) {
    struct Entry { NTL::ZZ modulus; std::size_t n; NTL::ZZ w, w_inv; };
    static std::vector<Entry> cache;
    const NTL::ZZ& p = NTL::ZZ_p::modulus();
    for (const auto& e : cache)
        if (e.n == n && e.modulus == p)
            return NTL::conv<FieldElement>(inverse ? e.w_inv : e.w);
    const FieldElement w = root_of_unity(n);
    cache.push_back({p, n, NTL::rep(w), NTL::rep(NTL::inv(w))});
    return inverse ? NTL::inv(w) : w;
}

/*
 * Cooley–Tukey iterativo, en el sitio. Al terminar, a[k] = sum_j a_j w^(jk),
 * con w de orden exactamente a.size() (potencia de 2).
 *  1. Reordena por inversión de bits: así cada bloque contiene los
 *     coeficientes que se combinan juntos.
 *  2. Para len = 2, 4, ..., n combina dos transformadas de tamaño len/2
 *     (u = parte par, v = parte impar):  F[k] = u + w^k v,  F[k + len/2] = u - w^k v,
 *     usando w^(k + len/2) = -w^k.
 */
void transform(std::vector<FieldElement>& a, const FieldElement& w) {
    const std::size_t n = a.size();
    for (std::size_t i = 1, j = 0; i < n; ++i) {
        std::size_t bit = n >> 1;
        for (; j & bit; bit >>= 1) j ^= bit;
        j ^= bit;
        if (i < j) std::swap(a[i], a[j]);
    }
    std::vector<FieldElement> tw;
    for (std::size_t len = 2; len <= n; len <<= 1) {
        const std::size_t half = len / 2;
        // w_len = w^(n/len) tiene orden len.
        const FieldElement w_len = NTL::power(w, static_cast<long>(n / len));
        tw.assign(half, FieldElement());
        NTL::conv(tw[0], 1L);
        for (std::size_t k = 1; k < half; ++k) tw[k] = tw[k - 1] * w_len;
        for (std::size_t i = 0; i < n; i += len)
            for (std::size_t k = 0; k < half; ++k) {
                const FieldElement u = a[i + k];
                const FieldElement v = a[i + k + half] * tw[k];
                a[i + k] = u + v;
                a[i + k + half] = u - v;
            }
    }
}

} // namespace

std::vector<FieldElement> ntt_evaluate(std::vector<FieldElement> coeffs, std::size_t n) {
    if (!is_power_of_two(n))
        throw std::invalid_argument("NTT: n must be a power of two.");
    if (coeffs.size() > n)
        throw std::invalid_argument("NTT: more coefficients than points.");
    coeffs.resize(n);  // completa con ceros
    transform(coeffs, cached_root(n, false));
    return coeffs;
}

std::vector<FieldElement> ntt_interpolate(std::vector<FieldElement> values) {
    const std::size_t n = values.size();
    if (!is_power_of_two(n))
        throw std::invalid_argument("NTT: n must be a power of two.");
    // sum_k w^(-jk) f(w^k) = n c_j, porque sum_k w^(k(l-j)) = n si l = j y 0 si no.
    transform(values, cached_root(n, true));
    FieldElement n_inv;
    NTL::conv(n_inv, static_cast<long>(n));
    n_inv = NTL::inv(n_inv);
    for (auto& v : values) v *= n_inv;
    return values;
}

std::vector<FieldElement> coefficients(const Uni_Poly& f) {
    std::vector<FieldElement> c;
    for (long j = 0; j <= NTL::deg(f); ++j) c.push_back(NTL::coeff(f, j));
    return c;
}

std::vector<std::vector<FieldElement>> evaluate_on_grid(const BivPoly& P, std::size_t n) {
    const std::size_t rows_x = P.coeffs_X.size();
    if (rows_x > n)
        throw std::invalid_argument("evaluate_on_grid: degree in X too large for the domain.");
    // E[i][j] = c_i(omega^j)
    std::vector<std::vector<FieldElement>> E(rows_x);
    for (std::size_t i = 0; i < rows_x; ++i)
        E[i] = ntt_evaluate(coefficients(P.coeffs_X[i]), n);

    // Columna j: polinomio en X con coeficientes E[0][j], ..., E[t][j].
    std::vector<std::vector<FieldElement>> M(n, std::vector<FieldElement>(n));
    std::vector<FieldElement> col(rows_x);
    for (std::size_t j = 0; j < n; ++j) {
        for (std::size_t i = 0; i < rows_x; ++i) col[i] = E[i][j];
        const std::vector<FieldElement> values = ntt_evaluate(col, n);
        for (std::size_t i = 0; i < n; ++i) M[i][j] = values[i];
    }
    return M;
}
